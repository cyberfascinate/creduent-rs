use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::{Signature, Signer, Verifier};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};

use crate::crypto::{
    canonicalize_jcs, parse_private_key, parse_public_key, sign_document, verify_signature,
};
use crate::error::{CreduentError, Result};

pub const MAX_CDT_CHAIN_DEPTH: usize = 8;

/// Capability Delegation Token (CDT, CREDUENT-007).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegationToken {
    pub version: String,
    pub issuer: String,
    pub subject: String,
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub allowed_actions: Option<Vec<String>>,
    pub issued_at: String,
    pub expires_at: String,
    pub signature: String,
}

/// Signs a Capability Delegation Token (CDT) from `issuer` to `subject`.
pub fn sign_delegation(
    issuer: &str,
    subject: &str,
    capabilities: &[&str],
    allowed_actions: Option<&[&str]>,
    issuer_private_key: &str,
    ttl_seconds: i64,
) -> Result<Value> {
    let now = Utc::now();
    let exp = now + Duration::seconds(ttl_seconds.max(1));
    let mut payload = json!({
        "version": "1.0",
        "issuer": issuer,
        "subject": subject,
        "capabilities": capabilities,
        "issued_at": now.to_rfc3339(),
        "expires_at": exp.to_rfc3339(),
    });
    if let Some(actions) = allowed_actions {
        payload["allowed_actions"] = json!(actions);
    }
    sign_document(&payload, issuer_private_key)
}

/// Verifies a CDT delegation chain against root public keys (`issuer -> key`) and optional `requested_action`.
#[must_use = "ignoring delegation chain verification result may allow escalated capabilities"]
pub fn verify_delegation_chain(
    chain: &[Value],
    public_keys: &HashMap<String, String>,
    requested_action: Option<&str>,
) -> Result<()> {
    if chain.is_empty() {
        return Err(CreduentError::Delegation {
            code: "CDT_CHAIN_EMPTY",
            message: "delegation chain is empty".into(),
        });
    }
    if chain.len() > MAX_CDT_CHAIN_DEPTH {
        return Err(CreduentError::Delegation {
            code: "CDT_CHAIN_DEPTH_EXCEEDED",
            message: format!(
                "delegation depth {} exceeds max {MAX_CDT_CHAIN_DEPTH}",
                chain.len()
            ),
        });
    }

    let now = Utc::now();
    let mut parent_caps: Option<HashSet<String>> = None;
    let mut parent_actions: Option<HashSet<String>> = None;
    let mut expected_issuer: Option<String> = None;

    for (idx, token) in chain.iter().enumerate() {
        let issuer = token.get("issuer").and_then(Value::as_str).ok_or_else(|| {
            CreduentError::Delegation {
                code: "CDT_INVALID_TOKEN",
                message: format!("hop {idx} missing issuer"),
            }
        })?;
        let subject = token
            .get("subject")
            .and_then(Value::as_str)
            .ok_or_else(|| CreduentError::Delegation {
                code: "CDT_INVALID_TOKEN",
                message: format!("hop {idx} missing subject"),
            })?;
        let sig = token
            .get("signature")
            .and_then(Value::as_str)
            .ok_or_else(|| CreduentError::Delegation {
                code: "CDT_SIGNATURE_INVALID",
                message: format!("hop {idx} missing signature"),
            })?;

        if let Some(exp_issuer) = &expected_issuer {
            if issuer != exp_issuer {
                return Err(CreduentError::Delegation {
                    code: "CDT_CHAIN_BROKEN",
                    message: format!("hop {idx} issuer '{issuer}' does not match previous subject '{exp_issuer}'"),
                });
            }
        }

        let pub_key = public_keys
            .get(issuer)
            .ok_or_else(|| CreduentError::Delegation {
                code: "CDT_ISSUER_KEY_MISSING",
                message: format!("no public key registered for issuer '{issuer}'"),
            })?;
        if !verify_signature(token, sig, pub_key) {
            return Err(CreduentError::Delegation {
                code: "CDT_SIGNATURE_INVALID",
                message: format!("signature verification failed at hop {idx}"),
            });
        }

        let exp_str = token
            .get("expires_at")
            .and_then(Value::as_str)
            .ok_or_else(|| CreduentError::Delegation {
                code: "CDT_EXPIRED",
                message: format!("hop {idx} missing expires_at"),
            })?;
        let exp_dt =
            DateTime::parse_from_rfc3339(exp_str).map_err(|_| CreduentError::Delegation {
                code: "CDT_EXPIRED",
                message: format!("hop {idx} has malformed expires_at"),
            })?;
        if exp_dt.with_timezone(&Utc) <= now {
            return Err(CreduentError::Delegation {
                code: "CDT_EXPIRED",
                message: format!("hop {idx} delegation token expired"),
            });
        }

        let caps: HashSet<String> = token
            .get("capabilities")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default();

        if let Some(allowed_parent) = &parent_caps {
            for c in &caps {
                if !allowed_parent.contains(c) {
                    return Err(CreduentError::Delegation {
                        code: "CDT_PRIVILEGE_ESCALATION",
                        message: format!("hop {idx} escalates capability '{c}'"),
                    });
                }
            }
        }
        parent_caps = Some(caps);

        let child_actions: Option<HashSet<String>> = token
            .get("allowed_actions")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(String::from)
                    .collect()
            });
        match (&parent_actions, &child_actions) {
            (Some(_), None) => {
                return Err(CreduentError::Delegation {
                    code: "CDT_PRIVILEGE_ESCALATION",
                    message: format!("hop {idx} drops parent allowed_actions restriction"),
                });
            }
            (Some(allowed_parent), Some(child_set)) => {
                for act in child_set {
                    if !allowed_parent.contains(act) {
                        return Err(CreduentError::Delegation {
                            code: "CDT_PRIVILEGE_ESCALATION",
                            message: format!("hop {idx} escalates allowed_action '{act}'"),
                        });
                    }
                }
            }
            _ => {}
        }
        if child_actions.is_some() {
            parent_actions = child_actions;
        }

        expected_issuer = Some(subject.to_string());
    }

    if let Some(action) = requested_action {
        let leaf = &chain[chain.len() - 1];
        if let Some(actions) = leaf.get("allowed_actions").and_then(Value::as_array) {
            let allowed: Vec<&str> = actions.iter().filter_map(Value::as_str).collect();
            if !allowed.contains(&action) {
                return Err(CreduentError::Delegation {
                    code: "CDT_ACTION_FORBIDDEN",
                    message: format!("action '{action}' is not in leaf allowed_actions"),
                });
            }
        }
    }

    Ok(())
}

/// Signs an HTTP Proof-of-Possession (PoP) header over `(method, path, timestamp)` using Ed25519.
pub fn sign_pop_header(
    method: &str,
    path: &str,
    private_key: &str,
    timestamp: i64,
) -> Result<String> {
    let payload = json!({
        "method": method.to_ascii_uppercase(),
        "path": path,
        "timestamp": timestamp,
    });
    let canonical = canonicalize_jcs(&payload)?;
    let signing_key = parse_private_key(private_key)?;
    let sig: Signature = signing_key.sign(canonical.as_bytes());
    Ok(format!(
        "ed25519:{}:{}",
        timestamp,
        B64.encode(sig.to_bytes())
    ))
}

/// Verifies a Proof-of-Possession (PoP) header produced by `sign_pop_header` within `max_skew_seconds`.
#[must_use = "ignoring PoP header verification result may allow token replay"]
pub fn verify_pop_header(
    header: &str,
    method: &str,
    path: &str,
    public_key: &str,
    max_skew_seconds: i64,
) -> bool {
    let Some(rest) = header.strip_prefix("ed25519:") else {
        return false;
    };
    let mut parts = rest.splitn(2, ':');
    let Some(ts_str) = parts.next() else {
        return false;
    };
    let Some(sig_b64) = parts.next() else {
        return false;
    };
    let Ok(ts) = ts_str.parse::<i64>() else {
        return false;
    };
    let now = Utc::now().timestamp();
    if (now - ts).abs() > max_skew_seconds {
        return false;
    }

    let Ok(sig_raw) = B64.decode(sig_b64) else {
        return false;
    };
    let Ok(sig_bytes): std::result::Result<[u8; 64], _> = sig_raw.try_into() else {
        return false;
    };
    let signature = Signature::from_bytes(&sig_bytes);
    let Ok(verifying_key) = parse_public_key(public_key) else {
        return false;
    };
    let payload = json!({
        "method": method.to_ascii_uppercase(),
        "path": path,
        "timestamp": ts,
    });
    let Ok(canonical) = canonicalize_jcs(&payload) else {
        return false;
    };
    verifying_key
        .verify(canonical.as_bytes(), &signature)
        .is_ok()
}
