use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::{Signature, Signer, Verifier};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap, HashSet};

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

/// Tier 1 User-to-Agent Consent Grant (CREDUENT-007 §12).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentGrant {
    pub version: String,
    pub grant_type: String,
    pub grant_id: String,
    pub issued_at: String,
    pub expires_at: String,
    pub grantor: String,
    pub grantor_public_key: String,
    pub agent_id: String,
    pub scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent_hash: Option<String>,
    pub signature: String,
}

/// Result of verifying a Two-Tier Delegation Grant and Two-Issuer Authority intersection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TwoTierDelegationResult {
    pub valid: bool,
    pub effective_authority: Vec<String>,
    pub grantor: String,
    pub agent_id: String,
    pub leaf_delegate: String,
    pub chain_depth: usize,
    pub error_code: Option<String>,
    pub reason: String,
}

/// Tier 1: Issue a JCS-canonicalized, Ed25519-signed User-to-Agent Consent Grant.
pub fn issue_consent_grant(
    grantor: &str,
    grantor_private_key: &str,
    grantor_public_key: &str,
    agent_id: &str,
    scopes: Vec<String>,
    ttl_seconds: i64,
    intent_hash: Option<String>,
) -> Result<ConsentGrant> {
    if grantor.trim().is_empty() || agent_id.trim().is_empty() {
        return Err(CreduentError::InvalidSchema(
            "grantor and agent_id are required".into(),
        ));
    }
    if ttl_seconds <= 0 || ttl_seconds > 86400 {
        return Err(CreduentError::InvalidSchema(
            "ttl_seconds must be between 1 and 86400".into(),
        ));
    }

    let now = Utc::now();
    let expires = now + Duration::seconds(ttl_seconds);
    let mut dedup = BTreeSet::new();
    let unique_scopes: Vec<String> = scopes
        .into_iter()
        .filter(|s| dedup.insert(s.clone()))
        .collect();

    let mut payload = json!({
        "version": "1.0",
        "grant_type": "user_consent",
        "grant_id": format!("urn:creduent:grant:{:x}", now.timestamp_nanos_opt().unwrap_or(0)),
        "issued_at": now.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        "expires_at": expires.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        "grantor": grantor,
        "grantor_public_key": grantor_public_key,
        "agent_id": agent_id,
        "scopes": unique_scopes,
    });
    if let Some(ref ih) = intent_hash {
        payload["intent_hash"] = Value::String(ih.clone());
    }

    let signed = sign_document(&payload, grantor_private_key)?;
    let grant: ConsentGrant = serde_json::from_value(signed)?;
    Ok(grant)
}

/// Two-Issuer Authority Model: Effective Authority = C_platform ∩ S_grant (∩ S_cdt).
pub fn evaluate_effective_authority(
    platform_capabilities: &[String],
    grant_scopes: &[String],
    cdt_capabilities: Option<&[String]>,
) -> Vec<String> {
    let grant_set: HashSet<&str> = grant_scopes.iter().map(String::as_str).collect();
    let cdt_set: Option<HashSet<&str>> =
        cdt_capabilities.map(|caps| caps.iter().map(String::as_str).collect());
    let mut effective = BTreeSet::new();
    for cap in platform_capabilities {
        let s = cap.as_str();
        if grant_set.contains(s) && cdt_set.as_ref().map_or(true, |set| set.contains(s)) {
            effective.insert(cap.clone());
        }
    }
    effective.into_iter().collect()
}

/// Verify Tier 1 Consent Grant + optional Tier 2 CDT chain and enforce Two-Issuer Authority intersection.
pub fn verify_two_tier_delegation(
    consent_grant: &ConsentGrant,
    platform_capabilities: &[String],
    cdt_chain: &[Value],
    trusted_keys: &HashMap<String, String>,
    required_capability: Option<&str>,
) -> TwoTierDelegationResult {
    if consent_grant.grant_type != "user_consent" {
        return TwoTierDelegationResult {
            valid: false,
            effective_authority: Vec::new(),
            grantor: consent_grant.grantor.clone(),
            agent_id: consent_grant.agent_id.clone(),
            leaf_delegate: String::new(),
            chain_depth: 0,
            error_code: Some("GRANT_MALFORMED".into()),
            reason: "Invalid grant_type".into(),
        };
    }

    let now = Utc::now();
    let Ok(exp) = DateTime::parse_from_rfc3339(&consent_grant.expires_at) else {
        return TwoTierDelegationResult {
            valid: false,
            effective_authority: Vec::new(),
            grantor: consent_grant.grantor.clone(),
            agent_id: consent_grant.agent_id.clone(),
            leaf_delegate: String::new(),
            chain_depth: 0,
            error_code: Some("GRANT_MALFORMED".into()),
            reason: "Invalid ConsentGrant expires_at".into(),
        };
    };
    let Ok(iss) = DateTime::parse_from_rfc3339(&consent_grant.issued_at) else {
        return TwoTierDelegationResult {
            valid: false,
            effective_authority: Vec::new(),
            grantor: consent_grant.grantor.clone(),
            agent_id: consent_grant.agent_id.clone(),
            leaf_delegate: String::new(),
            chain_depth: 0,
            error_code: Some("GRANT_MALFORMED".into()),
            reason: "Invalid ConsentGrant issued_at".into(),
        };
    };
    if exp.with_timezone(&Utc) <= now {
        return TwoTierDelegationResult {
            valid: false,
            effective_authority: Vec::new(),
            grantor: consent_grant.grantor.clone(),
            agent_id: consent_grant.agent_id.clone(),
            leaf_delegate: String::new(),
            chain_depth: 0,
            error_code: Some("GRANT_EXPIRED".into()),
            reason: "ConsentGrant expired".into(),
        };
    }
    if iss.with_timezone(&Utc) > now + Duration::minutes(5) {
        return TwoTierDelegationResult {
            valid: false,
            effective_authority: Vec::new(),
            grantor: consent_grant.grantor.clone(),
            agent_id: consent_grant.agent_id.clone(),
            leaf_delegate: String::new(),
            chain_depth: 0,
            error_code: Some("GRANT_NOT_YET_VALID".into()),
            reason: "ConsentGrant issued_at in future".into(),
        };
    }

    let mut doc_val = match serde_json::to_value(consent_grant) {
        Ok(v) => v,
        Err(e) => {
            return TwoTierDelegationResult {
                valid: false,
                effective_authority: Vec::new(),
                grantor: consent_grant.grantor.clone(),
                agent_id: consent_grant.agent_id.clone(),
                leaf_delegate: String::new(),
                chain_depth: 0,
                error_code: Some("GRANT_MALFORMED".into()),
                reason: e.to_string(),
            };
        }
    };
    if let Some(obj) = doc_val.as_object_mut() {
        obj.remove("signature");
    }
    let sig_ok = verify_signature(
        &doc_val,
        &consent_grant.signature,
        &consent_grant.grantor_public_key,
    );
    if !sig_ok {
        return TwoTierDelegationResult {
            valid: false,
            effective_authority: Vec::new(),
            grantor: consent_grant.grantor.clone(),
            agent_id: consent_grant.agent_id.clone(),
            leaf_delegate: String::new(),
            chain_depth: 0,
            error_code: Some("GRANT_SIGNATURE_INVALID".into()),
            reason: "ConsentGrant Ed25519 signature invalid".into(),
        };
    }

    let mut cdt_caps: Option<Vec<String>> = None;
    let mut leaf_delegate = consent_grant.agent_id.clone();
    let chain_depth = cdt_chain.len();
    if !cdt_chain.is_empty() {
        let root_issuer = cdt_chain[0]
            .get("issuer")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if root_issuer != consent_grant.agent_id {
            return TwoTierDelegationResult {
                valid: false,
                effective_authority: Vec::new(),
                grantor: consent_grant.grantor.clone(),
                agent_id: consent_grant.agent_id.clone(),
                leaf_delegate: String::new(),
                chain_depth,
                error_code: Some("GRANT_AGENT_MISMATCH".into()),
                reason: "Tier 2 CDT root issuer does not match ConsentGrant agent_id".into(),
            };
        }
        if let Err(err) = verify_delegation_chain(cdt_chain, trusted_keys, None) {
            return TwoTierDelegationResult {
                valid: false,
                effective_authority: Vec::new(),
                grantor: consent_grant.grantor.clone(),
                agent_id: consent_grant.agent_id.clone(),
                leaf_delegate: String::new(),
                chain_depth,
                error_code: Some("CDT_CHAIN_INVALID".into()),
                reason: err.to_string(),
            };
        }
        let leaf = &cdt_chain[cdt_chain.len() - 1];
        let leaf_caps: Vec<String> = leaf
            .get("capabilities")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(ToOwned::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        cdt_caps = Some(leaf_caps);
        leaf_delegate = leaf
            .get("subject")
            .and_then(|v| v.as_str())
            .unwrap_or(&consent_grant.agent_id)
            .to_string();
    }

    let effective = evaluate_effective_authority(
        platform_capabilities,
        &consent_grant.scopes,
        cdt_caps.as_deref(),
    );

    if let Some(req_cap) = required_capability {
        if !effective.iter().any(|c| c == req_cap) {
            return TwoTierDelegationResult {
                valid: false,
                effective_authority: effective,
                grantor: consent_grant.grantor.clone(),
                agent_id: consent_grant.agent_id.clone(),
                leaf_delegate,
                chain_depth,
                error_code: Some("TWO_ISSUER_AUTHORITY_DENIED".into()),
                reason: format!("Capability '{req_cap}' not in Effective Authority"),
            };
        }
    }

    TwoTierDelegationResult {
        valid: true,
        effective_authority: effective,
        grantor: consent_grant.grantor.clone(),
        agent_id: consent_grant.agent_id.clone(),
        leaf_delegate,
        chain_depth,
        error_code: None,
        reason: "ok".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::generate_keys;

    #[test]
    fn two_tier_delegation_and_two_issuer_authority() {
        let user = generate_keys();
        let orch = generate_keys();

        let grant = issue_consent_grant(
            "mailto:alice@acme.com",
            &user.private_key,
            &user.public_key,
            "creduent://acme.com/orchestrator",
            vec!["invoice.read".into(), "admin.delete".into()],
            3600,
            None,
        )
        .expect("grant");

        let cdt = sign_delegation(
            "creduent://acme.com/orchestrator",
            "creduent://acme.com/subagent",
            &["invoice.read", "audit.log"],
            None,
            &orch.private_key,
            300,
        )
        .expect("cdt");

        let mut trusted = HashMap::new();
        trusted.insert("creduent://acme.com/orchestrator".into(), orch.public_key);

        let plat = vec!["invoice.read".into(), "audit.log".into()];
        let ok = verify_two_tier_delegation(
            &grant,
            &plat,
            std::slice::from_ref(&cdt),
            &trusted,
            Some("invoice.read"),
        );
        assert!(ok.valid);
        assert_eq!(ok.effective_authority, vec!["invoice.read".to_string()]);

        let denied = verify_two_tier_delegation(
            &grant,
            &plat,
            &[cdt],
            &trusted,
            Some("admin.delete"),
        );
        assert!(!denied.valid);
        assert_eq!(
            denied.error_code.as_deref(),
            Some("TWO_ISSUER_AUTHORITY_DENIED")
        );

        let mut tampered = grant;
        tampered.scopes.push("audit.log".into());
        let bad = verify_two_tier_delegation(&tampered, &plat, &[], &trusted, None);
        assert!(!bad.valid);
        assert_eq!(bad.error_code.as_deref(), Some("GRANT_SIGNATURE_INVALID"));
    }
}
