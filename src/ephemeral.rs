//! CREDUENT-013 Ephemeral Subagent Pointer creation and fail-closed verification.

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::crypto::{sign_document, verify_signature};
use crate::delegation::verify_delegation_chain;
use crate::error::{CreduentError, Result};

/// Default maximum lifetime (1 hour) for ephemeral subagent pointers.
pub const MAX_EPHEMERAL_TTL_SECONDS: i64 = 3600;

/// Input parameters for creating a `CREDUENT-013` Ephemeral Subagent Pointer.
#[derive(Debug, Clone)]
pub struct EphemeralPointerRequest<'a> {
    pub parent_agent_id: &'a str,
    pub parent_private_key: &'a str,
    pub subagent_public_key: &'a str,
    pub capabilities: &'a [&'a str],
    pub ttl_seconds: i64,
    pub nonce: Option<&'a str>,
    pub delegation_token: Option<&'a Value>,
    pub max_ttl_seconds: Option<i64>,
}

/// Input parameters for verifying a `CREDUENT-013` Ephemeral Subagent Pointer.
#[derive(Debug, Clone)]
pub struct EphemeralVerifyRequest<'a> {
    pub pointer: &'a Value,
    pub parent_public_key: &'a str,
    pub parent_capabilities: Option<&'a [&'a str]>,
    pub parent_revoked: bool,
    pub require_dnssec: bool,
    pub parent_dnssec_verified: Option<bool>,
    pub expected_subagent_id: Option<&'a str>,
    pub required_capability: Option<&'a str>,
    pub max_ttl_seconds: Option<i64>,
    pub now: Option<DateTime<Utc>>,
}

/// Verification result for an ephemeral subagent pointer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EphemeralVerifyResult {
    pub valid: bool,
    pub parent_agent_id: String,
    pub subagent_id: String,
    pub subagent_public_key: String,
    pub capabilities: Vec<String>,
    pub expires_at: String,
    pub reason: String,
}

/// Creates and signs a short-lived `CREDUENT-013` Ephemeral Subagent Pointer.
pub fn create_ephemeral_pointer(req: &EphemeralPointerRequest<'_>) -> Result<Value> {
    let parent_id = req.parent_agent_id.trim();
    if !parent_id.contains("://") {
        return Err(CreduentError::InvalidSchema(
            "parent_agent_id must be a valid Creduent URI".into(),
        ));
    }
    if !req.subagent_public_key.starts_with("ed25519:") {
        return Err(CreduentError::InvalidKey(
            "subagent_public_key must start with ed25519:".into(),
        ));
    }
    let max_ttl = req.max_ttl_seconds.unwrap_or(MAX_EPHEMERAL_TTL_SECONDS);
    if req.ttl_seconds <= 0 || req.ttl_seconds > max_ttl {
        return Err(CreduentError::InvalidSchema(format!(
            "ttl_seconds must be between 1 and {max_ttl}"
        )));
    }

    let now_dt = Utc::now();
    let exp_dt = now_dt + Duration::seconds(req.ttl_seconds);
    let nonce = req
        .nonce
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| format!("{:x}", now_dt.timestamp_nanos_opt().unwrap_or(0)));
    let base_parent = parent_id.split('#').next().unwrap_or(parent_id);

    let mut payload = json!({
        "version": "1.0",
        "type": "EphemeralSubagentPointer",
        "parent_agent_id": parent_id,
        "subagent_id": format!("{base_parent}#ephemeral:{nonce}"),
        "subagent_public_key": req.subagent_public_key.trim(),
        "capabilities": req.capabilities,
        "issued_at": now_dt.to_rfc3339_opts(SecondsFormat::Secs, true),
        "expires_at": exp_dt.to_rfc3339_opts(SecondsFormat::Secs, true),
        "ttl_seconds": req.ttl_seconds,
        "nonce": nonce,
    });
    if let (Some(cdt), Some(obj)) = (req.delegation_token, payload.as_object_mut()) {
        obj.insert("delegation_token".to_string(), cdt.clone());
    }

    sign_document(&payload, req.parent_private_key)
}

/// Verifies a `CREDUENT-013` Ephemeral Subagent Pointer fail-closed.
pub fn verify_ephemeral_pointer(req: &EphemeralVerifyRequest<'_>) -> EphemeralVerifyResult {
    let p = req.pointer;
    let parent_id = p
        .get("parent_agent_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let sub_id = p
        .get("subagent_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let sub_pub = p
        .get("subagent_public_key")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let caps: Vec<String> = p
        .get("capabilities")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();
    let exp_str = p
        .get("expires_at")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    let fail = |reason: &str| EphemeralVerifyResult {
        valid: false,
        parent_agent_id: parent_id.clone(),
        subagent_id: sub_id.clone(),
        subagent_public_key: sub_pub.clone(),
        capabilities: caps.clone(),
        expires_at: exp_str.clone(),
        reason: reason.to_string(),
    };

    if req.parent_revoked {
        return fail("Parent attestation is revoked");
    }
    if req.require_dnssec && req.parent_dnssec_verified != Some(true) {
        return fail("Parent domain DNSSEC verification required");
    }
    if p.get("type").and_then(Value::as_str) != Some("EphemeralSubagentPointer") {
        return fail("Invalid pointer type");
    }
    let base_parent = parent_id.split('#').next().unwrap_or("");
    if base_parent.is_empty() || !sub_id.starts_with(&format!("{base_parent}#ephemeral:")) {
        return fail("subagent_id must be anchored to parent_agent_id#ephemeral:");
    }
    if let Some(exp_sub) = req.expected_subagent_id {
        if sub_id != exp_sub {
            return fail("subagent_id mismatch");
        }
    }
    if !sub_pub.starts_with("ed25519:") {
        return fail("Invalid subagent_public_key");
    }

    let issued_str = p.get("issued_at").and_then(Value::as_str).unwrap_or("");
    let Ok(issued_dt) = DateTime::parse_from_rfc3339(issued_str) else {
        return fail("Invalid issued_at timestamp");
    };
    let Ok(expires_dt) = DateTime::parse_from_rfc3339(&exp_str) else {
        return fail("Invalid expires_at timestamp");
    };
    let now_dt = req.now.unwrap_or_else(Utc::now);
    if expires_dt.with_timezone(&Utc) <= now_dt {
        return fail("Ephemeral pointer expired");
    }

    let max_ttl = req.max_ttl_seconds.unwrap_or(MAX_EPHEMERAL_TTL_SECONDS);
    let ttl = (expires_dt - issued_dt).num_seconds();
    let decl_ttl = p.get("ttl_seconds").and_then(Value::as_i64);
    if ttl <= 0 || ttl > max_ttl || decl_ttl.is_some_and(|d| d <= 0 || d > max_ttl) {
        return fail(&format!(
            "Ephemeral pointer TTL exceeds maximum ({max_ttl}s)"
        ));
    }

    if let Some(parent_caps) = req.parent_capabilities {
        let allowed: HashSet<&str> = parent_caps.iter().copied().collect();
        if !allowed.contains("*") && caps.iter().any(|c| !allowed.contains(c.as_str())) {
            return fail("Privilege escalation: subagent capabilities exceed parent capabilities");
        }
    }
    if let Some(req_cap) = req.required_capability {
        if !caps.iter().any(|c| c == req_cap || c == "*") {
            return fail(&format!("Required capability '{req_cap}' missing"));
        }
    }

    let sig = p.get("signature").and_then(Value::as_str).unwrap_or("");
    if sig.is_empty() {
        return fail("Missing signature");
    }
    if !verify_signature(p, sig, req.parent_public_key) {
        return fail("Signature verification failed");
    }

    if let Some(cdt) = p.get("delegation_token") {
        let mut keys = HashMap::new();
        keys.insert(parent_id.clone(), req.parent_public_key.to_string());
        if let Err(err) =
            verify_delegation_chain(std::slice::from_ref(cdt), &keys, req.required_capability)
        {
            return fail(&format!("CDT delegation invalid: {err}"));
        }
        if let Some(del_pub) = cdt.get("delegate_public_key").and_then(Value::as_str) {
            if del_pub != sub_pub {
                return fail("CDT delegate_public_key does not match subagent_public_key");
            }
        }
    }

    EphemeralVerifyResult {
        valid: true,
        parent_agent_id: parent_id,
        subagent_id: sub_id,
        subagent_public_key: sub_pub,
        capabilities: caps,
        expires_at: exp_str,
        reason: "ok".to_string(),
    }
}

/// Resolves the parent agent via `resolve_and_verify` and verifies a `CREDUENT-013` pointer end-to-end.
#[cfg(feature = "http")]
pub async fn resolve_ephemeral_pointer(
    pointer: &Value,
    require_dnssec: bool,
    expected_subagent_id: Option<&str>,
    required_capability: Option<&str>,
) -> EphemeralVerifyResult {
    let parent_id = pointer
        .get("parent_agent_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let sub_id = pointer
        .get("subagent_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let sub_pub = pointer
        .get("subagent_public_key")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let exp_str = pointer
        .get("expires_at")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    if parent_id.is_empty() {
        return EphemeralVerifyResult {
            valid: false,
            parent_agent_id: String::new(),
            subagent_id: sub_id,
            subagent_public_key: sub_pub,
            capabilities: vec![],
            expires_at: exp_str,
            reason: "Missing parent_agent_id".to_string(),
        };
    }

    let parent_res = match crate::client::resolve_and_verify(parent_id).await {
        Ok(r) if r.valid => r,
        Ok(r) => {
            return EphemeralVerifyResult {
                valid: false,
                parent_agent_id: parent_id.to_string(),
                subagent_id: sub_id,
                subagent_public_key: sub_pub,
                capabilities: vec![],
                expires_at: exp_str,
                reason: format!(
                    "Parent verification failed: {}",
                    r.reason.as_deref().unwrap_or("invalid parent")
                ),
            };
        }
        Err(e) => {
            return EphemeralVerifyResult {
                valid: false,
                parent_agent_id: parent_id.to_string(),
                subagent_id: sub_id,
                subagent_public_key: sub_pub,
                capabilities: vec![],
                expires_at: exp_str,
                reason: format!("Parent resolution failed: {e}"),
            };
        }
    };

    let parent_pub = &parent_res.public_key;
    let cap_refs: Vec<&str> = parent_res.capabilities.iter().map(String::as_str).collect();
    verify_ephemeral_pointer(&EphemeralVerifyRequest {
        pointer,
        parent_public_key: parent_pub,
        parent_capabilities: if cap_refs.is_empty() {
            None
        } else {
            Some(&cap_refs)
        },
        parent_revoked: false,
        require_dnssec,
        parent_dnssec_verified: Some(parent_res.dnssec_verified),
        expected_subagent_id,
        required_capability,
        max_ttl_seconds: None,
        now: None,
    })
}
