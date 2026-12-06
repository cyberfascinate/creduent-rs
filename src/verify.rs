use chrono::{DateTime, Utc};
use serde_json::Value;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use url::Url;

use crate::crypto::{compute_next_key_hash, compute_tool_schema_hash, verify_signature};
use crate::error::{CreduentError, Result};
use crate::types::{AgentProtocol, VerifyResult};

/// Returns `true` if the IP address is loopback, private, link-local, unspecified, or metadata-reserved.
#[must_use]
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_v4(v4),
        IpAddr::V6(v6) => is_blocked_v6(v6),
    }
}

fn is_blocked_v4(v4: Ipv4Addr) -> bool {
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_multicast()
        || v4.is_broadcast()
        // CGNAT 100.64.0.0/10
        || (v4.octets()[0] == 100 && (v4.octets()[1] & 0b1100_0000) == 0b0100_0000)
}

fn is_blocked_v6(v6: Ipv6Addr) -> bool {
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_blocked_v4(mapped);
    }
    let seg0 = v6.segments()[0];
    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        // ULA fc00::/7
        || (seg0 & 0xfe00) == 0xfc00
        // Link-local fe80::/10
        || (seg0 & 0xffc0) == 0xfe80
}

/// Enforces HTTPS and blocks localhost, private/metadata IPs, and path traversal for outbound fetches.
#[must_use = "ignoring SSRF check result may allow unsafe outbound requests"]
pub fn assert_safe_target_url(raw_url: &str) -> Result<Url> {
    let parsed = Url::parse(raw_url)?;
    if parsed.scheme() != "https" {
        return Err(CreduentError::SsrfBlocked(format!(
            "unsupported URL scheme '{}'; expected 'https'",
            parsed.scheme()
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(CreduentError::SsrfBlocked(
            "URL userinfo (user:pass@) is not allowed".into(),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| CreduentError::SsrfBlocked("missing URL host".into()))?;
    let host_lower = host.to_ascii_lowercase();
    if host_lower == "localhost"
        || host_lower.ends_with(".localhost")
        || host_lower.ends_with(".local")
        || host_lower.ends_with(".internal")
        || host_lower == "metadata.google.internal"
    {
        return Err(CreduentError::SsrfBlocked(format!(
            "blocked internal hostname '{host}'"
        )));
    }
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
        if is_blocked_ip(ip) {
            return Err(CreduentError::SsrfBlocked(format!(
                "blocked private/link-local IP '{ip}'"
            )));
        }
    }
    if parsed.path().contains("..") {
        return Err(CreduentError::PathTraversal(parsed.path().to_string()));
    }
    Ok(parsed)
}

/// Resolves a `creduent://` URI, `agent://` URI, domain, or HTTPS URL into candidate discovery URLs.
/// Prioritizes `/.well-known/creduent.json` and falls back to `/.well-known/agent.json`.
pub fn resolve_target_urls(target: &str) -> Result<Vec<String>> {
    if target.contains("..") {
        return Err(CreduentError::PathTraversal(
            "path traversal sequences are not allowed".into(),
        ));
    }

    if target.starts_with("https://") || target.starts_with("http://") {
        let safe = assert_safe_target_url(target)?;
        return Ok(vec![safe.to_string()]);
    }

    let domain = if let Some(rest) = target
        .strip_prefix("creduent://")
        .or_else(|| target.strip_prefix("agent://"))
    {
        let ns = rest.split('/').next().unwrap_or("");
        if ns.is_empty() {
            return Err(CreduentError::InvalidSchema(
                "missing namespace in agent URI".into(),
            ));
        }
        ns
    } else {
        target.trim_end_matches('/')
    };

    if domain.is_empty() || domain.contains('/') || domain.contains('\\') || domain.contains('?') {
        return Err(CreduentError::PathTraversal(format!(
            "invalid target domain '{target}'"
        )));
    }

    let primary = format!("https://{domain}/.well-known/creduent.json");
    let fallback = format!("https://{domain}/.well-known/agent.json");
    assert_safe_target_url(&primary)?;
    assert_safe_target_url(&fallback)?;
    Ok(vec![primary, fallback])
}

fn is_sha256_prefixed_hex(val: &str) -> bool {
    let Some(hex) = val.strip_prefix("sha256:") else {
        return false;
    };
    hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn fail_result(
    agent_id: String,
    endpoint: String,
    capabilities: Vec<String>,
    reason: impl Into<String>,
    doc: Value,
) -> VerifyResult {
    VerifyResult {
        valid: false,
        agent_id,
        public_key: String::new(),
        endpoint,
        capabilities,
        dnssec_verified: false,
        protocol: None,
        next_key_hash: None,
        tool_schema_hash: None,
        reason: Some(reason.into()),
        document: Some(doc),
    }
}

/// Verifies a parsed Creduent manifest JSON document (`v1.0`/`v1.1` or `v2.0`).
/// Pass `expected_target` (e.g. `Some("creduent://org/bot")`) to enforce cross-namespace spoofing checks.
#[must_use = "ignoring verify_document result may accept unverified or spoofed agents"]
pub fn verify_document(doc: &Value, expected_target: Option<&str>) -> VerifyResult {
    let Some(obj) = doc.as_object() else {
        return fail_result(
            String::new(),
            String::new(),
            vec![],
            "Document must be a JSON object",
            doc.clone(),
        );
    };

    let version = obj.get("version").and_then(Value::as_str).unwrap_or("1.0");

    let (agent_id, owner, endpoint, capabilities, next_key_hash, tool_schema_hash, candidate_keys) =
        if version == "2.0" {
            let Some(identity) = obj.get("identity").and_then(Value::as_object) else {
                return fail_result(
                    String::new(),
                    String::new(),
                    vec![],
                    "Missing identity block in v2.0 document",
                    doc.clone(),
                );
            };
            let Some(policy) = obj.get("policy").and_then(Value::as_object) else {
                return fail_result(
                    String::new(),
                    String::new(),
                    vec![],
                    "Missing policy block in v2.0 document",
                    doc.clone(),
                );
            };

            let aid = identity
                .get("agent_id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let own = identity
                .get("owner")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let ep = identity
                .get("endpoint")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let caps: Vec<String> = policy
                .get("capabilities")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(String::from)
                        .collect()
                })
                .unwrap_or_default();

            let nkh = identity
                .get("next_key_hash")
                .or_else(|| obj.get("next_key_hash"))
                .cloned();
            let tsh = policy
                .get("tool_schema_hash")
                .or_else(|| obj.get("tool_schema_hash"))
                .cloned();

            let Some(keys_arr) = identity.get("keys").and_then(Value::as_array) else {
                return fail_result(
                    aid,
                    ep,
                    caps,
                    "Missing identity.keys array in v2.0 document",
                    doc.clone(),
                );
            };
            let now = Utc::now();
            let mut active_keys = Vec::new();
            let mut expired_or_malformed = false;
            for k in keys_arr {
                let status = k.get("status").and_then(Value::as_str).unwrap_or("");
                if status != "active" {
                    continue;
                }
                let key_type = k.get("type").and_then(Value::as_str).unwrap_or("ed25519");
                if key_type != "ed25519" {
                    continue;
                }
                if let Some(exp_val) = k.get("expires_at") {
                    let Some(exp_str) = exp_val.as_str() else {
                        expired_or_malformed = true;
                        continue;
                    };
                    match DateTime::parse_from_rfc3339(exp_str) {
                        Ok(dt) if dt.with_timezone(&Utc) > now => {}
                        _ => {
                            expired_or_malformed = true;
                            continue;
                        }
                    }
                }
                if let Some(pk) = k.get("public_key").and_then(Value::as_str) {
                    active_keys.push(pk.to_string());
                }
            }
            if active_keys.is_empty() {
                let msg = if expired_or_malformed {
                    "All active keys are expired or have malformed expires_at"
                } else {
                    "No active keys in v2.0 document"
                };
                return fail_result(aid, ep, caps, msg, doc.clone());
            }

            (aid, own, ep, caps, nkh, tsh, active_keys)
        } else {
            let aid = obj
                .get("agent_id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let own = obj
                .get("owner")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let ep = obj
                .get("endpoint")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let pk = obj
                .get("public_key")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let caps: Vec<String> = obj
                .get("capabilities")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(String::from)
                        .collect()
                })
                .unwrap_or_default();
            let nkh = obj.get("next_key_hash").cloned();
            let tsh = obj.get("tool_schema_hash").cloned();
            (
                aid,
                own,
                ep,
                caps,
                nkh,
                tsh,
                if pk.is_empty() { vec![] } else { vec![pk] },
            )
        };

    if agent_id.is_empty() || owner.is_empty() || endpoint.is_empty() || candidate_keys.is_empty() {
        return fail_result(
            agent_id,
            endpoint,
            capabilities,
            "Missing required fields",
            doc.clone(),
        );
    }

    if !owner.starts_with("mailto:") && !owner.starts_with("https://") {
        return fail_result(
            agent_id,
            endpoint,
            capabilities,
            format!(
                "Invalid owner scheme: '{owner}'. Owner must start with 'mailto:' or 'https://'"
            ),
            doc.clone(),
        );
    }

    if let Some(target) = expected_target {
        if (target.starts_with("creduent://") || target.starts_with("agent://"))
            && agent_id != target
        {
            return fail_result(
                agent_id.clone(),
                endpoint,
                capabilities,
                format!("Cross-Namespace Spoofing Detected: Document claims agent_id '{agent_id}' but target was '{target}'"),
                doc.clone(),
            );
        }
    }

    let protocol = match obj.get("protocol") {
        None => None,
        Some(val) => {
            let Some(p) = val.as_str() else {
                return fail_result(
                    agent_id,
                    endpoint,
                    capabilities,
                    "Invalid protocol: expected string",
                    doc.clone(),
                );
            };
            if !AgentProtocol::ALL.contains(&p) {
                return fail_result(
                    agent_id,
                    endpoint,
                    capabilities,
                    format!(
                        "Invalid protocol: '{p}'. Must be one of: {}",
                        AgentProtocol::ALL.join(", ")
                    ),
                    doc.clone(),
                );
            }
            Some(p.to_string())
        }
    };

    let parsed_nkh = match next_key_hash {
        None => None,
        Some(val) => {
            let Some(s) = val.as_str() else {
                return fail_result(
                    agent_id,
                    endpoint,
                    capabilities,
                    "Invalid next_key_hash format: expected 'sha256:<64-lowercase-hex>'",
                    doc.clone(),
                );
            };
            if !is_sha256_prefixed_hex(s) {
                return fail_result(
                    agent_id,
                    endpoint,
                    capabilities,
                    "Invalid next_key_hash format: expected 'sha256:<64-lowercase-hex>'",
                    doc.clone(),
                );
            }
            Some(s.to_string())
        }
    };

    let parsed_tsh = match tool_schema_hash {
        None => None,
        Some(val) => {
            let Some(s) = val.as_str() else {
                return fail_result(
                    agent_id,
                    endpoint,
                    capabilities,
                    "Invalid tool_schema_hash format: expected 'sha256:<64-lowercase-hex>'",
                    doc.clone(),
                );
            };
            if !is_sha256_prefixed_hex(s) {
                return fail_result(
                    agent_id,
                    endpoint,
                    capabilities,
                    "Invalid tool_schema_hash format: expected 'sha256:<64-lowercase-hex>'",
                    doc.clone(),
                );
            }
            Some(s.to_string())
        }
    };

    let Some(signature) = obj.get("signature").and_then(Value::as_str) else {
        return fail_result(
            agent_id,
            endpoint,
            capabilities,
            "No signature present",
            doc.clone(),
        );
    };

    for pub_key in &candidate_keys {
        if verify_signature(doc, signature, pub_key) {
            return VerifyResult {
                valid: true,
                agent_id,
                public_key: pub_key.clone(),
                endpoint,
                capabilities,
                dnssec_verified: false,
                protocol,
                next_key_hash: parsed_nkh,
                tool_schema_hash: parsed_tsh,
                reason: None,
                document: Some(doc.clone()),
            };
        }
    }

    fail_result(
        agent_id,
        endpoint,
        capabilities,
        "Ed25519 signature verification failed",
        doc.clone(),
    )
}

/// Verifies cryptographic key-rotation continuity from `previous_doc` (`next_key_hash`) to `rotated_doc`.
#[must_use = "ignoring key rotation verification result may allow uncommitted key takeover"]
pub fn verify_key_rotation(
    previous_doc: &Value,
    rotated_doc: &Value,
) -> std::result::Result<(), String> {
    let prev = verify_document(previous_doc, None);
    if !prev.valid {
        return Err(format!(
            "Previous document invalid: {}",
            prev.reason.unwrap_or_else(|| "unknown error".into())
        ));
    }
    let Some(committed_hash) = prev.next_key_hash else {
        return Err("Previous document has no next_key_hash commitment".into());
    };

    let rot = verify_document(rotated_doc, None);
    if !rot.valid {
        return Err(format!(
            "Rotated document invalid: {}",
            rot.reason.unwrap_or_else(|| "unknown error".into())
        ));
    }
    if prev.agent_id != rot.agent_id {
        return Err(format!(
            "Agent ID mismatch across rotation: '{}' != '{}'",
            prev.agent_id, rot.agent_id
        ));
    }

    let rotated_hash = compute_next_key_hash(&rot.public_key).map_err(|e| e.to_string())?;
    if rotated_hash != committed_hash {
        return Err(format!(
            "Key rotation rejected: rotated public key hash '{rotated_hash}' does not match committed next_key_hash '{committed_hash}'"
        ));
    }
    Ok(())
}

/// Verifies `observed_tools` against the pinned `tool_schema_hash` in `doc` (`MCP03` rug-pull protection).
#[must_use = "ignoring tool schema pin verification result may allow MCP tool poisoning"]
pub fn verify_tool_schema_pin(
    doc: &Value,
    observed_tools: &Value,
) -> std::result::Result<(), String> {
    let res = verify_document(doc, None);
    if !res.valid {
        return Err(format!(
            "Document invalid: {}",
            res.reason.unwrap_or_else(|| "unknown error".into())
        ));
    }
    let Some(pinned) = res.tool_schema_hash else {
        return Err("Document has no tool_schema_hash pin".into());
    };
    let observed_hash = compute_tool_schema_hash(observed_tools).map_err(|e| e.to_string())?;
    if observed_hash != pinned {
        return Err(format!(
            "Tool schema pin mismatch: observed '{observed_hash}' != pinned '{pinned}'"
        ));
    }
    Ok(())
}
