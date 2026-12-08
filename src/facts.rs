//! Interoperable Agent Metadata Exporter (`NANDA AgentFacts`, `OASF`, and `W3C VC v2.0`).

use serde_json::{json, Value};

use crate::crypto::sign_document;
use crate::did::agent_to_did;
use crate::error::{CreduentError, Result};
use crate::vc::export_verifiable_credential;

/// Supported external catalog formats for `export_agent_facts()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentFactsFormat {
    Nanda,
    Oasf,
    VcV2,
}

/// Projects a Creduent manifest or attestation into `NANDA AgentFacts`, `OASF`, or `W3C VC v2.0`.
pub fn export_agent_facts(
    agent: &Value,
    format: AgentFactsFormat,
    private_key: Option<&str>,
    did_method: Option<&str>,
) -> Result<Value> {
    let method = did_method.unwrap_or("creduent");
    if format == AgentFactsFormat::VcV2 {
        return export_verifiable_credential(agent, private_key, Some(method));
    }

    let ident = agent.get("identity").and_then(Value::as_object);
    let policy = agent.get("policy").and_then(Value::as_object);

    let agent_id = agent
        .get("agent_id")
        .and_then(Value::as_str)
        .or_else(|| {
            ident
                .and_then(|i| i.get("agent_id"))
                .and_then(Value::as_str)
        })
        .ok_or_else(|| CreduentError::InvalidSchema("agent_id is required".into()))?
        .trim();
    if agent_id.is_empty() {
        return Err(CreduentError::InvalidSchema(
            "agent_id cannot be empty".into(),
        ));
    }

    let did = if agent_id.contains("://") {
        agent_to_did(agent_id, method)?
    } else {
        agent_id.to_string()
    };
    let pub_key = agent
        .get("public_key")
        .and_then(Value::as_str)
        .or_else(|| {
            ident
                .and_then(|i| i.get("keys"))
                .and_then(Value::as_array)
                .and_then(|k| k.first())
                .and_then(|k| k.get("public_key"))
                .and_then(Value::as_str)
        })
        .unwrap_or("");
    let endpoint = agent
        .get("endpoint")
        .and_then(Value::as_str)
        .or_else(|| {
            ident
                .and_then(|i| i.get("endpoint"))
                .and_then(Value::as_str)
        })
        .unwrap_or("");
    let caps: Vec<Value> = agent
        .get("capabilities")
        .or_else(|| policy.and_then(|p| p.get("capabilities")))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let protocol = agent
        .get("protocol")
        .and_then(Value::as_str)
        .or_else(|| {
            ident
                .and_then(|i| i.get("protocol"))
                .and_then(Value::as_str)
        })
        .unwrap_or("https");
    let trust_level = agent
        .get("trust_level")
        .or_else(|| agent.get("level"))
        .and_then(Value::as_str)
        .unwrap_or("verified");
    let name = agent
        .get("name")
        .and_then(Value::as_str)
        .or_else(|| ident.and_then(|i| i.get("name")).and_then(Value::as_str))
        .unwrap_or_else(|| agent_id.rsplit('/').next().unwrap_or(agent_id));
    let status_list = agent.get("status_list").cloned().unwrap_or(Value::Null);

    let out = match format {
        AgentFactsFormat::Nanda => {
            let mut obj = json!({
                "schema": "nanda:AgentFacts/v1",
                "agent_id": agent_id,
                "did": did,
                "name": name,
                "trust_level": trust_level,
                "endpoints": if endpoint.is_empty() { json!([]) } else { json!([{"protocol": protocol, "url": endpoint}]) },
                "capabilities": caps,
                "verification": {
                    "public_key": pub_key,
                    "status_list": status_list,
                }
            });
            if let Some(exp) = agent.get("expires_at") {
                if let Some(map) = obj.as_object_mut() {
                    map.insert("valid_until".to_string(), exp.clone());
                }
            }
            obj
        }
        AgentFactsFormat::Oasf => {
            let skills: Vec<Value> = caps
                .iter()
                .filter_map(Value::as_str)
                .map(|s| json!({ "name": s }))
                .collect();
            json!({
                "schema_version": "0.7.0",
                "agent_id": agent_id,
                "did": did,
                "name": name,
                "skills": skills,
                "locators": if endpoint.is_empty() { json!([]) } else { json!([{"type": protocol, "url": endpoint}]) },
                "extensions": {
                    "creduent": {
                        "public_key": pub_key,
                        "trust_level": trust_level,
                        "protocol": protocol,
                        "status_list": status_list,
                    }
                }
            })
        }
        AgentFactsFormat::VcV2 => unreachable!(),
    };

    if let Some(priv_key) = private_key {
        return sign_document(&out, priv_key);
    }
    Ok(out)
}
