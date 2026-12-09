//! CREDUENT-012 Least-Disclosure Capability Discovery API client & projection helpers.

use serde::{Deserialize, Serialize};
use serde_json::Value;
#[cfg(feature = "http")]
use serde_json::{json, Map};

use crate::did::agent_to_did;
use crate::error::{CreduentError, Result};

#[cfg(feature = "http")]
use crate::delegation::sign_pop_header;
#[cfg(feature = "http")]
use crate::verify::assert_safe_target_url;

/// Minimal agent entry returned under `CREDUENT-012` `disclosure=minimal`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LeastDisclosureAgent {
    pub agent_id: String,
    pub did: String,
    pub trust_level: String,
    pub public_key: String,
    #[serde(default = "default_visibility")]
    pub visibility: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_capability: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_list: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registry_id: Option<String>,
}

fn default_visibility() -> String {
    "public".to_string()
}

/// Response returned by `discover_agents()` under `CREDUENT-012`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityDiscoveryResult {
    pub agents: Vec<LeastDisclosureAgent>,
    pub count: usize,
    pub disclosure: String,
    #[serde(default)]
    pub federated_nodes: Vec<Value>,
}

/// Request options for `discover_agents()`.
#[derive(Debug, Clone)]
pub struct DiscoverAgentsRequest<'a> {
    pub capability: &'a str,
    pub registry_url: Option<&'a str>,
    pub protocol: Option<&'a str>,
    pub trust_level: Option<&'a str>,
    pub disclosure: Option<&'a str>,
    pub limit: Option<usize>,
    pub federated: bool,
    pub caller_agent_id: Option<&'a str>,
    pub caller_private_key: Option<&'a str>,
    pub admin_key: Option<&'a str>,
}

/// Projects a full agent attestation JSON into a `CREDUENT-012` least-disclosure entry,
/// stripping `owner`, unrelated `capabilities`, and internal metadata.
pub fn project_least_disclosure(
    agent: &Value,
    matched_capability: Option<&str>,
    registry_id: Option<&str>,
) -> Result<LeastDisclosureAgent> {
    let agent_id = agent
        .get("agent_id")
        .and_then(Value::as_str)
        .ok_or_else(|| CreduentError::InvalidSchema("missing agent_id".into()))?
        .to_string();
    let did = if agent_id.contains("://") {
        agent_to_did(&agent_id, "creduent").unwrap_or_else(|_| agent_id.clone())
    } else {
        agent_id.clone()
    };

    let trust_level = agent
        .get("trust_level")
        .or_else(|| agent.get("level"))
        .and_then(Value::as_str)
        .unwrap_or("verified")
        .to_string();
    let public_key = agent
        .get("public_key")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let visibility = agent
        .get("visibility")
        .and_then(Value::as_str)
        .unwrap_or("public")
        .to_string();

    Ok(LeastDisclosureAgent {
        agent_id,
        did,
        trust_level,
        public_key,
        visibility,
        matched_capability: matched_capability.map(|s| s.to_string()),
        protocol: agent
            .get("protocol")
            .and_then(Value::as_str)
            .map(|s| s.to_string()),
        endpoint: agent
            .get("endpoint")
            .and_then(Value::as_str)
            .map(|s| s.to_string()),
        status_list: agent.get("status_list").cloned(),
        registry_id: registry_id
            .or_else(|| agent.get("registry_id").and_then(Value::as_str))
            .map(|s| s.to_string()),
    })
}

/// Queries a Creduent registry's `GET /agents?capability=...` endpoint under `CREDUENT-012`.
#[cfg(feature = "http")]
pub async fn discover_agents(req: &DiscoverAgentsRequest<'_>) -> Result<CapabilityDiscoveryResult> {
    let cap = req.capability.trim();
    if cap.is_empty() {
        return Err(CreduentError::InvalidSchema(
            "capability must be non-empty".into(),
        ));
    }
    let base = req
        .registry_url
        .unwrap_or("https://creduent.idevsec.com")
        .trim();
    let safe_base = assert_safe_target_url(base)?;
    let limit = req.limit.unwrap_or(50).clamp(1, 100);
    let disclosure = req.disclosure.unwrap_or("minimal");

    let mut url = url::Url::parse(&format!(
        "{}/agents",
        safe_base.as_str().trim_end_matches('/')
    ))?;
    {
        let mut qp = url.query_pairs_mut();
        qp.append_pair("capability", cap);
        qp.append_pair("disclosure", disclosure);
        qp.append_pair("limit", &limit.to_string());
        if let Some(proto) = req.protocol {
            qp.append_pair("protocol", proto.trim());
        }
        if let Some(trust) = req.trust_level {
            qp.append_pair("trust_level", trust.trim());
        }
        if req.federated {
            qp.append_pair("federated", "true");
        }
    }

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let mut builder = client.get(url).header("Accept", "application/json");
    if let Some(admin_key) = req.admin_key {
        builder = builder.header("CREDUENT-ADMIN-KEY", admin_key);
    } else if let (Some(caller_id), Some(priv_key)) = (req.caller_agent_id, req.caller_private_key)
    {
        let now_s = chrono::Utc::now().timestamp();
        let pop_sig = sign_pop_header(priv_key, "GET", "/agents", now_s)?;
        builder = builder
            .header("X-Creduent-Agent", caller_id)
            .header("X-Creduent-PoP", pop_sig)
            .header("X-Creduent-PoP-Timestamp", now_s.to_string());
    }

    let resp = builder.send().await?;
    if !resp.status().is_success() {
        return Err(CreduentError::AgentNotFound(format!(
            "HTTP {}",
            resp.status()
        )));
    }

    let payload: Value = resp.json().await?;
    if payload.is_array() {
        let mut agents = Vec::new();
        for item in payload.as_array().unwrap_or(&vec![]) {
            if let Ok(a) = serde_json::from_value::<LeastDisclosureAgent>(item.clone()) {
                agents.push(a);
            }
        }
        let count = agents.len();
        return Ok(CapabilityDiscoveryResult {
            agents,
            count,
            disclosure: disclosure.to_string(),
            federated_nodes: vec![],
        });
    }

    let obj = payload.as_object().cloned().unwrap_or_else(Map::new);
    let agents: Vec<LeastDisclosureAgent> =
        serde_json::from_value(obj.get("agents").cloned().unwrap_or_else(|| json!([])))
            .unwrap_or_default();
    let count = obj
        .get("count")
        .and_then(Value::as_u64)
        .map(|n| n as usize)
        .unwrap_or(agents.len());
    let disc = obj
        .get("disclosure")
        .and_then(Value::as_str)
        .unwrap_or(disclosure)
        .to_string();
    let federated_nodes = obj
        .get("federated_nodes")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    Ok(CapabilityDiscoveryResult {
        agents,
        count,
        disclosure: disc,
        federated_nodes,
    })
}
