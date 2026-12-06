use reqwest::{redirect::Policy, Client};
use serde_json::Value;
use std::net::SocketAddr;
use std::time::Duration;

use crate::error::{CreduentError, Result};
use crate::types::{AttestationRecord, VerifyResult};
use crate::verify::{assert_safe_target_url, is_blocked_ip, resolve_target_urls, verify_document};

pub const DEFAULT_REGISTRY_URL: &str = "https://creduent.idevsec.com";

/// Resolves `host:port` via system DNS and pins the first non-blocked IP onto a redirect-blocking `reqwest::Client`.
async fn build_pinned_safe_client(raw_url: &str) -> Result<(Client, String)> {
    let parsed = assert_safe_target_url(raw_url)?;
    let host = parsed
        .host_str()
        .ok_or_else(|| CreduentError::SsrfBlocked("missing host".into()))?
        .to_string();
    let port = parsed.port_or_known_default().unwrap_or(443);

    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
        .await
        .map_err(|e| {
            CreduentError::SsrfBlocked(format!("DNS resolution failed for '{host}': {e}"))
        })?
        .collect();

    let mut safe_addr: Option<SocketAddr> = None;
    for addr in &addrs {
        if is_blocked_ip(addr.ip()) {
            return Err(CreduentError::SsrfBlocked(format!(
                "DNS resolved '{host}' to blocked private/link-local IP '{}'",
                addr.ip()
            )));
        }
        if safe_addr.is_none() {
            safe_addr = Some(*addr);
        }
    }

    let pinned = safe_addr.ok_or_else(|| {
        CreduentError::SsrfBlocked(format!("DNS returned no addresses for '{host}'"))
    })?;

    let client = Client::builder()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(10))
        .resolve(&host, pinned)
        .build()?;

    Ok((client, parsed.to_string()))
}

/// Fetches and verifies a Creduent agent manifest from a URI, domain, or HTTPS URL (`/.well-known/creduent.json` with `agent.json` fallback).
pub async fn resolve_and_verify(target: &str) -> Result<VerifyResult> {
    let urls = resolve_target_urls(target)?;

    for (idx, url) in urls.iter().enumerate() {
        let (client, safe_url) = build_pinned_safe_client(url).await?;
        let resp = client.get(&safe_url).send().await?;
        if resp.status().is_redirection() {
            return Err(CreduentError::SsrfBlocked(format!(
                "redirect blocked while fetching '{safe_url}'"
            )));
        }
        if resp.status().as_u16() == 404 && idx + 1 < urls.len() {
            continue;
        }
        if !resp.status().is_success() {
            return Err(CreduentError::AgentNotFound(format!(
                "HTTP {} from '{safe_url}'",
                resp.status()
            )));
        }
        let doc: Value = resp.json().await?;
        let expected = if target.starts_with("creduent://") || target.starts_with("agent://") {
            Some(target)
        } else {
            None
        };
        return Ok(verify_document(&doc, expected));
    }

    Err(CreduentError::AgentNotFound(target.to_string()))
}

/// Fetches an agent's attestation record from the Creduent Registry.
pub async fn resolve_agent(
    agent_id: &str,
    registry_url: Option<&str>,
) -> Result<AttestationRecord> {
    if agent_id.is_empty()
        || agent_id.contains("..")
        || agent_id.contains('?')
        || agent_id.contains('#')
        || agent_id.contains('\\')
    {
        return Err(CreduentError::PathTraversal(format!(
            "invalid agent_id '{agent_id}'"
        )));
    }
    let base = registry_url
        .unwrap_or(DEFAULT_REGISTRY_URL)
        .trim_end_matches('/');
    let encoded_id: String = url::form_urlencoded::byte_serialize(agent_id.as_bytes()).collect();
    let full_url = format!("{base}/attest/{encoded_id}");
    let (client, safe_url) = build_pinned_safe_client(&full_url).await?;

    let resp = client.get(&safe_url).send().await?;
    if resp.status().is_redirection() {
        return Err(CreduentError::SsrfBlocked(format!(
            "redirect blocked while querying registry '{safe_url}'"
        )));
    }
    if resp.status().as_u16() == 404 || resp.status().as_u16() == 410 {
        return Err(CreduentError::AgentNotFound(agent_id.to_string()));
    }
    if !resp.status().is_success() {
        return Err(CreduentError::AgentNotFound(format!(
            "registry returned HTTP {}",
            resp.status()
        )));
    }
    Ok(resp.json::<AttestationRecord>().await?)
}

/// Returns `true` if the agent holds a `verified` or `trusted` attestation in the registry.
pub async fn verify_agent(agent_id: &str, registry_url: Option<&str>) -> bool {
    match resolve_agent(agent_id, registry_url).await {
        Ok(rec) => rec.level == "verified" || rec.level == "trusted",
        Err(_) => false,
    }
}
