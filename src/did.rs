use serde_json::{json, Value};

use crate::error::{CreduentError, Result};

/// Converts a `creduent://` or `agent://` URI to a W3C DID (`did:creduent:` or `did:web:`).
pub fn agent_to_did(agent_uri: &str, method: &str) -> Result<String> {
    let stripped = agent_uri
        .strip_prefix("creduent://")
        .or_else(|| agent_uri.strip_prefix("agent://"))
        .ok_or_else(|| CreduentError::InvalidSchema(format!("invalid agent URI '{agent_uri}'")))?;
    let mut parts = stripped.splitn(2, '/');
    let namespace = parts.next().unwrap_or("");
    let name = parts.next().unwrap_or("");
    if namespace.is_empty() || name.is_empty() {
        return Err(CreduentError::InvalidSchema(format!(
            "agent URI must be <scheme>://<namespace>/<name>: '{agent_uri}'"
        )));
    }
    match method {
        "creduent" => Ok(format!("did:creduent:{namespace}:{name}")),
        "web" => Ok(format!("did:web:{namespace}:agents:{name}")),
        other => Err(CreduentError::InvalidSchema(format!(
            "unsupported DID method '{other}'; expected 'creduent' or 'web'"
        ))),
    }
}

/// Converts a `did:creduent:` or `did:web:` DID back to a `creduent://` (or `agent://`) URI.
pub fn did_to_agent(did: &str, scheme: &str) -> Result<String> {
    if scheme != "creduent" && scheme != "agent" {
        return Err(CreduentError::InvalidSchema(format!(
            "unsupported URI scheme '{scheme}'"
        )));
    }
    if let Some(rest) = did.strip_prefix("did:creduent:") {
        let mut parts = rest.splitn(2, ':');
        let ns = parts.next().unwrap_or("");
        let name = parts.next().unwrap_or("");
        if ns.is_empty() || name.is_empty() {
            return Err(CreduentError::InvalidSchema(format!(
                "invalid did:creduent '{did}'"
            )));
        }
        return Ok(format!("{scheme}://{ns}/{name}"));
    }
    if let Some(rest) = did.strip_prefix("did:web:") {
        let parts: Vec<&str> = rest.split(':').collect();
        if parts.len() >= 3 && parts[1] == "agents" {
            return Ok(format!("{scheme}://{}/{}", parts[0], parts[2..].join("/")));
        }
        if parts.len() == 2 {
            return Ok(format!("{scheme}://{}/{}", parts[0], parts[1]));
        }
        return Err(CreduentError::InvalidSchema(format!(
            "invalid did:web '{did}'"
        )));
    }
    Err(CreduentError::InvalidSchema(format!(
        "unsupported DID '{did}'"
    )))
}

/// Generates a W3C DID Core v1.0 document for a Creduent agent.
pub fn agent_to_did_document(
    agent_uri: &str,
    public_key: &str,
    endpoint: Option<&str>,
) -> Result<Value> {
    let did = agent_to_did(agent_uri, "creduent")?;
    let key_id = format!("{did}#key-1");
    let mut doc = json!({
        "@context": [
            "https://www.w3.org/ns/did/v1",
            "https://w3id.org/security/suites/ed25519-2020/v1"
        ],
        "id": did,
        "alsoKnownAs": [agent_uri],
        "verificationMethod": [{
            "id": key_id,
            "type": "Ed25519VerificationKey2020",
            "controller": did,
            "publicKeyBase64": public_key.strip_prefix("ed25519:").unwrap_or(public_key)
        }],
        "authentication": [key_id],
        "assertionMethod": [key_id]
    });
    if let Some(ep) = endpoint {
        doc["service"] = json!([{
            "id": format!("{did}#agent-endpoint"),
            "type": "CreduentAgentEndpoint",
            "serviceEndpoint": ep
        }]);
    }
    Ok(doc)
}
