use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Supported transport protocol hints for CREDUENT-001 manifests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AgentProtocol {
    Mcp,
    A2a,
    Openapi,
    Grpc,
    Ws,
}

impl AgentProtocol {
    pub const ALL: &'static [&'static str] = &["mcp", "a2a", "openapi", "grpc", "ws"];

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Mcp => "mcp",
            Self::A2a => "a2a",
            Self::Openapi => "openapi",
            Self::Grpc => "grpc",
            Self::Ws => "ws",
        }
    }
}

/// Key lifecycle status in v2.0 `keys[]` arrays.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeyStatus {
    Active,
    Revoked,
}

/// Key entry for v2.0 `creduent.json` documents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentKey {
    pub id: String,
    #[serde(rename = "type", default = "default_key_type")]
    pub key_type: String,
    pub public_key: String,
    pub status: KeyStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

fn default_key_type() -> String {
    "ed25519".to_string()
}

/// Nested `identity` block for v2.0 documents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentIdentity {
    pub agent_id: String,
    pub owner: String,
    pub endpoint: String,
    pub keys: Vec<AgentKey>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_key_hash: Option<String>,
}

/// Nested `policy` block for v2.0 documents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentPolicy {
    pub capabilities: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_schema_hash: Option<String>,
}

/// Trust verification output returned by `verify_document`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyResult {
    pub valid: bool,
    pub agent_id: String,
    pub public_key: String,
    pub endpoint: String,
    pub capabilities: Vec<String>,
    pub dnssec_verified: bool,
    pub protocol: Option<String>,
    pub next_key_hash: Option<String>,
    pub tool_schema_hash: Option<String>,
    pub reason: Option<String>,
    pub document: Option<Value>,
}

/// Generated Ed25519 keypair in Creduent `ed25519:<base64>` encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPair {
    pub private_key: String,
    pub public_key: String,
}

/// Registry attestation record returned by `/attest/{agent_id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationRecord {
    pub agent_id: String,
    pub level: String,
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub issued_at: Option<String>,
    #[serde(default)]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub signature: Option<String>,
}
