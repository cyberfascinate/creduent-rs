use serde_json::{json, Value};

use crate::admission::{evaluate_admission, AdmissionDecision, AdmissionRequest, AdmissionResult};
use crate::verify::verify_document;

/// Returns a JSON tool schema compatible with `rig::completion::ToolDefinition` for verifying Creduent agents.
pub fn rig_verify_tool_definition() -> Value {
    json!({
        "name": "creduent_verify_agent",
        "description": "Verifies the cryptographic Ed25519 + RFC 8785 JCS identity and trust posture of an autonomous AI agent.",
        "parameters": {
            "type": "object",
            "properties": {
                "agent_uri": {
                    "type": "string",
                    "description": "The Creduent URI of the agent, e.g. creduent://namespace/name"
                }
            },
            "required": ["agent_uri"]
        }
    })
}

/// Evaluates whether a `rig` tool call should proceed using deterministic `evaluate_admission`.
pub fn guard_rig_tool_call(
    agent_doc: &Value,
    tool_name: &str,
    reversibility_class: Option<&str>,
    observed_tools: Option<&Value>,
    is_registry_bound: bool,
    has_steward_approval: bool,
) -> std::result::Result<AdmissionResult, String> {
    let res = evaluate_admission(&AdmissionRequest {
        agent: agent_doc,
        tool_name,
        reversibility_class,
        observed_tools,
        is_registry_bound,
        require_dnssec: false,
        has_steward_approval,
        delegation_valid: None,
    });
    match res.decision {
        AdmissionDecision::Allow => Ok(res),
        _ => Err(res.reason),
    }
}

/// Verifies a peer Rig agent manifest document directly in-process.
pub fn verify_rig_peer_manifest(
    agent_doc: &Value,
    expected_uri: Option<&str>,
) -> std::result::Result<(), String> {
    let res = verify_document(agent_doc, expected_uri);
    if res.valid {
        Ok(())
    } else {
        Err(res.reason.unwrap_or_else(|| "verification failed".into()))
    }
}
