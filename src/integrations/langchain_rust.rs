use serde_json::{json, Value};

use crate::verify::verify_document;

/// Tool descriptor compatible with `langchain-rust` tool-calling chains.
pub fn langchain_rust_verify_tool_spec() -> Value {
    json!({
        "name": "creduent_verify",
        "description": "Verify a creduent:// or agent:// cryptographic manifest before delegating a chain step.",
        "input_schema": {
            "type": "object",
            "properties": {
                "expected_uri": { "type": "string" },
                "manifest": { "type": "object" }
            },
            "required": ["manifest"]
        }
    })
}

/// Executes verification for a `langchain-rust` tool invocation.
pub fn run_langchain_rust_verify(manifest: &Value, expected_uri: Option<&str>) -> Value {
    let res = verify_document(manifest, expected_uri);
    json!({
        "valid": res.valid,
        "agent_id": res.agent_id,
        "capabilities": res.capabilities,
        "protocol": res.protocol,
        "reason": res.reason
    })
}
