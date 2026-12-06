use serde_json::Value;

use crate::admission::{evaluate_admission, AdmissionDecision, AdmissionRequest, AdmissionResult};
use crate::crypto::compute_tool_schema_hash;
use crate::error::Result;
use crate::verify::{verify_document, verify_tool_schema_pin};

/// Computes the deterministic `tool_schema_hash` (`sha256:<64-hex>`) for an `rmcp` `tools/list` payload.
pub fn pin_rmcp_tools(tools_list: &Value) -> Result<String> {
    compute_tool_schema_hash(tools_list)
}

/// Validates an MCP server manifest (`protocol: "mcp"` if present) and verifies `tools/list` against `tool_schema_hash`.
pub fn verify_rmcp_server(
    server_manifest: &Value,
    observed_tools: &Value,
) -> std::result::Result<(), String> {
    let res = verify_document(server_manifest, None);
    if !res.valid {
        return Err(res
            .reason
            .unwrap_or_else(|| "invalid MCP server manifest".into()));
    }
    if let Some(proto) = res.protocol.as_deref() {
        if proto != "mcp" {
            return Err(format!("expected protocol 'mcp', got '{proto}'"));
        }
    }
    verify_tool_schema_pin(server_manifest, observed_tools)
}

/// Admission gate for `rmcp` tool invocations (`MCP03` rug-pull + `ProvenanceGuard`).
pub fn admit_rmcp_tool_call(
    server_manifest: &Value,
    tool_name: &str,
    reversibility_class: Option<&str>,
    observed_tools: &Value,
    is_registry_bound: bool,
    has_steward_approval: bool,
) -> AdmissionResult {
    evaluate_admission(&AdmissionRequest {
        agent: server_manifest,
        tool_name,
        reversibility_class,
        observed_tools: Some(observed_tools),
        is_registry_bound,
        require_dnssec: false,
        has_steward_approval,
        delegation_valid: None,
    })
}

/// Returns `true` only when `admit_rmcp_tool_call` yields `AdmissionDecision::Allow`.
pub fn is_rmcp_tool_allowed(res: &AdmissionResult) -> bool {
    res.decision == AdmissionDecision::Allow
}
