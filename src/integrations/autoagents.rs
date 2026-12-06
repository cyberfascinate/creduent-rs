use serde_json::Value;

use crate::admission::{evaluate_admission, AdmissionDecision, AdmissionRequest, AdmissionResult};
use crate::delegation::verify_delegation_chain;
use std::collections::HashMap;

/// Guards multi-agent tool execution in `autoagents` (including WASM-sandboxed tools) with CDT + admission checks.
#[must_use = "ignoring autoagents handoff admission decision may allow unauthorized execution"]
pub fn guard_autoagents_handoff(
    agent_doc: &Value,
    tool_name: &str,
    reversibility_class: Option<&str>,
    delegation_chain: Option<&[Value]>,
    issuer_keys: Option<&HashMap<String, String>>,
    is_registry_bound: bool,
    has_steward_approval: bool,
) -> AdmissionResult {
    let delegation_valid = match (delegation_chain, issuer_keys) {
        (Some(chain), Some(keys)) => {
            Some(verify_delegation_chain(chain, keys, Some(tool_name)).is_ok())
        }
        (Some(_), None) => Some(false),
        (None, _) => None,
    };

    evaluate_admission(&AdmissionRequest {
        agent: agent_doc,
        tool_name,
        reversibility_class,
        observed_tools: None,
        is_registry_bound,
        require_dnssec: false,
        has_steward_approval,
        delegation_valid,
    })
}

pub fn is_autoagents_handoff_allowed(res: &AdmissionResult) -> bool {
    res.decision == AdmissionDecision::Allow
}
