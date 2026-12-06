use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::verify::{verify_document, verify_tool_schema_pin};

/// Reversibility classification for tool actions (`ProvenanceGuard`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReversibilityClass {
    ReadOnly = 0,
    SoftWrite = 1,
    ExternalReversible = 2,
    Irreversible = 3,
}

impl ReversibilityClass {
    pub fn parse(raw: Option<&str>) -> Self {
        match raw.unwrap_or("").trim().to_ascii_lowercase().as_str() {
            "read_only" | "readonly" | "read" => Self::ReadOnly,
            "soft_write" | "softwrite" | "write_local" => Self::SoftWrite,
            "external_reversible" => Self::ExternalReversible,
            _ => Self::Irreversible,
        }
    }
}

/// Deterministic policy decision returned by `evaluate_admission`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdmissionDecision {
    Allow,
    RequireApproval,
    Deny,
}

/// Input parameters for deterministic admission evaluation.
#[derive(Debug, Clone)]
pub struct AdmissionRequest<'a> {
    pub agent: &'a Value,
    pub tool_name: &'a str,
    pub reversibility_class: Option<&'a str>,
    pub observed_tools: Option<&'a Value>,
    pub is_registry_bound: bool,
    pub require_dnssec: bool,
    pub has_steward_approval: bool,
    pub delegation_valid: Option<bool>,
}

/// Structured admission evaluation result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmissionResult {
    pub decision: AdmissionDecision,
    pub identity_valid: bool,
    pub tool_schema_valid: bool,
    pub dnssec_valid: bool,
    pub delegation_valid: bool,
    pub reversibility: ReversibilityClass,
    pub reason: String,
}

/// Evaluates whether an agent tool invocation should be allowed, gated for human/steward approval, or denied.
#[must_use = "ignoring admission decision may allow unauthorized or irreversible tool calls"]
pub fn evaluate_admission(req: &AdmissionRequest<'_>) -> AdmissionResult {
    let verify_res = verify_document(req.agent, None);
    let rev = ReversibilityClass::parse(req.reversibility_class);

    if !verify_res.valid {
        return AdmissionResult {
            decision: AdmissionDecision::Deny,
            identity_valid: false,
            tool_schema_valid: false,
            dnssec_valid: false,
            delegation_valid: req.delegation_valid.unwrap_or(true),
            reversibility: rev,
            reason: verify_res
                .reason
                .unwrap_or_else(|| "Agent cryptographic verification failed".into()),
        };
    }

    if !req.is_registry_bound {
        return AdmissionResult {
            decision: AdmissionDecision::Deny,
            identity_valid: true,
            tool_schema_valid: false,
            dnssec_valid: verify_res.dnssec_verified,
            delegation_valid: req.delegation_valid.unwrap_or(true),
            reversibility: rev,
            reason: "Agent is not bound to an active registry attestation".into(),
        };
    }

    if req.require_dnssec && !verify_res.dnssec_verified {
        return AdmissionResult {
            decision: AdmissionDecision::Deny,
            identity_valid: true,
            tool_schema_valid: false,
            dnssec_valid: false,
            delegation_valid: req.delegation_valid.unwrap_or(true),
            reversibility: rev,
            reason: "DNSSEC verification required but AD=false".into(),
        };
    }

    if req.delegation_valid == Some(false) {
        return AdmissionResult {
            decision: AdmissionDecision::Deny,
            identity_valid: true,
            tool_schema_valid: false,
            dnssec_valid: verify_res.dnssec_verified,
            delegation_valid: false,
            reversibility: rev,
            reason: "CDT delegation chain verification failed".into(),
        };
    }

    if let Some(observed) = req.observed_tools {
        if verify_res.tool_schema_hash.is_none() {
            return AdmissionResult {
                decision: AdmissionDecision::Deny,
                identity_valid: true,
                tool_schema_valid: false,
                dnssec_valid: verify_res.dnssec_verified,
                delegation_valid: req.delegation_valid.unwrap_or(true),
                reversibility: rev,
                reason: "observed_tools supplied but manifest lacks tool_schema_hash".into(),
            };
        }
        if let Err(err) = verify_tool_schema_pin(req.agent, observed) {
            return AdmissionResult {
                decision: AdmissionDecision::Deny,
                identity_valid: true,
                tool_schema_valid: false,
                dnssec_valid: verify_res.dnssec_verified,
                delegation_valid: req.delegation_valid.unwrap_or(true),
                reversibility: rev,
                reason: err,
            };
        }
    }

    if rev == ReversibilityClass::Irreversible && !req.has_steward_approval {
        return AdmissionResult {
            decision: AdmissionDecision::RequireApproval,
            identity_valid: true,
            tool_schema_valid: true,
            dnssec_valid: verify_res.dnssec_verified,
            delegation_valid: req.delegation_valid.unwrap_or(true),
            reversibility: rev,
            reason: format!(
                "Tool '{}' is classified as irreversible and requires steward approval",
                req.tool_name
            ),
        };
    }

    AdmissionResult {
        decision: AdmissionDecision::Allow,
        identity_valid: true,
        tool_schema_valid: true,
        dnssec_valid: verify_res.dnssec_verified,
        delegation_valid: req.delegation_valid.unwrap_or(true),
        reversibility: rev,
        reason: "All cryptographic, schema-pin, and provenance checks passed".into(),
    }
}
