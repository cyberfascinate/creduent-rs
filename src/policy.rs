use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyEffect {
    Allow,
    Deny,
    RequireApproval,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRule {
    pub id: String,
    pub effect: PolicyEffect,
    pub actions: Vec<String>,
    #[serde(default)]
    pub allowed_methods: Vec<String>,
    #[serde(default)]
    pub required_capabilities: Vec<String>,
    #[serde(default)]
    pub max_reversibility: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentPolicyObject {
    pub policy_id: String,
    pub version: String,
    pub default_effect: PolicyEffect,
    pub require_http_signature: bool,
    pub require_delegation: bool,
    pub min_trust_level: String,
    #[serde(default)]
    pub allowed_namespaces: Vec<String>,
    #[serde(default)]
    pub denied_agents: Vec<String>,
    #[serde(default)]
    pub rules: Vec<PolicyRule>,
}

impl Default for AgentPolicyObject {
    fn default() -> Self {
        Self {
            policy_id: "default".into(),
            version: "1.0".into(),
            default_effect: PolicyEffect::Deny,
            require_http_signature: false,
            require_delegation: false,
            min_trust_level: "unverified".into(),
            allowed_namespaces: Vec::new(),
            denied_agents: Vec::new(),
            rules: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyContext {
    pub agent_id: String,
    pub action: String,
    pub method: String,
    pub trust_level: String,
    pub http_signature_valid: bool,
    pub delegation_valid: bool,
    pub effective_capabilities: Vec<String>,
    pub reversibility: String,
}

impl Default for PolicyContext {
    fn default() -> Self {
        Self {
            agent_id: String::new(),
            action: String::new(),
            method: "POST".into(),
            trust_level: "unverified".into(),
            http_signature_valid: false,
            delegation_valid: false,
            effective_capabilities: Vec::new(),
            reversibility: "read-only".into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDecision {
    pub decision: PolicyEffect,
    pub reason: String,
    pub reason_code: String,
    pub matched_rule_id: Option<String>,
}

fn trust_rank(level: &str) -> i32 {
    match level.to_ascii_lowercase().as_str() {
        "unverified" => 0,
        "verified" => 1,
        "trusted" => 2,
        _ => -1,
    }
}

fn reversibility_rank(rev: &str) -> i32 {
    match rev.to_ascii_lowercase().as_str() {
        "read-only" => 0,
        "reversible" => 1,
        "external-reversible" => 2,
        "irreversible" => 3,
        _ => 3,
    }
}

fn extract_namespace(agent_id: &str) -> String {
    let rest = agent_id
        .split_once("://")
        .map(|(_, r)| r)
        .unwrap_or(agent_id);
    rest.split(['/', '#', '?'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

fn namespace_matches(ns: &str, patterns: &[String]) -> bool {
    for pat in patterns {
        let p = pat.trim().to_ascii_lowercase();
        if p == "*" || p == ns {
            return true;
        }
        if let Some(suffix) = p.strip_prefix("*.") {
            let dot_suffix = format!(".{suffix}");
            if ns.ends_with(&dot_suffix) && ns.len() > dot_suffix.len() {
                return true;
            }
        }
    }
    false
}

fn action_matches(action: &str, patterns: &[String]) -> bool {
    for pat in patterns {
        if pat == "*" || pat == action {
            return true;
        }
        if let Some(prefix) = pat.strip_suffix('*') {
            if action.starts_with(prefix) {
                return true;
            }
        }
    }
    false
}

/// Evaluate an `AgentPolicyObject` (APO) in-process per CREDUENT-014.
pub fn evaluate_policy(policy: &AgentPolicyObject, context: &PolicyContext) -> PolicyDecision {
    if policy.denied_agents.iter().any(|a| a == &context.agent_id) {
        return PolicyDecision {
            decision: PolicyEffect::Deny,
            reason: format!("Agent '{}' is explicitly denied.", context.agent_id),
            reason_code: "POLICY_AGENT_DENIED".into(),
            matched_rule_id: None,
        };
    }

    if policy.require_http_signature && !context.http_signature_valid {
        return PolicyDecision {
            decision: PolicyEffect::Deny,
            reason: "Verified CREDUENT-015 HTTP message signature is required.".into(),
            reason_code: "POLICY_HTTP_SIG_REQUIRED".into(),
            matched_rule_id: None,
        };
    }

    if policy.require_delegation && !context.delegation_valid {
        return PolicyDecision {
            decision: PolicyEffect::Deny,
            reason: "Verified CREDUENT-007 delegation or consent grant is required.".into(),
            reason_code: "POLICY_DELEGATION_REQUIRED".into(),
            matched_rule_id: None,
        };
    }

    if trust_rank(&context.trust_level) < trust_rank(&policy.min_trust_level) {
        return PolicyDecision {
            decision: PolicyEffect::Deny,
            reason: format!(
                "Trust level '{}' below required '{}'.",
                context.trust_level, policy.min_trust_level
            ),
            reason_code: "POLICY_TRUST_LEVEL_INSUFFICIENT".into(),
            matched_rule_id: None,
        };
    }

    if !policy.allowed_namespaces.is_empty() {
        let ns = extract_namespace(&context.agent_id);
        if !namespace_matches(&ns, &policy.allowed_namespaces) {
            return PolicyDecision {
                decision: PolicyEffect::Deny,
                reason: format!("Namespace '{ns}' is not in allowed_namespaces."),
                reason_code: "POLICY_NAMESPACE_DENIED".into(),
                matched_rule_id: None,
            };
        }
    }

    let req_method = context.method.to_ascii_uppercase();
    let cap_set: HashSet<&str> = context
        .effective_capabilities
        .iter()
        .map(String::as_str)
        .collect();
    let ctx_rev = reversibility_rank(&context.reversibility);

    for rule in &policy.rules {
        if !action_matches(&context.action, &rule.actions) {
            continue;
        }
        if !rule.allowed_methods.is_empty()
            && !rule
                .allowed_methods
                .iter()
                .any(|m| m.eq_ignore_ascii_case(&req_method))
        {
            continue;
        }

        if !rule.required_capabilities.is_empty() {
            let missing: Vec<&str> = rule
                .required_capabilities
                .iter()
                .map(String::as_str)
                .filter(|c| !cap_set.contains(c))
                .collect();
            if !missing.is_empty() {
                return PolicyDecision {
                    decision: PolicyEffect::Deny,
                    reason: format!("Missing required capabilities: {}.", missing.join(", ")),
                    reason_code: "POLICY_CAPABILITY_MISSING".into(),
                    matched_rule_id: Some(rule.id.clone()),
                };
            }
        }

        if let Some(ref max_rev) = rule.max_reversibility {
            if ctx_rev > reversibility_rank(max_rev) {
                return PolicyDecision {
                    decision: PolicyEffect::Deny,
                    reason: format!(
                        "Reversibility '{}' exceeds rule ceiling '{max_rev}'.",
                        context.reversibility
                    ),
                    reason_code: "POLICY_REVERSIBILITY_EXCEEDED".into(),
                    matched_rule_id: Some(rule.id.clone()),
                };
            }
        }

        let code = match rule.effect {
            PolicyEffect::Allow => "POLICY_RULE_ALLOW",
            PolicyEffect::Deny => "POLICY_RULE_DENY",
            PolicyEffect::RequireApproval => "POLICY_RULE_REQUIRE_APPROVAL",
        };
        return PolicyDecision {
            decision: rule.effect,
            reason: format!("Matched rule '{}'.", rule.id),
            reason_code: code.into(),
            matched_rule_id: Some(rule.id.clone()),
        };
    }

    if policy.default_effect == PolicyEffect::Allow {
        PolicyDecision {
            decision: PolicyEffect::Allow,
            reason: "No rule matched; default_effect is allow.".into(),
            reason_code: "POLICY_DEFAULT_ALLOW".into(),
            matched_rule_id: None,
        }
    } else {
        PolicyDecision {
            decision: PolicyEffect::Deny,
            reason: "No rule matched; default_effect is deny.".into(),
            reason_code: "POLICY_DEFAULT_DENY".into(),
            matched_rule_id: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluate_policy_enforces_gates_and_rules() {
        let policy = AgentPolicyObject {
            policy_id: "gateway-apo-1".into(),
            require_http_signature: true,
            require_delegation: true,
            min_trust_level: "verified".into(),
            allowed_namespaces: vec!["acme.com".into()],
            denied_agents: vec!["creduent://acme.com/rogue".into()],
            rules: vec![
                PolicyRule {
                    id: "allow-invoice-read".into(),
                    effect: PolicyEffect::Allow,
                    actions: vec!["invoice.read".into(), "health.*".into()],
                    allowed_methods: vec!["GET".into(), "POST".into()],
                    required_capabilities: vec!["invoice.read".into()],
                    max_reversibility: Some("read-only".into()),
                },
                PolicyRule {
                    id: "approve-payment".into(),
                    effect: PolicyEffect::RequireApproval,
                    actions: vec!["payment.*".into()],
                    allowed_methods: vec!["POST".into()],
                    required_capabilities: vec!["payment.send".into()],
                    max_reversibility: Some("external-reversible".into()),
                },
            ],
            ..Default::default()
        };

        let ok = evaluate_policy(
            &policy,
            &PolicyContext {
                agent_id: "creduent://acme.com/orchestrator".into(),
                action: "invoice.read".into(),
                method: "POST".into(),
                trust_level: "verified".into(),
                http_signature_valid: true,
                delegation_valid: true,
                effective_capabilities: vec!["invoice.read".into()],
                reversibility: "read-only".into(),
            },
        );
        assert_eq!(ok.decision, PolicyEffect::Allow);
        assert_eq!(ok.matched_rule_id.as_deref(), Some("allow-invoice-read"));

        let no_sig = evaluate_policy(
            &policy,
            &PolicyContext {
                agent_id: "creduent://acme.com/orchestrator".into(),
                action: "invoice.read".into(),
                http_signature_valid: false,
                delegation_valid: true,
                trust_level: "verified".into(),
                ..Default::default()
            },
        );
        assert_eq!(no_sig.decision, PolicyEffect::Deny);
        assert_eq!(no_sig.reason_code, "POLICY_HTTP_SIG_REQUIRED");

        let approval = evaluate_policy(
            &policy,
            &PolicyContext {
                agent_id: "creduent://acme.com/orchestrator".into(),
                action: "payment.transfer".into(),
                method: "POST".into(),
                trust_level: "trusted".into(),
                http_signature_valid: true,
                delegation_valid: true,
                effective_capabilities: vec!["payment.send".into()],
                reversibility: "external-reversible".into(),
            },
        );
        assert_eq!(approval.decision, PolicyEffect::RequireApproval);
        assert_eq!(approval.matched_rule_id.as_deref(), Some("approve-payment"));
    }
}
