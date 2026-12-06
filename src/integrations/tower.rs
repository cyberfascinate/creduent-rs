use crate::delegation::verify_pop_header;
use crate::ibrl::{IdentityRateLimiter, RateLimitDecision};

/// Request authentication + IBRL decision for `axum` / `tower` agent-to-agent HTTP servers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TowerAuthDecision {
    pub authenticated: bool,
    pub rate_limit: RateLimitDecision,
    pub reason: Option<String>,
}

/// Evaluates an incoming `axum` / `tower` HTTP request using PoP signature verification (`X-Creduent-PoP`) and IBRL.
#[must_use = "ignoring TowerAuthDecision may allow unauthenticated or rate-limited requests"]
#[allow(clippy::too_many_arguments)]
pub fn evaluate_tower_request(
    limiter: &IdentityRateLimiter,
    client_ip: &str,
    agent_id: Option<&str>,
    pop_header: Option<&str>,
    public_key: Option<&str>,
    method: &str,
    path: &str,
    max_skew_seconds: i64,
) -> TowerAuthDecision {
    let authenticated = match (agent_id, pop_header, public_key) {
        (Some(_), Some(hdr), Some(pk)) => {
            verify_pop_header(hdr, method, path, pk, max_skew_seconds)
        }
        _ => false,
    };

    let bucket_key = if authenticated {
        agent_id.unwrap_or(client_ip)
    } else {
        client_ip
    };

    let rate_limit = limiter.check(bucket_key, authenticated);
    let reason = if !rate_limit.allowed {
        Some(format!(
            "rate limit exceeded for tier '{}'",
            rate_limit.tier
        ))
    } else if agent_id.is_some() && !authenticated {
        Some("invalid or missing Proof-of-Possession signature".into())
    } else {
        None
    };

    TowerAuthDecision {
        authenticated,
        rate_limit,
        reason,
    }
}
