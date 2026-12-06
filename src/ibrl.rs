use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MAX_BUCKET_ENTRIES: usize = 10_000;

/// Identity-Based Rate Limiter (IBRL, CREDUENT-008) separating anonymous IP buckets from verified agent tiers.
#[derive(Debug, Clone)]
pub struct IdentityRateLimiter {
    anon_limit: u32,
    verified_limit: u32,
    window: Duration,
    buckets: Arc<Mutex<HashMap<String, (u32, Instant)>>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RateLimitDecision {
    pub allowed: bool,
    pub remaining: u32,
    pub limit: u32,
    pub tier: &'static str,
}

impl IdentityRateLimiter {
    pub fn new(anon_limit: u32, verified_limit: u32, window_seconds: u64) -> Self {
        Self {
            anon_limit,
            verified_limit,
            window: Duration::from_secs(window_seconds.max(1)),
            buckets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Checks and consumes one request quota for an anonymous IP or verified agent ID.
    pub fn check(&self, key: &str, is_verified_agent: bool) -> RateLimitDecision {
        let (limit, tier) = if is_verified_agent {
            (self.verified_limit, "verified_agent")
        } else {
            (self.anon_limit, "anonymous_ip")
        };

        let bucket_key = format!("{tier}:{key}");
        let now = Instant::now();
        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= MAX_BUCKET_ENTRIES {
            map.retain(|_, (_, ts)| now.duration_since(*ts) < self.window);
        }
        let entry = map.entry(bucket_key).or_insert((0, now));
        if now.duration_since(entry.1) >= self.window {
            *entry = (0, now);
        }

        if entry.0 >= limit {
            return RateLimitDecision {
                allowed: false,
                remaining: 0,
                limit,
                tier,
            };
        }

        entry.0 += 1;
        RateLimitDecision {
            allowed: true,
            remaining: limit.saturating_sub(entry.0),
            limit,
            tier,
        }
    }
}
