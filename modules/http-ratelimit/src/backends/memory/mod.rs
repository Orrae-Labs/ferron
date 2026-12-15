//! In-memory rate limiting backend.
//!
//! This module hosts the original single-node implementation based on
//! per-key token buckets stored in a sharded `DashMap`. It is the default
//! backend and preserves the exact semantics used before distributed
//! backends were introduced.

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) mod registry;
mod token_bucket;

use registry::TokenBucketRegistry;

use super::RateLimitDecision;

/// The registry holds `max_buckets` buckets and none is stale enough to evict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct AtCapacity;

impl std::fmt::Display for AtCapacity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("rate limit registry at capacity")
    }
}

impl std::error::Error for AtCapacity {}

/// In-memory backend backed by [`TokenBucketRegistry`].
///
/// Each `MemoryBackend` instance owns one registry (i.e. one
/// `(zone, rule)` shard). Cloning shares the underlying buckets.
#[derive(Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct MemoryBackend {
    registry: TokenBucketRegistry,
}

impl MemoryBackend {
    /// Create a backend with the given bucket parameters.
    #[must_use]
    pub(crate) fn new(capacity: u64, refill_rate: f64, ttl_secs: u64, max_buckets: usize) -> Self {
        Self {
            registry: TokenBucketRegistry::new(capacity, refill_rate, ttl_secs, max_buckets),
        }
    }

    pub(crate) fn try_consume(&self, key: &str) -> Result<RateLimitDecision, AtCapacity> {
        let Some(bucket) = self.registry.get_or_create(key) else {
            return Err(AtCapacity);
        };
        Ok(match bucket.try_consume_or_wait_time(1) {
            Ok(()) => RateLimitDecision {
                allowed: true,
                retry_after_secs: 0.0,
            },
            Err(retry_after_secs) => RateLimitDecision {
                allowed: false,
                retry_after_secs,
            },
        })
    }

    /// Sleep until a token is likely available, then retry once.
    ///
    /// For memory this delegates to the bucket's blocking `consume`, which
    /// sleeps on the primary `zincio` timer.
    #[expect(
        clippy::future_not_send,
        reason = "the throttle sleep may use zincio timers, which belong to one thread-per-core runtime and never move between threads"
    )]
    pub(crate) async fn consume_throttled(&self, key: &str) -> Result<bool, AtCapacity> {
        let Some(bucket) = self.registry.get_or_create(key) else {
            return Err(AtCapacity);
        };
        let throttled = bucket.consume(1).await;
        Ok(throttled)
    }
}
