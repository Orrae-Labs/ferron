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

use super::{BackendError, RateLimitDecision};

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

    pub(crate) async fn try_consume(&self, key: &str) -> Result<RateLimitDecision, BackendError> {
        let Some(bucket) = self.registry.get_or_create(key) else {
            return Err(BackendError::AtCapacity);
        };
        if bucket.try_consume(1).await {
            Ok(RateLimitDecision {
                allowed: true,
                retry_after_secs: 0.0,
            })
        } else {
            let retry_after_secs = bucket.time_until_available(1).await;
            Ok(RateLimitDecision {
                allowed: false,
                retry_after_secs,
            })
        }
    }

    /// Sleep until a token is likely available, then retry once.
    ///
    /// For memory this delegates to the bucket's blocking `consume`, which
    /// sleeps on the primary `zincio` timer.
    #[expect(
        clippy::future_not_send,
        reason = "the throttle sleep may use zincio timers, which belong to one thread-per-core runtime and never move between threads"
    )]
    pub(crate) async fn consume_throttled(&self, key: &str) -> Result<bool, BackendError> {
        let Some(bucket) = self.registry.get_or_create(key) else {
            return Err(BackendError::AtCapacity);
        };
        let throttled = bucket.consume(1).await;
        Ok(throttled)
    }
}
