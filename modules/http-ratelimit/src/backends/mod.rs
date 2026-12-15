//! Pluggable rate limiting backends.
//!
//! The in-memory backend (`memory`) preserves the original single-node
//! token-bucket behavior. The Redis backend (`redis`) provides distributed
//! limiting over Redis or Valkey via an atomic Lua token-bucket script.

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) mod memory;
mod redis;
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) mod runtime;
#[cfg(test)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) mod test_redis;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use memory::MemoryBackend;
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use redis::{RedisBackend, RedisBackendError};

/// Outcome of a single token-bucket consume attempt.
#[derive(Debug, Clone, Copy, PartialEq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum RateLimitDecision {
    /// A token was taken.
    Allowed,
    /// No token was available.
    Denied {
        /// Seconds until a token is available.
        retry_after_secs: f64,
    },
}
