//! Pluggable rate limiting backends.
//!
//! The in-memory backend (`memory`) preserves the original single-node
//! token-bucket behavior. The Redis backend (`redis`) provides distributed
//! limiting over Redis or Valkey via an atomic Lua token-bucket script.
//!
//! [`RateLimitBackendKind`] holds the configured backend; the pipeline stage
//! matches on it and calls each backend's own methods.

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

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use memory::MemoryBackend;
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use redis::RedisBackend;

/// Outcome of a single token-bucket consume attempt.
#[derive(Debug, Clone, Copy, PartialEq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct RateLimitDecision {
    /// Whether the request is allowed.
    pub allowed: bool,
    /// Seconds until a token is available (meaningful when denied).
    pub retry_after_secs: f64,
}

/// Backend failure modes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum BackendError {
    /// In-memory registry at `max_buckets` capacity (backpressure).
    AtCapacity,
    /// Distributed backend unreachable/timed out.
    Unavailable(String),
    /// Invalid backend configuration.
    Config(String),
}

impl std::fmt::Display for BackendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AtCapacity => write!(f, "rate limit registry at capacity"),
            Self::Unavailable(msg) => write!(f, "rate limit backend unavailable: {msg}"),
            Self::Config(msg) => write!(f, "invalid rate limit backend config: {msg}"),
        }
    }
}

impl std::error::Error for BackendError {}

/// Configured backend selected per request scope.
#[derive(Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum RateLimitBackendKind {
    /// Single-node `DashMap` backend.
    Memory(MemoryBackend),
    /// Distributed Redis/Valkey backend.
    Redis(RedisBackend),
}
