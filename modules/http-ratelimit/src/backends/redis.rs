//! Redis/Valkey distributed token-bucket backend.
//!
//! Implements the same token-bucket semantics as the in-memory backend via
//! an atomic Lua script, so multiple Ferron instances share the same limits.
//! All Redis I/O runs on the secondary Tokio runtime (the `redis` crate
//! requires Tokio); callers on primary `zincio` threads are bridged via the
//! captured handle in `super::runtime`.

use std::time::Duration;

use super::RateLimitDecision;
use super::runtime::try_get_secondary_handle;

/// Failure of a Redis/Valkey backend operation.
#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum RedisBackendError {
    /// The `rate_limit_backend` block selects Redis without a `url`.
    MissingUrl,
    /// The configured URL does not parse.
    InvalidUrl(redis::RedisError),
    /// Opening the connection failed.
    Connect(redis::RedisError),
    /// Running the token-bucket script failed.
    Script(redis::RedisError),
    /// The operation did not finish within the configured timeout.
    Timeout,
    /// The task running the operation on the secondary runtime failed.
    Join(tokio::task::JoinError),
    /// No Tokio runtime is available to run Redis I/O on.
    NotStarted,
}

impl std::fmt::Display for RedisBackendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingUrl => {
                f.write_str("invalid rate limit backend config: missing `url` for redis backend")
            }
            Self::InvalidUrl(error) => write!(f, "invalid rate limit backend config: {error}"),
            Self::Connect(error) | Self::Script(error) => {
                write!(f, "rate limit backend unavailable: {error}")
            }
            Self::Timeout => f.write_str("rate limit backend unavailable: redis timeout"),
            Self::Join(error) => {
                write!(
                    f,
                    "rate limit backend unavailable: redis task join failed: {error}"
                )
            }
            Self::NotStarted => {
                f.write_str("rate limit backend unavailable: module not yet initialized")
            }
        }
    }
}

impl std::error::Error for RedisBackendError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            // RedisError's Display already prints the error its source()
            // returns, so skip that level to print each message once.
            Self::InvalidUrl(error) | Self::Connect(error) | Self::Script(error) => {
                error.source().and_then(std::error::Error::source)
            }
            Self::Join(error) => error.source(),
            Self::MissingUrl | Self::Timeout | Self::NotStarted => None,
        }
    }
}

/// Lua token-bucket emulation.
///
/// `KEYS[1]` = bucket hash key, `ARGV` = `capacity, refill_per_sec, now_ms, ttl_ms`.
/// Stored hash fields: `tokens` (float), `ts` (ms). Returns `{allowed, retry_after_ms}`.
const TOKEN_BUCKET_LUA: &str = r"
local key = KEYS[1]
local capacity = tonumber(ARGV[1])
local refill_rate = tonumber(ARGV[2])
local now_ms = tonumber(ARGV[3])
local ttl_ms = tonumber(ARGV[4])

local data = redis.call('HMGET', key, 'tokens', 'ts')
local tokens = tonumber(data[1])
local ts = tonumber(data[2])

if tokens == nil or ts == nil then
  tokens = capacity
  ts = now_ms
else
  local elapsed = math.max(0, now_ms - ts) / 1000.0
  tokens = math.min(capacity, tokens + elapsed * refill_rate)
  ts = now_ms
end

local allowed = 0
local retry_after_ms = 0
if tokens >= 1 then
  tokens = tokens - 1
  allowed = 1
else
  if refill_rate > 0 then
    retry_after_ms = math.ceil((1 - tokens) / refill_rate * 1000)
  else
    retry_after_ms = ttl_ms
  end
end

redis.call('HSET', key, 'tokens', tokens, 'ts', ts)
redis.call('PEXPIRE', key, ttl_ms)
return {allowed, retry_after_ms}
";

/// The token-bucket script with its SHA-1 computed once for the process.
static TOKEN_BUCKET_SCRIPT: std::sync::LazyLock<redis::Script> =
    std::sync::LazyLock::new(|| redis::Script::new(TOKEN_BUCKET_LUA));

/// Distributed backend backed by Redis or Valkey (RESP-compatible).
#[derive(Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct RedisBackend {
    client: redis::Client,
    key_prefix: String,
    timeout: Duration,
    /// Lazily-initialized shared connection manager.
    ///
    /// Clones share the same cell via `Arc`, so all backend instances built
    /// from one config reuse a single auto-reconnecting connection instead of
    /// handshaking per request. Initialization runs on the secondary Tokio
    /// runtime (see `try_consume`), where `ConnectionManager` can spawn its
    /// background task.
    manager:
        std::sync::Arc<tokio::sync::OnceCell<tokio::sync::Mutex<redis::aio::ConnectionManager>>>,
}

impl RedisBackend {
    /// Create a backend from a Redis/Valkey URL.
    ///
    /// The URL is parsed with `redis::Client::open` and supports
    /// `redis://`, `rediss://` and `valkey://` schemes. No connection is
    /// opened until the first request.
    ///
    /// # Errors
    ///
    /// Returns [`RedisBackendError::InvalidUrl`] when the URL cannot be parsed.
    pub(crate) fn new(
        url: &str,
        key_prefix: String,
        timeout: Duration,
    ) -> Result<Self, RedisBackendError> {
        let client = redis::Client::open(url).map_err(RedisBackendError::InvalidUrl)?;
        Ok(Self {
            client,
            key_prefix,
            timeout,
            manager: std::sync::Arc::new(tokio::sync::OnceCell::new()),
        })
    }

    async fn execute(
        backend: Self,
        namespaced_key: String,
        capacity: u64,
        refill_rate: f64,
        ttl_secs: u64,
    ) -> Result<RateLimitDecision, RedisBackendError> {
        let redis_key = format!("{}{}", backend.key_prefix, namespaced_key);
        let ttl_ms = i64::try_from(ttl_secs.saturating_mul(1000).max(1000)).unwrap_or(i64::MAX);
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));

        let op = async move {
            let mutex = backend
                .manager
                .get_or_try_init(|| async {
                    let manager = backend
                        .client
                        .get_connection_manager()
                        .await
                        .map_err(RedisBackendError::Connect)?;
                    Ok::<_, RedisBackendError>(tokio::sync::Mutex::new(manager))
                })
                .await?;
            let mut guard = mutex.lock().await;
            let invoke_result: Result<(i32, i64), _> = TOKEN_BUCKET_SCRIPT
                .key(redis_key)
                .arg(i64::try_from(capacity).unwrap_or(i64::MAX))
                .arg(refill_rate)
                .arg(now_ms)
                .arg(ttl_ms)
                .invoke_async(&mut *guard)
                .await;
            drop(guard);
            let (allowed, retry_after_ms) = invoke_result.map_err(RedisBackendError::Script)?;
            Ok(if allowed == 1 {
                RateLimitDecision::Allowed
            } else {
                RateLimitDecision::Denied {
                    retry_after_secs: ferron_core::cast::i64_to_f64(retry_after_ms.max(0)) / 1000.0,
                }
            })
        };

        tokio::time::timeout(backend.timeout, op)
            .await
            .map_err(|_elapsed| RedisBackendError::Timeout)?
    }

    pub(crate) async fn try_consume(
        &self,
        key: &str,
        capacity: u64,
        refill_rate: f64,
        ttl_secs: u64,
    ) -> Result<RateLimitDecision, RedisBackendError> {
        let fut = Self::execute(
            self.clone(),
            key.to_string(),
            capacity,
            refill_rate,
            ttl_secs,
        );

        match try_get_secondary_handle() {
            Some(handle) => {
                // We are likely on a primary `zincio` thread; hop to Tokio.
                // `handle.spawn` requires `Send`, and the redis future is `Send`.

                handle.spawn(fut).await.map_err(RedisBackendError::Join)?
            }
            _ => {
                if tokio::runtime::Handle::try_current().is_ok() {
                    // Unit tests on Tokio...
                    fut.await
                } else {
                    // Backend not yet available, bailing out...
                    Err(RedisBackendError::NotStarted)
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_url() -> String {
        std::env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379/0".to_string())
    }

    async fn reachable(url: &str) -> bool {
        let Ok(client) = redis::Client::open(url) else {
            return false;
        };
        let Ok(mut con) = client.get_multiplexed_async_connection().await else {
            return false;
        };
        redis::cmd("PING")
            .query_async::<String>(&mut con)
            .await
            .is_ok()
    }

    #[test]
    fn redis_error_message_is_printed_once() {
        let refused =
            std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "connection refused");
        let error = RedisBackendError::Connect(redis::RedisError::from(refused));
        assert_eq!(
            error.to_string(),
            "rate limit backend unavailable: connection refused"
        );
        assert!(std::error::Error::source(&error).is_none());
    }

    #[tokio::test]
    async fn redis_rejects_invalid_url_at_construction() {
        let err = RedisBackend::new("not a url %%", "p:".into(), Duration::from_millis(200)).err();
        std::assert_matches!(err, Some(RedisBackendError::InvalidUrl(_)));
    }

    #[tokio::test]
    async fn redis_token_bucket_burst_then_denies() {
        let url = test_url();
        if !reachable(&url).await {
            eprintln!("skipping redis test: {url} unreachable");
            return;
        }
        let backend =
            RedisBackend::new(&url, "test:rl:burst:".into(), Duration::from_secs(2)).unwrap();
        let key = format!("k1:{}", uuid_like());
        // capacity 3, refill 10/sec
        for _ in 0..3 {
            let d = backend.try_consume(&key, 3, 10.0, 60).await.unwrap();
            assert_eq!(d, RateLimitDecision::Allowed);
        }
        let denied = backend.try_consume(&key, 3, 10.0, 60).await.unwrap();
        std::assert_matches!(
            denied,
            RateLimitDecision::Denied { retry_after_secs } if retry_after_secs > 0.0
        );
    }

    #[tokio::test]
    async fn redis_refills_over_time() {
        let url = test_url();
        if !reachable(&url).await {
            eprintln!("skipping redis test: {url} unreachable");
            return;
        }
        let backend =
            RedisBackend::new(&url, "test:rl:refill:".into(), Duration::from_secs(2)).unwrap();
        let key = format!("k2:{}", uuid_like());
        // capacity 2, refill 20/sec => ~1 token per 50ms
        assert_eq!(
            backend.try_consume(&key, 2, 20.0, 60).await.unwrap(),
            RateLimitDecision::Allowed
        );
        assert_eq!(
            backend.try_consume(&key, 2, 20.0, 60).await.unwrap(),
            RateLimitDecision::Allowed
        );
        std::assert_matches!(
            backend.try_consume(&key, 2, 20.0, 60).await.unwrap(),
            RateLimitDecision::Denied { .. }
        );
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(
            backend.try_consume(&key, 2, 20.0, 60).await.unwrap(),
            RateLimitDecision::Allowed
        );
    }

    #[tokio::test]
    async fn redis_unavailable_returns_error() {
        // Nothing listens on the port; the connection manager retries until the timeout.
        let backend = RedisBackend::new(
            "redis://127.0.0.1:6399/0",
            "test:rl:down:".into(),
            Duration::from_millis(200),
        )
        .unwrap();
        let err = backend
            .try_consume("any", 10, 10.0, 60)
            .await
            .expect_err("expected unavailable");
        std::assert_matches!(err, RedisBackendError::Timeout);
    }

    fn uuid_like() -> String {
        use std::time::{SystemTime, UNIX_EPOCH};
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        format!("{}-{}", std::process::id(), nanos)
    }
}
