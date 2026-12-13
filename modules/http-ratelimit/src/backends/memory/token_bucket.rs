//! Token bucket algorithm for rate limiting.
//!
//! Each bucket has a capacity (max tokens) and a refill rate (tokens per second).
//! Tokens are lazily refilled on access, no background timer is needed.

use std::sync::Arc;
use std::time::Instant;

use ferron_core::cast::u64_to_f64;

/// A single token bucket (not thread-safe).
///
/// Uses floating-point tokens to support fractional refill rates.
/// Tokens are refilled lazily on each `try_consume` call.
#[derive(Debug)]
struct TokenBucket {
    /// Maximum number of tokens the bucket can hold.
    capacity: u64,
    /// Current number of tokens (fractional for sub-token refill).
    tokens: f64,
    /// Tokens added per second.
    refill_rate: f64,
    /// Last time tokens were refilled.
    last_refill: Instant,
}

impl TokenBucket {
    /// Create a new token bucket.
    ///
    /// The bucket starts full (`tokens == capacity`).
    #[inline]
    fn new(capacity: u64, refill_rate: f64) -> Self {
        Self {
            capacity,
            tokens: u64_to_f64(capacity),
            refill_rate,
            last_refill: Instant::now(),
        }
    }

    /// Attempt to consume `n` tokens.
    ///
    /// Refills the bucket first based on elapsed time, then attempts consumption.
    /// Returns `true` if tokens were consumed, `false` if the bucket is empty.
    #[inline]
    fn try_consume(&mut self, n: u64) -> bool {
        self.refill();
        let needed = u64_to_f64(n);
        if self.tokens >= needed {
            self.tokens -= needed;
            true
        } else {
            false
        }
    }

    /// Refill tokens based on elapsed time since last refill.
    #[inline]
    fn refill(&mut self) {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        if elapsed > 0.0 {
            let new_tokens = elapsed * self.refill_rate;
            self.tokens = (self.tokens + new_tokens).min(u64_to_f64(self.capacity));
            self.last_refill = now;
        }
    }

    /// Get the current number of available tokens (after refill).
    #[inline]
    fn available_tokens(&self) -> f64 {
        let elapsed = Instant::now()
            .duration_since(self.last_refill)
            .as_secs_f64();
        elapsed
            .mul_add(self.refill_rate, self.tokens)
            .min(u64_to_f64(self.capacity))
    }

    /// Estimate seconds until `n` tokens are available.
    #[inline]
    fn time_until_available(&self, n: u64) -> f64 {
        let current = self.available_tokens();
        let needed = u64_to_f64(n) - current;
        if needed <= 0.0 {
            0.0
        } else if self.refill_rate > 0.0 {
            needed / self.refill_rate
        } else {
            f64::INFINITY
        }
    }
}

/// Thread-safe token bucket using `parking_lot::RwLock`.
///
/// Wraps a `TokenBucket` in an `Arc<RwLock>` for cheap cloning and concurrent access.
/// Per-key rate limiting naturally shards contention across buckets,
/// so rw-lock overhead is minimal in practice.
#[derive(Clone)]
#[cfg_attr(
    not(feature = "fuzz"),
    expect(
        unreachable_pub,
        reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
    )
)]
pub struct ConcurrentTokenBucket {
    inner: Arc<tokio::sync::RwLock<TokenBucket>>,
}

impl ConcurrentTokenBucket {
    /// Create a new thread-safe token bucket.
    #[inline]
    #[must_use]
    pub(super) fn new(capacity: u64, refill_rate: f64) -> Self {
        Self {
            inner: Arc::new(tokio::sync::RwLock::new(TokenBucket::new(
                capacity,
                refill_rate,
            ))),
        }
    }

    /// Attempt to consume `n` tokens. Returns `true` on success.
    #[inline]
    #[cfg_attr(
        not(feature = "fuzz"),
        expect(
            unreachable_pub,
            reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
        )
    )]
    pub async fn try_consume(&self, n: u64) -> bool {
        self.inner.write().await.try_consume(n)
    }

    /// Consume `n` tokens, blocking until available. Return `true` if throttled.
    #[inline]
    #[expect(
        clippy::future_not_send,
        reason = "the throttle sleep may use zincio timers, which belong to one thread-per-core runtime and never move between threads"
    )]
    pub(super) async fn consume(&self, n: u64) -> bool {
        let mut throttled = false;
        loop {
            if self.try_consume(n).await {
                return throttled;
            }
            throttled = true;
            let wait_time = self.time_until_available(n).await;
            if wait_time > 0.0 && wait_time.is_finite() {
                sleep_for_throttle(std::time::Duration::from_secs_f64(wait_time)).await;
            } else if !wait_time.is_finite() {
                // Zero refill rate would wait forever; break to avoid hanging.
                return throttled;
            }
        }
    }

    /// Estimate seconds until `n` tokens are available.
    #[inline]
    pub(super) async fn time_until_available(&self, n: u64) -> f64 {
        self.inner.read().await.time_until_available(n)
    }
}

/// Sleep that works on both primary (`zincio`) and secondary/tests (`tokio`).
#[expect(
    clippy::future_not_send,
    reason = "the throttle sleep may use zincio timers, which belong to one thread-per-core runtime and never move between threads"
)]
async fn sleep_for_throttle(duration: std::time::Duration) {
    if tokio::runtime::Handle::try_current().is_ok() {
        tokio::time::sleep(duration).await;
    } else {
        zincio::time::sleep(duration).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;
    use std::time::Duration;

    #[test]
    fn bucket_starts_full() {
        let bucket = TokenBucket::new(10, 1.0);
        assert!(bucket.available_tokens() >= 10.0);
    }

    #[test]
    fn consumes_tokens() {
        let mut bucket = TokenBucket::new(10, 1.0);
        assert!(bucket.try_consume(5));
        assert!(bucket.available_tokens() < 6.0);
    }

    #[test]
    fn rejects_when_empty() {
        let mut bucket = TokenBucket::new(2, 0.0); // zero refill rate
        assert!(bucket.try_consume(2));
        assert!(!bucket.try_consume(1));
    }

    #[test]
    fn refills_over_time() {
        let mut bucket = TokenBucket::new(10, 100.0); // 100 tokens/sec
        assert!(bucket.try_consume(10)); // drain the bucket

        // Wait for refill
        thread::sleep(Duration::from_millis(50));

        // Should have ~5 tokens refilled
        assert!(bucket.available_tokens() >= 3.0);
        assert!(bucket.try_consume(3));
    }

    #[test]
    fn capacity_is_capped() {
        let mut bucket = TokenBucket::new(5, 1000.0); // very fast refill
        thread::sleep(Duration::from_millis(10));
        bucket.refill();
        assert!(bucket.tokens <= 5.0);
    }

    #[test]
    fn time_until_available_zero_when_full() {
        let bucket = TokenBucket::new(10, 1.0);
        assert_eq!(bucket.time_until_available(5), 0.0);
    }

    #[test]
    fn time_until_available_positive_when_low() {
        let mut bucket = TokenBucket::new(10, 2.0);
        bucket.try_consume(10); // drain
        let wait = bucket.time_until_available(4);
        assert!(wait > 0.0, "expected positive wait time, got {wait}");
    }

    #[test]
    fn concurrent_bucket_exhaustion() {
        let bucket = ConcurrentTokenBucket::new(5, 0.0);
        let mut handles = Vec::new();

        for _ in 0..10 {
            let b = bucket.clone();
            handles.push(thread::spawn(move || {
                futures_executor::block_on(b.try_consume(1))
            }));
        }

        let successes: usize = handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|&s| s)
            .count();

        assert_eq!(successes, 5, "exactly 5 of 10 should succeed");
    }
}
