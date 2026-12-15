//! Token bucket algorithm for rate limiting.
//!
//! Each bucket has a capacity (max tokens) and a refill rate (tokens per second).
//! Tokens are lazily refilled on access, no background timer is needed.

use std::sync::Arc;
use std::time::Instant;

use ferron_core::cast::u64_to_f64;
use parking_lot::Mutex;

use crate::backends::runtime::sleep_for_throttle;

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
    const fn new(capacity: u64, refill_rate: f64, now: Instant) -> Self {
        Self {
            capacity,
            tokens: u64_to_f64(capacity),
            refill_rate,
            last_refill: now,
        }
    }

    /// Attempt to consume `n` tokens.
    ///
    /// Refills the bucket first based on elapsed time, then attempts consumption.
    /// Returns `true` if tokens were consumed, `false` if the bucket is empty.
    #[inline]
    fn try_consume(&mut self, n: u64, now: Instant) -> bool {
        self.refill(now);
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
    fn refill(&mut self, now: Instant) {
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        if elapsed > 0.0 {
            let new_tokens = elapsed * self.refill_rate;
            self.tokens = (self.tokens + new_tokens).min(u64_to_f64(self.capacity));
            self.last_refill = now;
        }
    }

    /// Get the current number of available tokens (after refill).
    #[inline]
    fn available_tokens(&self, now: Instant) -> f64 {
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        elapsed
            .mul_add(self.refill_rate, self.tokens)
            .min(u64_to_f64(self.capacity))
    }

    /// Estimate seconds until `n` tokens are available.
    #[inline]
    fn time_until_available(&self, n: u64, now: Instant) -> f64 {
        let current = self.available_tokens(now);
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

/// Token bucket shared between clones behind a `parking_lot::Mutex`.
///
/// Per-key rate limiting shards contention across buckets, so the lock is
/// rarely contended.
#[derive(Clone)]
#[cfg_attr(
    not(feature = "fuzz"),
    expect(
        unreachable_pub,
        reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
    )
)]
pub struct ConcurrentTokenBucket {
    inner: Arc<Mutex<TokenBucket>>,
}

impl ConcurrentTokenBucket {
    #[inline]
    #[must_use]
    pub(super) fn new(capacity: u64, refill_rate: f64, now: Instant) -> Self {
        Self {
            inner: Arc::new(Mutex::new(TokenBucket::new(capacity, refill_rate, now))),
        }
    }

    /// Attempt to consume `n` tokens. Returns `true` on success.
    #[inline]
    #[cfg(any(test, feature = "fuzz"))]
    #[cfg_attr(
        not(feature = "fuzz"),
        expect(
            unreachable_pub,
            reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
        )
    )]
    pub fn try_consume(&self, n: u64, now: Instant) -> bool {
        self.inner.lock().try_consume(n, now)
    }

    /// Consumes `n` tokens, or returns the seconds until `n` tokens are available.
    #[inline]
    pub(super) fn try_consume_or_wait_time(&self, n: u64, now: Instant) -> Result<(), f64> {
        let mut bucket = self.inner.lock();
        if bucket.try_consume(n, now) {
            Ok(())
        } else {
            Err(bucket.time_until_available(n, now))
        }
    }

    /// Consume `n` tokens, blocking until available. Return `true` if throttled.
    #[inline]
    #[expect(
        clippy::future_not_send,
        reason = "the throttle sleep may use zincio timers, which belong to one thread-per-core runtime and never move between threads"
    )]
    pub(super) async fn consume(&self, n: u64) -> bool {
        let Err(mut wait_time) = self.try_consume_or_wait_time(n, Instant::now()) else {
            return false;
        };
        loop {
            if !wait_time.is_finite() {
                // FIXME: with a zero refill rate this reports a throttled success
                // without taking a token. The stage never gets here because its
                // rates are `NonZeroU64`, but the bucket accepts a zero rate.
                return true;
            }
            if wait_time > 0.0 {
                sleep_for_throttle(std::time::Duration::from_secs_f64(wait_time)).await;
            }
            match self.try_consume_or_wait_time(n, Instant::now()) {
                Ok(()) => return true,
                Err(next_wait_time) => wait_time = next_wait_time,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;
    use std::time::Duration;

    /// Asserts two token counts or wait times agree up to float rounding.
    fn assert_close(actual: f64, expected: f64) {
        assert!(
            (actual - expected).abs() < 1e-9,
            "expected {expected}, got {actual}"
        );
    }

    #[test]
    fn bucket_starts_full() {
        let now = Instant::now();
        let bucket = TokenBucket::new(10, 1.0, now);
        assert_close(bucket.available_tokens(now), 10.0);
    }

    #[test]
    fn consumes_tokens() {
        let now = Instant::now();
        let mut bucket = TokenBucket::new(10, 1.0, now);
        assert!(bucket.try_consume(5, now));
        assert_close(bucket.available_tokens(now), 5.0);
    }

    #[test]
    fn rejects_when_empty() {
        let now = Instant::now();
        let mut bucket = TokenBucket::new(2, 0.0, now); // zero refill rate
        assert!(bucket.try_consume(2, now));
        assert!(!bucket.try_consume(1, now));
    }

    #[test]
    fn refills_over_time() {
        // Requirement: an empty bucket regains `rate * elapsed` tokens.
        let start = Instant::now();
        let mut bucket = TokenBucket::new(10, 100.0, start); // 100 tokens/sec
        assert!(bucket.try_consume(10, start)); // drain the bucket

        let later = start + Duration::from_millis(50);
        assert_close(bucket.available_tokens(later), 5.0);
        assert!(bucket.try_consume(3, later));
        assert!(!bucket.try_consume(3, later));
    }

    #[test]
    fn capacity_is_capped() {
        let start = Instant::now();
        let mut bucket = TokenBucket::new(5, 1000.0, start); // very fast refill
        bucket.refill(start + Duration::from_millis(10));
        assert_close(bucket.tokens, 5.0);
    }

    #[test]
    fn time_until_available_zero_when_full() {
        let now = Instant::now();
        let bucket = TokenBucket::new(10, 1.0, now);
        assert_close(bucket.time_until_available(5, now), 0.0);
    }

    #[test]
    fn time_until_available_positive_when_low() {
        // Requirement: 4 tokens at 2 tokens/s from an empty bucket take 2 s.
        let now = Instant::now();
        let mut bucket = TokenBucket::new(10, 2.0, now);
        assert!(bucket.try_consume(10, now)); // drain
        assert_close(bucket.time_until_available(4, now), 2.0);
    }

    #[test]
    fn concurrent_bucket_exhaustion() {
        let now = Instant::now();
        let bucket = ConcurrentTokenBucket::new(5, 0.0, now);
        let mut handles = Vec::new();

        for _ in 0..10 {
            let b = bucket.clone();
            handles.push(thread::spawn(move || b.try_consume(1, now)));
        }

        let successes: usize = handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|&s| s)
            .count();

        assert_eq!(successes, 5, "exactly 5 of 10 should succeed");
    }
}
