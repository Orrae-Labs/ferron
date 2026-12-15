//! Token bucket registry with per-key management and TTL-based eviction.
//!
//! Uses `DashMap` for concurrent sharded access to per-key token buckets.
//! Stale buckets are evicted based on last-access time to prevent unbounded
//! memory growth from one-shot clients.

use dashmap::DashMap;
use rustc_hash::FxBuildHasher;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use super::token_bucket::ConcurrentTokenBucket;

/// Entry wrapping a token bucket with metadata for eviction.
struct BucketEntry {
    bucket: ConcurrentTokenBucket,
    /// Instant of the last successful access (used for TTL eviction).
    last_accessed: AtomicU64,
}

impl BucketEntry {
    fn new(bucket: ConcurrentTokenBucket, now: Instant) -> Self {
        Self {
            bucket,
            last_accessed: AtomicU64::new(secs_since_process_start(now)),
        }
    }

    fn touch(&self, now: Instant) {
        self.last_accessed
            .store(secs_since_process_start(now), Ordering::Relaxed);
    }

    fn last_accessed(&self) -> u64 {
        self.last_accessed.load(Ordering::Relaxed)
    }

    fn is_stale(&self, ttl_secs: u64, now: Instant) -> bool {
        secs_since_process_start(now).saturating_sub(self.last_accessed()) > ttl_secs
    }
}

// Use a process-start-relative counter for TTL.
static PROCESS_START: std::sync::LazyLock<Instant> = std::sync::LazyLock::new(Instant::now);

fn secs_since_process_start(now: Instant) -> u64 {
    now.saturating_duration_since(*PROCESS_START).as_secs()
}

/// A registry of per-key token buckets with TTL-based eviction.
///
/// Buckets are created on-demand when `get_or_create` is called.
/// Stale buckets (not accessed within the TTL window) are evicted during
/// periodic `evict_stale` calls.
#[derive(Clone)]
#[cfg_attr(
    not(feature = "fuzz"),
    expect(
        unreachable_pub,
        reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
    )
)]
pub struct TokenBucketRegistry {
    /// Sharded concurrent map from key -> bucket entry.
    buckets: Arc<DashMap<String, BucketEntry, FxBuildHasher>>,
    /// Parameters for creating new buckets.
    capacity: u64,
    refill_rate: f64,
    /// TTL in seconds for evicting stale buckets.
    ttl_secs: u64,
    /// Maximum number of buckets. When exceeded, stale entries are evicted
    /// before new ones are created.
    max_buckets: usize,
}

impl TokenBucketRegistry {
    /// Create a new registry with the given parameters.
    #[must_use]
    #[cfg_attr(
        not(feature = "fuzz"),
        expect(
            unreachable_pub,
            reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
        )
    )]
    pub fn new(capacity: u64, refill_rate: f64, ttl_secs: u64, max_buckets: usize) -> Self {
        Self {
            buckets: Arc::new(DashMap::with_hasher(FxBuildHasher)),
            capacity,
            refill_rate,
            ttl_secs,
            max_buckets,
        }
    }

    /// Get or create a token bucket for the given key.
    ///
    /// If the registry is full, evicts stale entries first. If still full
    /// after eviction, returns `None` (backpressure).
    #[must_use]
    #[cfg_attr(
        not(feature = "fuzz"),
        expect(
            unreachable_pub,
            reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
        )
    )]
    pub fn get_or_create(&self, key: &str, now: Instant) -> Option<ConcurrentTokenBucket> {
        // Fast path: bucket exists
        if let Some(entry) = self.buckets.get(key) {
            entry.touch(now);
            return Some(entry.bucket.clone());
        }

        // Slow path: need to create a new bucket
        // First try eviction if we're at capacity
        if self.buckets.len() >= self.max_buckets {
            self.evict_stale(now);
        }

        // Try again after eviction
        if self.buckets.len() >= self.max_buckets {
            // Still at capacity (backpressure)...
            return None;
        }

        let bucket_entry = self.buckets.entry(key.to_string());
        match bucket_entry {
            dashmap::mapref::entry::Entry::Occupied(entry) => {
                // Another thread created it while we were checking capacity
                let entry = entry.get();
                entry.touch(now);
                Some(entry.bucket.clone())
            }
            dashmap::mapref::entry::Entry::Vacant(vacant) => {
                // We can create a new bucket
                let bucket = ConcurrentTokenBucket::new(self.capacity, self.refill_rate, now);
                let entry = BucketEntry::new(bucket.clone(), now);
                vacant.insert(entry);
                Some(bucket)
            }
        }
    }

    /// Evict stale buckets that haven't been accessed within the TTL window.
    fn evict_stale(&self, now: Instant) {
        self.buckets
            .retain(|_, entry| !entry.is_stale(self.ttl_secs, now));
    }

    /// Get the current number of active buckets.
    #[cfg(test)]
    #[must_use]
    fn len(&self) -> usize {
        self.buckets.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;
    use std::time::Duration;

    #[test]
    fn creates_bucket_on_demand() {
        let registry = TokenBucketRegistry::new(10, 1.0, 60, 100);
        let bucket = registry.get_or_create("192.0.2.1", Instant::now());
        assert!(bucket.is_some());
        assert_eq!(registry.len(), 1);
    }

    #[test]
    fn returns_same_bucket_for_same_key() {
        let now = Instant::now();
        let registry = TokenBucketRegistry::new(10, 1.0, 60, 100);
        let b1 = registry.get_or_create("192.0.2.1", now).unwrap();
        let b2 = registry.get_or_create("192.0.2.1", now).unwrap();

        // Both should share the same underlying bucket
        assert!(b1.try_consume(10, now));
        assert!(!b2.try_consume(1, now)); // bucket is now empty
    }

    #[test]
    fn different_keys_get_different_buckets() {
        let now = Instant::now();
        let registry = TokenBucketRegistry::new(5, 0.0, 60, 100);
        let b1 = registry.get_or_create("key1", now).unwrap();
        let b2 = registry.get_or_create("key2", now).unwrap();

        // Draining one should not affect the other
        assert!(b1.try_consume(5, now));
        assert!(b2.try_consume(1, now));
    }

    #[test]
    fn evicts_stale_buckets() {
        // Requirement: a bucket idle for longer than the TTL (1 second) is evicted.
        // Idle time counts whole seconds since process start, so the test starts there.
        let start = *PROCESS_START;
        let registry = TokenBucketRegistry::new(10, 1.0, 1, 100);
        assert!(registry.get_or_create("stale_key", start).is_some());

        registry.evict_stale(start);
        assert_eq!(registry.len(), 1, "a fresh bucket must survive eviction");

        registry.evict_stale(start + Duration::from_secs(2));
        assert_eq!(registry.len(), 0);
    }

    #[test]
    fn respects_max_buckets() {
        let now = Instant::now();
        let registry = TokenBucketRegistry::new(10, 0.0, 60, 3);
        assert!(registry.get_or_create("k1", now).is_some());
        assert!(registry.get_or_create("k2", now).is_some());
        assert!(registry.get_or_create("k3", now).is_some());

        // 4th should fail (no eviction possible with fresh entries)
        assert!(registry.get_or_create("k4", now).is_none());
    }

    #[test]
    fn evicts_before_creating_new_when_at_capacity() {
        // Requirement: at `max_buckets`, creating a bucket first evicts the
        // buckets idle for longer than the TTL and keeps the recently used ones.
        // Idle time counts whole seconds since process start, so the test starts there.
        let start = *PROCESS_START;
        let registry = TokenBucketRegistry::new(10, 0.0, 1, 2);
        assert!(registry.get_or_create("k1", start).is_some());
        assert!(registry.get_or_create("k2", start).is_some());

        let later = start + Duration::from_secs(2);
        assert!(registry.get_or_create("k1", later).is_some()); // touches k1

        assert!(registry.get_or_create("k3", later).is_some());
        assert_eq!(registry.len(), 2);
        assert!(registry.buckets.contains_key("k1"));
        assert!(!registry.buckets.contains_key("k2"));
        assert!(registry.buckets.contains_key("k3"));
    }

    #[test]
    fn concurrent_access() {
        let now = Instant::now();
        let registry = Arc::new(TokenBucketRegistry::new(1000, 0.0, 60, 1000));
        let mut handles = Vec::new();

        for i in 0..10 {
            let r = registry.clone();
            handles.push(thread::spawn(move || {
                let key = format!("key-{i}");
                let bucket = r.get_or_create(&key, now).unwrap();
                assert!(bucket.try_consume(1, now));
            }));
        }

        for h in handles {
            h.join().unwrap();
        }

        assert_eq!(registry.len(), 10);
    }
}
