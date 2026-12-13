//! Ketama-style consistent hash ring for backend selection.

use std::hash::Hasher;
use std::sync::Arc;

use rustc_hash::FxHashSet;

use crate::types::upstream::ResolvedUpstream;

/// Ketama-style consistent hash ring for backend selection.
#[derive(Clone, Debug)]
#[cfg_attr(
    not(feature = "fuzz"),
    expect(
        unreachable_pub,
        reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
    )
)]
pub struct ConsistentHashRing {
    nodes: Vec<(u64, usize)>,
    backend_count: usize,
    weights_hash: u64,
}

impl ConsistentHashRing {
    /// Maximum effective weight per backend to prevent memory exhaustion
    /// from `weight * VNODES_PER_BACKEND` allocations.
    /// 100 × 160 = 16,000 vnodes per backend (~256 KiB) is more than
    /// sufficient for good distribution.
    const MAX_EFFECTIVE_WEIGHT: u32 = 100;

    const VNODES_PER_BACKEND: usize = 160;

    #[inline]
    #[must_use]
    #[cfg_attr(
        not(feature = "fuzz"),
        expect(
            unreachable_pub,
            reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
        )
    )]
    pub fn new(backends: &[Arc<ResolvedUpstream>]) -> Self {
        let (nodes, weights_hash) = Self::build_nodes(backends);
        Self {
            nodes,
            backend_count: backends.len(),
            weights_hash,
        }
    }

    #[inline]
    fn effective_weight(weight: u32) -> usize {
        (weight.min(Self::MAX_EFFECTIVE_WEIGHT) as usize).saturating_mul(Self::VNODES_PER_BACKEND)
    }

    #[inline]
    fn build_nodes(backends: &[Arc<ResolvedUpstream>]) -> (Vec<(u64, usize)>, u64) {
        let total_vnodes: usize = backends
            .iter()
            .map(|b| Self::effective_weight(b.weight))
            .sum();
        let mut nodes = Vec::with_capacity(total_vnodes);
        let mut weights_hash = 0u64;

        for (idx, backend) in backends.iter().enumerate() {
            weights_hash = weights_hash
                .wrapping_mul(31)
                .wrapping_add(u64::from(backend.weight));

            let vnode_count = Self::effective_weight(backend.weight);
            for vnode in 0..vnode_count {
                let key = format!("{}#{}", backend.proxy_to, vnode);
                let mut h = crate::upstream::get_ahasher();
                h.write(key.as_bytes());
                let hash = h.finish();
                nodes.push((hash, idx));
            }
        }

        nodes.sort_by_key(|&(hash, _)| hash);
        (nodes, weights_hash)
    }

    #[inline]
    #[must_use]
    #[cfg_attr(
        not(feature = "fuzz"),
        expect(
            unreachable_pub,
            reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
        )
    )]
    pub fn get(&self, key: &[u8], exclude_idx: &FxHashSet<usize>) -> Option<usize> {
        if self.nodes.is_empty() {
            return None;
        }

        let mut h = crate::upstream::get_ahasher();
        h.write(key);
        let hash = h.finish();

        let start_idx = self.nodes.partition_point(|(h, _)| *h < hash);

        // Linear probe forward, skipping any ID found in the exclusion set.
        // This compiles down to a highly optimized loop with excellent cache locality.
        // `partition_point` returns at most `nodes.len()`, so the split always succeeds;
        // the fallback (search everything from the start) is only a guard.
        let (before, after) = self
            .nodes
            .split_at_checked(start_idx)
            .unwrap_or((&[], self.nodes.as_slice()));
        let start_idx_refined = after
            .iter()
            .find(|&&(_, id)| !exclude_idx.contains(&id))
            .or_else(|| before.iter().find(|&&(_, id)| !exclude_idx.contains(&id)));

        start_idx_refined.map(|&(_, id)| id)
    }

    #[inline]
    #[must_use]
    #[cfg_attr(
        not(feature = "fuzz"),
        expect(
            unreachable_pub,
            reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
        )
    )]
    pub fn needs_rebuild(&self, backends: &[Arc<ResolvedUpstream>]) -> bool {
        if self.backend_count != backends.len() {
            return true;
        }
        let hash = backends.iter().fold(0u64, |h, b| {
            h.wrapping_mul(31).wrapping_add(u64::from(b.weight))
        });
        self.weights_hash != hash
    }

    #[inline]
    #[cfg_attr(
        not(feature = "fuzz"),
        expect(
            unreachable_pub,
            reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
        )
    )]
    pub fn rebuild(&mut self, backends: &[Arc<ResolvedUpstream>]) {
        let (nodes, weights_hash) = Self::build_nodes(backends);
        self.nodes = nodes;
        self.backend_count = backends.len();
        self.weights_hash = weights_hash;
    }

    #[cfg(feature = "fuzz")]
    #[inline]
    #[must_use]
    pub const fn len(&self) -> usize {
        self.nodes.len()
    }

    #[cfg(feature = "fuzz")]
    #[inline]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    #[inline]
    fn make_upstream(url: &str) -> Arc<ResolvedUpstream> {
        Arc::new(ResolvedUpstream {
            proxy_to: url.to_string(),
            connect_to: None,
            proxy_unix: None,
            inner: crate::types::upstream::UpstreamInner {
                weight: 1,
                mtls: None,
                priority: 0,
                connection_timeout: None,
                idle_timeout: std::time::Duration::from_secs(60),
                limit: None,
            },
            dns_status: crate::types::upstream::DnsResolutionStatus::default(),
        })
    }

    #[inline]
    fn make_upstream_with_weight(url: &str, weight: u32) -> Arc<ResolvedUpstream> {
        Arc::new(ResolvedUpstream {
            proxy_to: url.to_string(),
            connect_to: None,
            proxy_unix: None,
            inner: crate::types::upstream::UpstreamInner {
                weight,
                mtls: None,
                priority: 0,
                connection_timeout: None,
                idle_timeout: std::time::Duration::from_secs(60),
                limit: None,
            },
            dns_status: crate::types::upstream::DnsResolutionStatus::default(),
        })
    }

    #[test]
    fn test_consistent_hash_ring_basic() {
        let backends = vec![
            make_upstream("http://backend1"),
            make_upstream("http://backend2"),
            make_upstream("http://backend3"),
        ];
        let ring = ConsistentHashRing::new(&backends);

        // Same key should always map to the same backend
        let key1 = b"test-key-1";
        let idx1 = ring.get(key1, &FxHashSet::default()).unwrap();
        let idx2 = ring.get(key1, &FxHashSet::default()).unwrap();
        assert_eq!(idx1, idx2);

        // Excluded backend should be redirected to another backend
        let idx3 = ring.get(key1, &FxHashSet::from_iter([idx1])).unwrap();
        assert_ne!(idx1, idx3);

        // Different keys may map to different backends
        let key2 = b"test-key-2";
        let idx3 = ring.get(key2, &FxHashSet::default()).unwrap();
        assert!(idx3 < backends.len());
    }

    #[test]
    fn test_consistent_hash_ring_all_backends_reachable() {
        let backends = vec![
            make_upstream("http://backend1"),
            make_upstream("http://backend2"),
            make_upstream("http://backend3"),
        ];
        let ring = ConsistentHashRing::new(&backends);

        // Try many keys to ensure all backends are reachable
        let mut seen = [false; 3];
        for i in 0..1000 {
            let key = format!("key-{i}");
            if let Some(idx) = ring.get(key.as_bytes(), &FxHashSet::default()) {
                seen[idx] = true;
            }
        }

        // All backends should be reachable with enough keys
        assert!(seen.iter().all(|&s| s), "Not all backends were reachable");
    }

    #[test]
    fn test_consistent_hash_ring_empty() {
        let backends: Vec<Arc<ResolvedUpstream>> = vec![];
        let ring = ConsistentHashRing::new(&backends);
        assert!(ring.get(b"test", &FxHashSet::default()).is_none());
    }

    #[test]
    fn test_consistent_hash_ring_rebuild() {
        let backends = vec![
            make_upstream("http://backend1"),
            make_upstream("http://backend2"),
        ];
        let mut ring = ConsistentHashRing::new(&backends);

        assert!(!ring.needs_rebuild(&backends));

        let three_backends = vec![
            make_upstream("http://backend1"),
            make_upstream("http://backend2"),
            make_upstream("http://backend3"),
        ];
        assert!(ring.needs_rebuild(&three_backends));

        ring.rebuild(&three_backends);
        assert!(!ring.needs_rebuild(&three_backends));
    }

    #[test]
    fn test_consistent_hash_ring_same_no_rebuild() {
        let three_backends = vec![
            make_upstream("http://backend1"),
            make_upstream("http://backend2"),
            make_upstream("http://backend3"),
        ];
        let ring = ConsistentHashRing::new(&three_backends);

        assert!(!ring.needs_rebuild(&three_backends));

        let three_backends = vec![
            make_upstream("http://backend1"),
            make_upstream("http://backend2"),
            make_upstream("http://backend3"),
        ];
        assert!(!ring.needs_rebuild(&three_backends));
    }

    #[test]
    fn test_consistent_hash_ring_weighted_distribution() {
        let backends = vec![
            make_upstream_with_weight("http://heavy", 3),
            make_upstream_with_weight("http://light", 1),
        ];
        let ring = ConsistentHashRing::new(&backends);

        // With weights 3:1, the heavy backend should get ~75% of keys
        let total = 10_000;
        let mut heavy_count = 0;
        for i in 0..total {
            let key = format!("key-{i}");
            if let Some(idx) = ring.get(key.as_bytes(), &FxHashSet::default()) {
                if idx == 0 {
                    heavy_count += 1;
                }
            }
        }

        let ratio = f64::from(heavy_count) / f64::from(total);
        assert!(
            (0.70..0.80).contains(&ratio),
            "Expected ~75% for weight-3 backend, got {:.2}%",
            ratio * 100.0
        );
    }
}
