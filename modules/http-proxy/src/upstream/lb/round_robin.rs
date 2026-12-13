//! Weighted round-robin load balancing algorithm.
//!
//! Implements Nginx's smooth weighted round-robin algorithm for proportional
//! distribution across backends with different weights.

use std::sync::Arc;

use parking_lot::RwLock;

#[cfg(target_has_atomic = "64")]
type AtomicEffectiveWeight = std::sync::atomic::AtomicI64;
#[cfg(not(target_has_atomic = "64"))]
type AtomicEffectiveWeight = std::sync::atomic::AtomicI32;

/// State for smooth weighted round-robin load balancing.
///
/// Uses Nginx's smooth weighted round-robin algorithm:
/// 1. Add each backend's weight to its current effective weight
/// 2. Select the backend with the highest effective weight
/// 3. Subtract total weight from the selected backend's effective weight
///
/// This ensures proportional distribution over time while avoiding bursts.
#[derive(Clone, Debug)]
#[cfg_attr(
    not(feature = "fuzz"),
    expect(
        unreachable_pub,
        reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
    )
)]
pub struct WeightedRoundRobinState {
    /// Current effective weights for each backend position.
    /// Resized dynamically to match the active backend count.
    pub current_weights: Arc<RwLock<Vec<AtomicEffectiveWeight>>>,
}

impl Default for WeightedRoundRobinState {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl WeightedRoundRobinState {
    /// Maximum effective weight per backend to prevent integer overflow
    /// on 32-bit platforms and to bound internal state.
    const MAX_EFFECTIVE_WEIGHT: u32 = 100;

    /// Create a new empty state.
    #[inline]
    #[must_use]
    #[cfg_attr(
        not(feature = "fuzz"),
        expect(
            unreachable_pub,
            reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
        )
    )]
    pub fn new() -> Self {
        Self {
            current_weights: Arc::new(RwLock::new(Vec::new())),
        }
    }

    /// Select the next backend index using smooth weighted round-robin.
    ///
    /// The `weights` slice provides the configured weight for each backend
    /// at the corresponding index. The internal `current_weights` vector
    /// is resized automatically if the backend count changes.
    ///
    /// Returns the index of the selected backend.
    #[inline]
    #[must_use]
    #[cfg_attr(
        not(feature = "fuzz"),
        expect(
            unreachable_pub,
            reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
        )
    )]
    pub fn next(&self, weights: &[u32]) -> usize {
        let n = weights.len();
        if n == 0 {
            return 0;
        }

        let mut current_weights = self.current_weights.upgradable_read();

        // Resize current_weights if backend count changed
        if current_weights.len() != n {
            current_weights.with_upgraded(|wu| {
                if wu.len() == n {
                    return;
                }
                wu.resize_with(n, || AtomicEffectiveWeight::new(0));
            });
        }

        // Calculate total weight (capped to prevent overflow on 32-bit)
        let total_weight: i64 = weights
            .iter()
            .map(|w| i64::from(*w.min(&Self::MAX_EFFECTIVE_WEIGHT)))
            .sum();
        let mut best_index = 0;
        #[cfg(not(target_has_atomic = "64"))]
        let mut best_weight = i32::MIN;
        #[cfg(target_has_atomic = "64")]
        let mut best_weight = i64::MIN;

        for (i, (weight, slot)) in weights.iter().zip(current_weights.iter()).enumerate() {
            let effective_weight = *weight.min(&Self::MAX_EFFECTIVE_WEIGHT);
            #[cfg(not(target_has_atomic = "64"))]
            let delta = i32::try_from(effective_weight).unwrap_or(i32::MAX);
            #[cfg(target_has_atomic = "64")]
            let delta = i64::from(effective_weight);
            let old_weight = slot.fetch_add(delta, std::sync::atomic::Ordering::Relaxed);
            let current_weight = old_weight.saturating_add(delta);
            if current_weight > best_weight {
                best_weight = current_weight;
                best_index = i;
            }
        }

        if let Some(best_slot) = current_weights.get(best_index) {
            #[cfg(not(target_has_atomic = "64"))]
            let total_weight = i32::try_from(total_weight).unwrap_or(i32::MAX);
            best_slot.fetch_sub(total_weight, std::sync::atomic::Ordering::Relaxed);
        }
        drop(current_weights);

        best_index
    }
}
