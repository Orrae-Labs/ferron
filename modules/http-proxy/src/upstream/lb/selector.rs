//! Backend selection implementation for all load balancing algorithms.

use std::sync::Arc;
use std::time::Duration;

use crate::types::circuit::CircuitBreakerStateMap;
use crate::types::upstream::ResolvedUpstream;
use crate::types::ConnectionsTrackState;
use crate::upstream::lb::p2c_ewma::{self, EwmaStateMap};
use crate::upstream::lb::LoadBalancerAlgorithmInner;

/// Result of backend selection, including the selected index and
/// diagnostic candidate scores for P2C-based algorithms.
#[cfg_attr(
    not(feature = "fuzz"),
    expect(
        unreachable_pub,
        reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
    )
)]
pub struct SelectionResult {
    /// The position within `healthy_indices` of the selected backend.
    pub index: usize,
    /// Candidate scores from the load-balancer comparison.
    ///
    /// For `TwoRandomChoices`: weighted connection counts (`count / weight`)
    /// for the two randomly chosen candidates. For `P2cEwma`: the combined
    /// EWMA + connection-penalty score for each candidate. For other
    /// algorithms, this is empty.
    pub candidate_scores: Vec<f64>,
}

/// Compute the slow-start virtual connection penalty for an upstream.
///
/// Returns `0` when slow-start is disabled or the recovery window has elapsed.
/// Otherwise returns a decaying penalty: full `weight * 10` at recovery time,
/// linearly decreasing to `0` over `slow_start_duration`.
#[inline]
fn slow_start_virtual_conns(
    circuit_breaker_state: Option<&CircuitBreakerStateMap>,
    slow_start_duration: Duration,
    upstream: &Arc<ResolvedUpstream>,
) -> usize {
    if slow_start_duration.is_zero() {
        return 0;
    }
    let Some(state_map) = circuit_breaker_state else {
        return 0;
    };
    let Some(state) = state_map.get(upstream) else {
        return 0;
    };
    let Some(ref recovery_at) = state.slow_start_recovery_at else {
        return 0;
    };
    let recovery_at = *recovery_at.read();
    let Some(recovery_at) = recovery_at else {
        return 0;
    };
    let elapsed = recovery_at.elapsed();
    if elapsed >= slow_start_duration {
        return 0;
    }
    let fraction = 1.0 - elapsed.as_secs_f64() / slow_start_duration.as_secs_f64();
    ferron_core::cast::f64_to_usize_saturating(f64::from(upstream.weight) * 10.0 * fraction)
}

/// A selection that carries no candidate scores.
const fn plain_selection(index: usize) -> SelectionResult {
    SelectionResult {
        index,
        candidate_scores: Vec::new(),
    }
}

/// The upstream at position `pos` of `healthy_indices`, or `None` when the
/// position or the index it holds is out of range.
fn upstream_at<'a>(
    healthy_indices: &[usize],
    upstreams: &'a [Arc<ResolvedUpstream>],
    pos: usize,
) -> Option<&'a Arc<ResolvedUpstream>> {
    healthy_indices
        .get(pos)
        .and_then(|index| upstreams.get(*index))
}

/// Weights of the healthy upstreams, in `healthy_indices` order. An index
/// that does not name an upstream gets weight 0, so it is never picked by
/// weight.
fn healthy_weights(healthy_indices: &[usize], upstreams: &[Arc<ResolvedUpstream>]) -> Vec<u32> {
    healthy_indices
        .iter()
        .map(|index| upstreams.get(*index).map_or(0, |upstream| upstream.weight))
        .collect()
}

/// Active connections to `upstream`, creating its tracker if missing.
fn active_connections(
    conn_state: &ConnectionsTrackState,
    upstream: &Arc<ResolvedUpstream>,
) -> usize {
    conn_state.get(upstream).map_or_else(
        || match conn_state.entry(upstream.clone()) {
            dashmap::Entry::Occupied(e) => Arc::strong_count(e.get()) - 1,
            dashmap::Entry::Vacant(e) => {
                e.insert(Arc::new(()));
                0
            }
        },
        |e| Arc::strong_count(&*e) - 1,
    )
}

/// Two distinct random positions in `0..len`. `len` must be at least 2.
fn two_random_positions(len: usize) -> (usize, usize) {
    let first = rand::random_range(0..len);
    let mut second = rand::random_range(0..len - 1);
    if second >= first {
        second += 1;
    }
    (first, second)
}

/// Weighted random selection.
fn select_random(healthy_indices: &[usize], upstreams: &[Arc<ResolvedUpstream>]) -> usize {
    let weights = healthy_weights(healthy_indices, upstreams);
    let total: u64 = weights.iter().map(|w| u64::from(*w)).sum();
    if total == 0 {
        // All weights are zero; fall back to uniform random
        return rand::random_range(0..healthy_indices.len());
    }
    let threshold = rand::random_range(0..total);
    let mut cumulative: u64 = 0;
    for (i, w) in weights.iter().enumerate() {
        cumulative += u64::from(*w);
        if threshold < cumulative {
            return i;
        }
    }
    0
}

/// Least weighted connections, with reservoir sampling among ties.
fn select_least_connections(
    healthy_indices: &[usize],
    upstreams: &[Arc<ResolvedUpstream>],
    conn_state: &ConnectionsTrackState,
    circuit_breaker_state: Option<&CircuitBreakerStateMap>,
    slow_start_duration: Duration,
) -> usize {
    // Reservoir sampling among ties; avoids allocating a Vec for
    // equal-scoring minima.
    let mut best_pos = 0;
    let mut min_connections: Option<(usize, u32)> = None;
    let mut tie_count = 1;

    for (pos, idx) in healthy_indices.iter().enumerate() {
        let Some(upstream) = upstreams.get(*idx) else {
            continue;
        };
        let connection_count = active_connections(conn_state, upstream);
        let virtual_conns =
            slow_start_virtual_conns(circuit_breaker_state, slow_start_duration, upstream);
        let effective_count = connection_count + virtual_conns;
        if upstream.weight == 0 {
            continue;
        }
        if let Some((prev_count, prev_weight)) = min_connections {
            let current_score = (effective_count as u64) * u64::from(prev_weight);
            let prev_score = (prev_count as u64) * u64::from(upstream.weight);

            match current_score.cmp(&prev_score) {
                std::cmp::Ordering::Less => {
                    best_pos = pos;
                    min_connections = Some((effective_count, upstream.weight));
                    tie_count = 1;
                }
                std::cmp::Ordering::Equal => {
                    tie_count += 1;
                    // Reservoir sampling: each equal-scoring backend
                    // has 1/n chance of replacing the current pick.
                    if rand::random_range(0..tie_count) == 0 {
                        best_pos = pos;
                    }
                }
                std::cmp::Ordering::Greater => (),
            }
        } else {
            best_pos = pos;
            min_connections = Some((effective_count, upstream.weight));
            tie_count = 1;
        }
    }
    best_pos
}

/// Power of two random choices by weighted connection count.
/// `healthy_indices` must hold at least 2 entries.
fn select_two_random(
    healthy_indices: &[usize],
    upstreams: &[Arc<ResolvedUpstream>],
    conn_state: &ConnectionsTrackState,
    circuit_breaker_state: Option<&CircuitBreakerStateMap>,
    slow_start_duration: Duration,
) -> SelectionResult {
    let (idx1, idx2) = two_random_positions(healthy_indices.len());
    let (Some(first_upstream), Some(second_upstream)) = (
        upstream_at(healthy_indices, upstreams, idx1),
        upstream_at(healthy_indices, upstreams, idx2),
    ) else {
        return plain_selection(0);
    };

    let count1 = active_connections(conn_state, first_upstream);
    let count2 = active_connections(conn_state, second_upstream);

    let weight1 = first_upstream.weight;
    let weight2 = second_upstream.weight;

    let virtual1 =
        slow_start_virtual_conns(circuit_breaker_state, slow_start_duration, first_upstream);
    let virtual2 =
        slow_start_virtual_conns(circuit_breaker_state, slow_start_duration, second_upstream);

    let effective_count1 = count1 + virtual1;
    let effective_count2 = count2 + virtual2;

    // Compute weighted connection scores for diagnostics
    let score1 = if weight1 == 0 {
        f64::MAX
    } else {
        ferron_core::cast::usize_to_f64(effective_count1) / f64::from(weight1)
    };
    let score2 = if weight2 == 0 {
        f64::MAX
    } else {
        ferron_core::cast::usize_to_f64(effective_count2) / f64::from(weight2)
    };

    let prefer_idx1 = weight1 != 0
        && (weight2 == 0
            || (effective_count1 as u64) * u64::from(weight2)
                <= (effective_count2 as u64) * u64::from(weight1));

    let index = if prefer_idx1 { idx1 } else { idx2 };
    // Winner's score first, loser's second
    let candidate_scores = if prefer_idx1 {
        vec![score1, score2]
    } else {
        vec![score2, score1]
    };

    SelectionResult {
        index,
        candidate_scores,
    }
}

/// Power of two random choices by EWMA latency plus connection penalty.
/// `healthy_indices` must hold at least 2 entries.
fn select_p2c_ewma(
    params: &p2c_ewma::P2cEwmaParams,
    healthy_indices: &[usize],
    upstreams: &[Arc<ResolvedUpstream>],
    conn_state: &ConnectionsTrackState,
    ewma_state: Option<&EwmaStateMap>,
    circuit_breaker_state: Option<&CircuitBreakerStateMap>,
    slow_start_duration: Duration,
) -> SelectionResult {
    let (idx1, idx2) = two_random_positions(healthy_indices.len());

    let score_for = |pos: usize| -> f64 {
        let Some(upstream) = upstream_at(healthy_indices, upstreams, pos) else {
            return f64::MAX;
        };
        if upstream.weight == 0 {
            return f64::MAX;
        }

        let active_conns = active_connections(conn_state, upstream);
        let virtual_conns =
            slow_start_virtual_conns(circuit_breaker_state, slow_start_duration, upstream);
        let ewma = ewma_state.map_or(params.default_ewma, |s| {
            p2c_ewma::get_decayed_ewma(s, upstream, params)
        });
        p2c_ewma::compute_score(ewma, active_conns + virtual_conns, params)
            / f64::from(upstream.weight)
    };

    let s1 = score_for(idx1);
    let s2 = score_for(idx2);

    let index = if s2 < s1 { idx2 } else { idx1 };
    // Winner's score first, loser's second
    let candidate_scores = if s2 < s1 { vec![s2, s1] } else { vec![s1, s2] };

    SelectionResult {
        index,
        candidate_scores,
    }
}

/// Selects a backend index based on the load balancing algorithm.
///
/// `healthy_indices` is a slice of indices into the `upstreams` slice,
/// built by filtering out unhealthy or already-selected backends.
/// Returns a [`SelectionResult`] with the selected position and, for
/// P2C-based algorithms, the candidate scores that were compared.
/// An index that does not name an upstream is never preferred; if a
/// two-choice algorithm draws one, position 0 is returned.
///
/// For `LeastConnections` and `TwoRandomChoices`, also initializes the connection
/// tracker `Arc<()>` in the map if missing, so that the caller can simply
/// clone the existing entry without a second lock acquisition.
#[inline]
#[must_use]
#[cfg_attr(
    not(feature = "fuzz"),
    expect(
        unreachable_pub,
        reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
    )
)]
pub fn select_backend_index(
    load_balancer_algorithm: &LoadBalancerAlgorithmInner,
    healthy_indices: &[usize],
    upstreams: &[Arc<ResolvedUpstream>],
    conn_state: Option<&ConnectionsTrackState>,
    ewma_state: Option<&EwmaStateMap>,
    circuit_breaker_state: Option<&CircuitBreakerStateMap>,
    slow_start_duration: Duration,
) -> SelectionResult {
    if healthy_indices.len() < 2 {
        // Fast path: no load balancing needed
        return plain_selection(0);
    }

    match load_balancer_algorithm {
        LoadBalancerAlgorithmInner::Random => {
            plain_selection(select_random(healthy_indices, upstreams))
        }
        LoadBalancerAlgorithmInner::RoundRobin(state) => {
            plain_selection(state.next(&healthy_weights(healthy_indices, upstreams)))
        }
        LoadBalancerAlgorithmInner::LeastConnections => {
            let Some(conn_state) = conn_state else {
                return plain_selection(0);
            };
            plain_selection(select_least_connections(
                healthy_indices,
                upstreams,
                conn_state,
                circuit_breaker_state,
                slow_start_duration,
            ))
        }
        LoadBalancerAlgorithmInner::TwoRandomChoices => {
            let Some(conn_state) = conn_state else {
                return plain_selection(rand::random_range(0..healthy_indices.len()));
            };
            select_two_random(
                healthy_indices,
                upstreams,
                conn_state,
                circuit_breaker_state,
                slow_start_duration,
            )
        }
        LoadBalancerAlgorithmInner::P2cEwma(params) => {
            let Some(conn_state) = conn_state else {
                return plain_selection(rand::random_range(0..healthy_indices.len()));
            };
            select_p2c_ewma(
                params,
                healthy_indices,
                upstreams,
                conn_state,
                ewma_state,
                circuit_breaker_state,
                slow_start_duration,
            )
        }
    }
}

/// Get or create the connection tracker for an upstream.
#[inline]
pub(in crate::upstream) fn initialize_tracker(
    conn_state: Option<&ConnectionsTrackState>,
    upstream: &Arc<ResolvedUpstream>,
) {
    if let Some(conn_state) = conn_state {
        if !conn_state.contains_key(upstream) {
            conn_state.insert(upstream.clone(), Arc::new(()));
        }
    }
}

/// Clone an existing connection tracker for an upstream.
#[inline]
pub(in crate::upstream) fn get_tracker(
    conn_state: Option<&ConnectionsTrackState>,
    upstream: &Arc<ResolvedUpstream>,
) -> Option<Arc<()>> {
    let conn_state = conn_state?;
    conn_state.get(upstream).as_deref().map(Arc::clone)
}
