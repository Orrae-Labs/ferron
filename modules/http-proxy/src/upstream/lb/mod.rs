//! Load balancer runtime state.
//!
//! The configuration type (`LoadBalancerAlgorithm`) is defined in
//! `crate::types` to avoid circular dependencies.

mod hash_ring;
pub mod p2c_ewma;
mod round_robin;
pub mod selector;

pub use crate::types::lb::LoadBalancerAlgorithm;
use crate::upstream::lb::p2c_ewma::P2cEwmaParams;
pub use hash_ring::ConsistentHashRing;
pub use p2c_ewma::EwmaStateMap;
pub use round_robin::WeightedRoundRobinState;

/// Runtime load balancer state.
///
/// Contains the active state for each algorithm (round-robin counter,
/// weighted round-robin state, consistent hash ring, etc.).
///
/// The P2C+EWMA algorithm's per-backend latency state lives separately
/// in [`EwmaStateMap`], shared from `ProxyState`.
#[derive(Clone, Default)]
pub enum LoadBalancerAlgorithmInner {
    Random,
    RoundRobin(WeightedRoundRobinState),
    LeastConnections,
    #[default]
    TwoRandomChoices,
    P2cEwma(P2cEwmaParams),
}

impl From<LoadBalancerAlgorithm> for LoadBalancerAlgorithmInner {
    #[inline]
    fn from(alg: LoadBalancerAlgorithm) -> Self {
        match alg {
            LoadBalancerAlgorithm::Random => Self::Random,
            LoadBalancerAlgorithm::RoundRobin => Self::RoundRobin(WeightedRoundRobinState::new()),
            LoadBalancerAlgorithm::LeastConnections => Self::LeastConnections,
            LoadBalancerAlgorithm::TwoRandomChoices => Self::TwoRandomChoices,
            LoadBalancerAlgorithm::P2cEwma(params) => Self::P2cEwma(params),
        }
    }
}
