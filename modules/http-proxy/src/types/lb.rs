//! Load balancer configuration types.
//!
//! These are the configuration-time algorithm choices and related types.

use crate::upstream::lb::p2c_ewma::P2cEwmaParams;

/// Load balancing algorithm configuration.
///
/// This enum represents the algorithm choice made at configuration time.
/// The runtime state is managed in [`crate::upstream::lb::LoadBalancerAlgorithmInner`].
#[derive(Clone, Debug, Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum LoadBalancerAlgorithm {
    /// Random selection.
    Random,
    /// Smooth weighted round-robin load balancing.
    RoundRobin,
    /// Least active connections.
    LeastConnections,
    /// Pick two random, select less loaded.
    #[default]
    TwoRandomChoices,
    /// Power of Two Choices with EWMA latency scoring.
    /// Picks two random backends and selects the one with the lower combined
    /// score of EWMA response latency + active connection penalty.
    P2cEwma(P2cEwmaParams),
}
