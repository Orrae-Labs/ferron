//! Upstream resolution and load balancing logic.
//!
//! This module re-exports types from `crate::types` and provides upstream-specific
//! functions (affinity, circuit breaker, resolution).

mod affinity;
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) mod circuit;
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) mod flapping;
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) mod lb;
mod resolution;

#[cfg(test)]
mod tests;

use ferron_observability::LogAttributeValue;
use std::hash::BuildHasher;

// Re-export upstream-specific functions
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use circuit::{record_backend_response, record_backend_transport_failure};
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use resolution::{BackendSet, SelectionOutcome, resolve_upstreams};

/// Returns an [`ahash::AHasher`] with a consistent seed.
///
/// This is used for deterministic hashing of affinity keys,
/// so that the same key always maps to the same backend.
#[inline]
fn get_ahasher() -> ahash::AHasher {
    // Hard-coded seed values to ensure consistent hashing across deployments.
    ahash::RandomState::with_seeds(
        0x0f1f_dc6e_fcc9_7fd9,
        0x942b_d4a9_d2ec_6246,
        0xcf8d_27c1_af15_7eb4,
        0xda2d_3937_288c_c846,
    )
    .build_hasher()
}

/// Obtains log attributes and upstream log ID for health checking
#[inline]
#[must_use]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn health_upstream_attrs(
    upstream: &std::sync::Arc<crate::types::upstream::ResolvedUpstream>,
) -> (Vec<(&'static str, LogAttributeValue)>, String) {
    let mut health_attrs = Vec::with_capacity(8);
    let upstream_url = upstream.proxy_to.clone();
    health_attrs.push((
        "upstream.address",
        LogAttributeValue::String(upstream_url.clone()),
    ));
    health_attrs.push((
        "ferron.proxy.backend_url",
        LogAttributeValue::String(upstream_url.clone()),
    ));
    if let Some(ref unix_path) = upstream.proxy_unix {
        health_attrs.push((
            "ferron.proxy.backend_unix_path",
            LogAttributeValue::String(unix_path.clone()),
        ));
    }
    if let Some(ref connect_to) = upstream.connect_to {
        health_attrs.push((
            "ferron.proxy.backend_resolved_ip",
            LogAttributeValue::String(connect_to.to_string()),
        ));
    }
    let upstream_log_id = if let Some(ref connect_to) = upstream.connect_to {
        format!("{upstream_url} (at {connect_to})")
    } else {
        upstream_url
    };

    (health_attrs, upstream_log_id)
}
