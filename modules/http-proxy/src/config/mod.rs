//! Configuration parsing for the reverse proxy module.

mod directives;
mod resilience;
mod types;
mod upstream;

use std::error::Error;
use std::sync::LazyLock;
use std::time::Duration;

use dashmap::DashMap;
use ferron_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
};
use rustls::pki_types::pem::PemObject;

#[cfg_attr(
    not(feature = "fuzz"),
    expect(
        unreachable_pub,
        reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
    )
)]
pub use self::types::P2cEwmaParams;
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use self::types::{CircuitBreakerConfig, ProxyConfig, RetryBudgetConfig};
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use crate::types::affinity::{AffinityConfig, AffinityType};

use self::directives::{parse_affinity_entry, parse_request_header_entry};
use self::resilience::{parse_circuit_breaker, parse_retry_budget};
use self::upstream::parse_upstream_entry;
use crate::types::lb::LoadBalancerAlgorithm;
use crate::types::upstream::ProxyHeader;

/// Default keep-alive idle timeout in milliseconds.
const DEFAULT_KEEPALIVE_IDLE_TIMEOUT_MS: u64 = 60_000;
/// Default connection timeout in milliseconds.
const DEFAULT_CONNECTION_TIMEOUT_MS: u64 = 2_000;
/// mTLS file cache
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) static TLS_FILE_CACHE: LazyLock<DashMap<String, std::sync::Arc<Vec<u8>>>> =
    LazyLock::new(DashMap::new);

/// The first argument of the first entry of a directive.
fn first_arg(entries: &[ServerConfigurationDirectiveEntry]) -> Option<&ServerConfigurationValue> {
    entries.first().and_then(|entry| entry.args.first())
}

/// The first argument of a directive as a plain string.
fn first_str(entries: &[ServerConfigurationDirectiveEntry]) -> Option<&str> {
    first_arg(entries).and_then(ServerConfigurationValue::as_str)
}

/// The first argument of a directive as a string with interpolations applied.
fn first_string(
    entries: &[ServerConfigurationDirectiveEntry],
    ctx: &ferron_http::HttpContext,
) -> Option<String> {
    first_arg(entries).and_then(|arg| arg.as_string_with_interpolations(ctx))
}

/// The first argument of a directive as an integer.
fn first_number(entries: &[ServerConfigurationDirectiveEntry]) -> Option<i64> {
    first_arg(entries).and_then(ServerConfigurationValue::as_number)
}

/// The first argument of a directive as a float (integers are not converted).
fn first_float(entries: &[ServerConfigurationDirectiveEntry]) -> Option<f64> {
    first_arg(entries).and_then(ServerConfigurationValue::as_float)
}

/// The first argument of a directive as a duration.
fn first_duration(entries: &[ServerConfigurationDirectiveEntry]) -> Option<Duration> {
    first_arg(entries).and_then(ServerConfigurationValue::as_duration)
}

/// The first entry of a directive as a flag (a bare directive counts as `true`).
fn first_flag(entries: &[ServerConfigurationDirectiveEntry]) -> Option<bool> {
    entries
        .first()
        .map(ServerConfigurationDirectiveEntry::get_flag)
}

/// The first argument of a directive as a count greater than zero.
fn first_positive_u64(entries: &[ServerConfigurationDirectiveEntry]) -> Option<u64> {
    first_number(entries)
        .filter(|number| *number > 0)
        .and_then(|number| u64::try_from(number).ok())
}

/// A non-negative configuration integer as `usize`, saturating at `usize::MAX`
/// on targets where it does not fit. Negative values give `None`.
fn non_negative_usize(number: i64) -> Option<usize> {
    if number < 0 {
        None
    } else {
        Some(usize::try_from(number).unwrap_or(usize::MAX))
    }
}

/// Loads a PEM certificate chain from `path`. `what` names the file in the error.
fn load_certificates(
    path: &str,
    what: &str,
) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>, Box<dyn Error + Send + Sync>> {
    let pem = self::upstream::read_tls_data(path)
        .map_err(|e| format!("Can't read {what} for reverse proxy: {e}"))?;
    let certificates = rustls::pki_types::CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("Can't read {what} for reverse proxy: {e}"))?;
    Ok(certificates)
}

/// Parse proxy configuration from a server configuration block.
///
/// # Errors
///
/// Returns an error when a `proxy` sub-directive has an invalid value (an
/// unknown algorithm, PROXY header version, affinity type or header name),
/// or when a CA bundle or mTLS file cannot be read or parsed.
#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn parse_proxy_config(
    ctx: &ferron_http::HttpContext,
) -> Result<Option<ProxyConfig>, Box<dyn Error + Send + Sync>> {
    let entries = ctx.configuration.get_entries("proxy", false);
    let Some(entry) = entries.first() else {
        return Ok(None);
    };
    let mut cfg = ProxyConfig::default();

    let default_timeout = Duration::from_millis(DEFAULT_KEEPALIVE_IDLE_TIMEOUT_MS);
    for arg in &entry.args {
        if let Some(url) = arg.as_string_with_interpolations(ctx) {
            cfg.upstreams.push(crate::types::upstream::Upstream::Static(
                crate::types::upstream::StaticUpstream {
                    url,
                    unix_socket: None,
                    health_check_config: crate::types::health::UpstreamHealthCheckConfig::default(),
                    inner: crate::types::upstream::UpstreamInner {
                        limit: None,
                        weight: 1,
                        mtls: None,
                        priority: 0,
                        connection_timeout: Some(Duration::from_millis(
                            DEFAULT_CONNECTION_TIMEOUT_MS,
                        )),
                        idle_timeout: default_timeout,
                    },
                    logical_dns: false,
                    dns_servers: Vec::new(),
                },
            ));
        }
    }

    if let Some(children) = &entry.children {
        parse_proxy_block(children, &mut cfg, ctx)?;
    }

    if cfg.upstreams.is_empty() {
        return Ok(None);
    }

    if let Some(conns_entry) = ctx
        .configuration
        .get_entries("proxy_concurrent_conns", false)
        .first()
    {
        if let Some(limit) = conns_entry
            .args
            .first()
            .and_then(ServerConfigurationValue::as_number)
            .and_then(non_negative_usize)
        {
            cfg.concurrent_conns = Some(limit);
        }
    }

    Ok(Some(cfg))
}

/// Parses the `p2c_ewma` algorithm's sub-block. Out-of-range values are ignored.
fn parse_p2c_ewma(children: &ServerConfigurationBlock) -> P2cEwmaParams {
    let mut ewma_params = P2cEwmaParams::default();
    for (name, entries) in children.directives.iter() {
        match name.as_str() {
            "alpha" => {
                if let Some(alpha) = first_number(entries) {
                    if (0..=1).contains(&alpha) {
                        ewma_params.alpha = ferron_core::cast::i64_to_f64(alpha);
                    }
                } else if let Some(alpha) = first_float(entries) {
                    if (0.0..=1.0).contains(&alpha) {
                        ewma_params.alpha = alpha;
                    }
                }
            }
            "decay_half_life" => {
                if let Some(half_life) = first_duration(entries).map(|d| d.as_secs_f64()) {
                    if half_life > 0.0 {
                        ewma_params.decay_half_life_secs = half_life;
                    }
                }
            }
            "connection_penalty" => {
                if let Some(penalty) = first_number(entries) {
                    if penalty >= 0 {
                        ewma_params.connection_penalty = ferron_core::cast::i64_to_f64(penalty);
                    }
                } else if let Some(penalty) = first_float(entries) {
                    if penalty >= 0.0 {
                        ewma_params.connection_penalty = penalty;
                    }
                }
            }
            "default_ewma" => {
                if let Some(default_ewma) = first_duration(entries).map(|d| d.as_secs_f64()) {
                    // For decayed EWMA, the minimum value is 0
                    // (for infinite elapsed time and for zero
                    // elapsed time => zero EWMA)
                    //
                    // Infinite time is not really possible
                    // (integer overflow, or dying universe,
                    // which at this point cannot run web
                    // servers), but zero time is (at least below
                    // time measurement accuracy, Linux uses
                    // nominal 1ns, with ~20-50ns actual), so
                    // the value would be at least 0, inclusive.
                    if default_ewma >= 0.0 {
                        ewma_params.default_ewma = default_ewma;
                    }
                }
            }
            _ => {}
        }
    }
    ewma_params
}

/// Parses the `algorithm` directive. Returns `None` when it has no string argument.
fn parse_algorithm(
    entry: &ServerConfigurationDirectiveEntry,
) -> Result<Option<LoadBalancerAlgorithm>, Box<dyn Error + Send + Sync>> {
    let Some(algorithm) = entry
        .args
        .first()
        .and_then(ServerConfigurationValue::as_str)
    else {
        return Ok(None);
    };
    Ok(Some(match algorithm {
        "random" => LoadBalancerAlgorithm::Random,
        "round_robin" => LoadBalancerAlgorithm::RoundRobin,
        "least_conn" => LoadBalancerAlgorithm::LeastConnections,
        "two_random" => LoadBalancerAlgorithm::TwoRandomChoices,
        "p2c_ewma" => LoadBalancerAlgorithm::P2cEwma(
            entry
                .children
                .as_ref()
                .map_or_else(P2cEwmaParams::default, parse_p2c_ewma),
        ),
        _ => return Err(format!("Unsupported load balancing algorithm: {algorithm}").into()),
    }))
}

/// Parses the flag-valued directives of a `proxy` block. Returns `false` if
/// `name` is not one of them.
fn parse_proxy_flag(
    name: &str,
    entries: &[ServerConfigurationDirectiveEntry],
    cfg: &mut ProxyConfig,
) -> bool {
    let target = match name {
        "retry_connection" => &mut cfg.retry_connection,
        "keepalive" => &mut cfg.keepalive,
        "http2" => &mut cfg.http2,
        "http2_only" => &mut cfg.http2_only,
        "intercept_errors" => &mut cfg.intercept_errors,
        "no_verification" => &mut cfg.no_verification,
        "metrics_resolved_ip" => &mut cfg.metrics_resolved_ip,
        _ => return false,
    };
    if let Some(flag) = first_flag(entries) {
        *target = flag;
    }
    true
}

#[inline]
fn parse_proxy_block(
    block: &ServerConfigurationBlock,
    cfg: &mut ProxyConfig,
    ctx: &ferron_http::HttpContext,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    for (name, entries) in block.directives.iter() {
        if parse_proxy_flag(name, entries, cfg) {
            continue;
        }
        match name.as_str() {
            "upstream" => {
                for entry in entries {
                    parse_upstream_entry(entry, cfg, ctx)?;
                }
            }
            "srv" => {
                for entry in entries {
                    upstream::parse_srv_entry(entry, cfg, ctx)?;
                }
            }
            "algorithm" => {
                if let Some(algorithm) = entries.first().map(parse_algorithm).transpose()?.flatten()
                {
                    cfg.algorithm = algorithm;
                }
            }
            "circuit_breaker" => {
                if let Some(enabled) = first_flag(entries) {
                    cfg.circuit_breaker.enabled = enabled;
                    if enabled {
                        if let Some(children) = entries.first().and_then(|e| e.children.as_ref()) {
                            parse_circuit_breaker(children, &mut cfg.circuit_breaker);
                        }
                    }
                }
            }
            "max_retries_per_upstream" => {
                if let Some(retries) = first_number(entries) {
                    if retries >= 0 {
                        cfg.max_retries_per_upstream = u32::try_from(retries).unwrap_or(u32::MAX);
                    }
                }
            }
            "retry_interval" => {
                if let Some(interval) = first_duration(entries) {
                    cfg.retry_interval = interval;
                }
            }
            "retry_budget" => {
                if first_flag(entries) == Some(true) {
                    let mut retry_budget = RetryBudgetConfig::default();
                    if let Some(children) = entries.first().and_then(|e| e.children.as_ref()) {
                        parse_retry_budget(children, &mut retry_budget);
                    }
                    cfg.retry_budget = Some(retry_budget);
                }
            }
            "ca" => {
                if let Some(path) = first_string(entries, ctx) {
                    cfg.ca_bundle =
                        Some(std::sync::Arc::new(load_certificates(&path, "CA bundle")?));
                }
            }
            "proxy_header" => {
                if let Some(version) = first_str(entries) {
                    cfg.proxy_header = match version {
                        "v1" => Some(ProxyHeader::V1),
                        "v2" => Some(ProxyHeader::V2),
                        _ => return Err(format!("Invalid PROXY header version: {version}").into()),
                    };
                }
            }
            "request_header" => {
                for entry in entries {
                    parse_request_header_entry(entry, cfg, ctx)?;
                }
            }
            "proxy_concurrent_conns" => {
                if let Some(limit) = first_number(entries).and_then(non_negative_usize) {
                    cfg.concurrent_conns = Some(limit);
                }
            }
            "affinity" => {
                if let Some(entry) = entries.first() {
                    if let Some(affinity_type) = entry
                        .args
                        .first()
                        .and_then(ServerConfigurationValue::as_str)
                    {
                        cfg.affinity = Some(parse_affinity_entry(affinity_type, entry)?);
                    }
                }
            }
            _ => {}
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    fn ewma_block(directives: &[(&str, &str)]) -> ServerConfigurationBlock {
        ServerConfigurationBlock {
            directives: Arc::new(
                directives
                    .iter()
                    .map(|(name, value)| {
                        (
                            (*name).to_owned(),
                            vec![ServerConfigurationDirectiveEntry {
                                args: vec![ServerConfigurationValue::String(
                                    (*value).to_owned(),
                                    None,
                                )],
                                ..ServerConfigurationDirectiveEntry::default()
                            }],
                        )
                    })
                    .collect(),
            ),
            ..ServerConfigurationBlock::default()
        }
    }

    #[test]
    fn default_ewma_sets_the_default_and_keeps_the_half_life() {
        let params = parse_p2c_ewma(&ewma_block(&[
            ("decay_half_life", "20s"),
            ("default_ewma", "0.25s"),
        ]));
        assert!(
            (params.default_ewma - 0.25).abs() < 1e-9,
            "{}",
            params.default_ewma
        );
        assert!(
            (params.decay_half_life_secs - 20.0).abs() < 1e-9,
            "{}",
            params.decay_half_life_secs
        );
    }
}
