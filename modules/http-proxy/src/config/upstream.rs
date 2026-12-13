use std::error::Error;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use ferron_core::config::ServerConfigurationDirectiveEntry;
use rustls::pki_types::pem::PemObject;

use super::resilience::parse_active_health_check;
use super::types::ProxyConfig;
use super::{
    first_arg, first_duration, first_flag, first_number, first_str, first_string,
    load_certificates, DEFAULT_CONNECTION_TIMEOUT_MS, DEFAULT_KEEPALIVE_IDLE_TIMEOUT_MS,
    TLS_FILE_CACHE,
};
use crate::types::health::UpstreamHealthCheckConfig;
use crate::types::upstream::SrvUpstream;
use crate::types::upstream::{MtlsCredentials, StaticUpstream, Upstream, UpstreamInner};

/// Sub-directives shared by `upstream` and `srv` blocks.
struct CommonUpstreamOptions {
    limit: Option<usize>,
    idle_timeout: Option<Duration>,
    connection_timeout: Option<Duration>,
    connection_timeout_disabled: bool,
    health_check_config: UpstreamHealthCheckConfig,
    weight: u32,
    priority: u16,
    mtls_cert: Option<Vec<rustls::pki_types::CertificateDer<'static>>>,
    mtls_key: Option<rustls::pki_types::PrivateKeyDer<'static>>,
    dns_servers: Vec<IpAddr>,
}

impl CommonUpstreamOptions {
    fn new() -> Self {
        Self {
            limit: None,
            idle_timeout: None,
            connection_timeout: None,
            connection_timeout_disabled: false,
            health_check_config: UpstreamHealthCheckConfig::default(),
            weight: 1,
            priority: 0,
            mtls_cert: None,
            mtls_key: None,
            dns_servers: Vec::new(),
        }
    }

    /// Applies one shared sub-directive. Unknown names are ignored.
    fn apply(
        &mut self,
        name: &str,
        entries: &[ServerConfigurationDirectiveEntry],
        ctx: &ferron_http::HttpContext,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        match name {
            "cert" => {
                if let Some(path) = first_string(entries, ctx) {
                    self.mtls_cert = Some(load_certificates(&path, "mTLS certificate")?);
                }
            }
            "key" => {
                if let Some(path) = first_string(entries, ctx) {
                    self.mtls_key = Some(load_private_key(&path)?);
                }
            }
            "limit" => {
                if let Some(limit) = first_number(entries).filter(|limit| *limit > 0) {
                    self.limit = Some(usize::try_from(limit).unwrap_or(usize::MAX));
                }
            }
            "idle_timeout" => {
                if let Some(timeout) = first_duration(entries) {
                    self.idle_timeout = Some(timeout);
                }
            }
            "connection_timeout" => {
                if let Some(arg) = first_arg(entries) {
                    if arg.as_boolean() == Some(false) {
                        self.connection_timeout_disabled = true;
                    } else if let Some(duration) = arg.as_duration() {
                        self.connection_timeout = Some(duration);
                    }
                }
            }
            "dns_servers" => {
                if let Some(servers) = first_str(entries) {
                    self.dns_servers = servers
                        .split(',')
                        .filter_map(|s| s.trim().parse::<IpAddr>().ok())
                        .collect();
                }
            }
            "weight" => {
                if let Some(weight) = first_number(entries).filter(|weight| *weight > 0) {
                    self.weight = u32::try_from(weight).unwrap_or(u32::MAX);
                }
            }
            "priority" => {
                if let Some(priority) = first_number(entries) {
                    self.priority =
                        u16::try_from(priority).unwrap_or(if priority < 0 { 0 } else { u16::MAX });
                }
            }
            "active_check" => {
                if let Some(enabled) = first_flag(entries) {
                    self.health_check_config.enabled = enabled;
                    if enabled {
                        if let Some(children) = entries.first().and_then(|e| e.children.as_ref()) {
                            parse_active_health_check(children, &mut self.health_check_config)?;
                        }
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Fills in default timeouts and builds the shared upstream settings.
    fn into_parts(self) -> (UpstreamInner, UpstreamHealthCheckConfig, Vec<IpAddr>) {
        let connection_timeout = if self.connection_timeout_disabled {
            self.connection_timeout
        } else {
            self.connection_timeout
                .or(Some(Duration::from_millis(DEFAULT_CONNECTION_TIMEOUT_MS)))
        };
        let mtls = if let (Some(certs), Some(key)) = (self.mtls_cert, self.mtls_key) {
            Some(Arc::new(MtlsCredentials { certs, key }))
        } else {
            None
        };
        let inner = UpstreamInner {
            limit: self.limit,
            weight: self.weight,
            mtls,
            priority: self.priority,
            connection_timeout,
            idle_timeout: self
                .idle_timeout
                .unwrap_or(Duration::from_millis(DEFAULT_KEEPALIVE_IDLE_TIMEOUT_MS)),
        };
        (inner, self.health_check_config, self.dns_servers)
    }
}

/// Loads a PEM private key for mTLS from `path`.
fn load_private_key(
    path: &str,
) -> Result<rustls::pki_types::PrivateKeyDer<'static>, Box<dyn Error + Send + Sync>> {
    let pem = read_tls_data(path)
        .map_err(|e| format!("Can't read mTLS private key for reverse proxy: {e}"))?;
    let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(&pem)
        .map_err(|e| format!("Can't read mTLS private key for reverse proxy: {e}"))?;
    Ok(key)
}

/// Parses an `upstream` entry and appends it to `cfg.upstreams`.
///
/// # Errors
///
/// Returns an error when the URL is missing, an mTLS file cannot be read, or
/// the `active_check` block is invalid.
#[inline]
pub(super) fn parse_upstream_entry(
    entry: &ServerConfigurationDirectiveEntry,
    cfg: &mut ProxyConfig,
    ctx: &ferron_http::HttpContext,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let url = entry
        .args
        .first()
        .and_then(|v| v.as_string_with_interpolations(ctx))
        .ok_or("upstream requires a URL argument")?;

    let mut options = CommonUpstreamOptions::new();
    let mut unix_socket: Option<String> = None;
    let mut logical_dns: bool = false;

    if let Some(block) = &entry.children {
        for (name, entries) in block.directives.iter() {
            match name.as_str() {
                "unix" => {
                    if let Some(path) = first_string(entries, ctx) {
                        unix_socket = Some(path);
                    }
                }
                "logical_dns" => {
                    if let Some(flag) = first_flag(entries) {
                        logical_dns = flag;
                    }
                }
                other => options.apply(other, entries, ctx)?,
            }
        }
    }

    let (inner, health_check_config, dns_servers) = options.into_parts();
    cfg.upstreams.push(Upstream::Static(StaticUpstream {
        url,
        unix_socket,
        health_check_config,
        logical_dns,
        dns_servers,
        inner,
    }));

    Ok(())
}

/// Parses an `srv` entry and appends it to `cfg.upstreams`.
///
/// # Errors
///
/// Returns an error when the SRV name is missing, an mTLS file cannot be
/// read, or the `active_check` block is invalid.
#[inline]
pub(super) fn parse_srv_entry(
    entry: &ServerConfigurationDirectiveEntry,
    cfg: &mut ProxyConfig,
    ctx: &ferron_http::HttpContext,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let srv_name = entry
        .args
        .first()
        .and_then(|v| v.as_string_with_interpolations(ctx))
        .ok_or("srv requires an SRV record name argument")?;

    let mut options = CommonUpstreamOptions::new();
    if let Some(block) = &entry.children {
        for (name, entries) in block.directives.iter() {
            options.apply(name, entries, ctx)?;
        }
    }

    let (inner, health_check_config, dns_servers) = options.into_parts();
    cfg.upstreams.push(Upstream::Srv(SrvUpstream {
        srv_name,
        dns_servers,
        health_check_config,
        inner,
    }));

    Ok(())
}

#[inline]
pub(super) fn read_tls_data(path: &str) -> Result<std::sync::Arc<Vec<u8>>, std::io::Error> {
    if let Some(cached) = TLS_FILE_CACHE.get(path) {
        return Ok(cached.clone());
    }

    Ok(TLS_FILE_CACHE
        .entry(path.to_string())
        .or_try_insert_with(|| std::fs::read(path).map(std::sync::Arc::new))?
        .downgrade()
        .clone())
}
