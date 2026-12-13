//! Typed errors for the HTTP forward proxy.

use std::fmt;

use http::header::InvalidHeaderValue;
use http::uri::InvalidUri;

/// Typed errors for the forward proxy module.
#[derive(Debug)]
pub enum ForwardProxyError {
    /// CONNECT method is disabled in configuration.
    ConnectDisabled,
    /// CONNECT request is malformed (missing authority).
    BadConnectRequest,
    /// Destination port denied by ACL.
    PortDenied { port: u16 },
    /// Destination domain denied by ACL.
    DomainDenied { domain: String },
    /// Unsupported URI scheme (e.g., `https://` in a plain forward request).
    UnsupportedScheme(String),
    /// Missing host in request URI.
    MissingHost,
    /// DNS resolution returned no addresses.
    DnsUnresolved(String),
    /// Secondary runtime not available for DNS resolution.
    DnsUnavailable(String),
    /// Resolved IP is in the denied IP list.
    DnsDeniedIp { host: String, ip: std::net::IpAddr },
    /// Any transport/connection failure in the CONNECT tunnel path.
    ConnectError {
        target: String,
        kind: ConnectErrorKind,
    },
    /// Any transport/connection failure in the HTTP forward path.
    ForwardError {
        address: String,
        kind: ForwardErrorKind,
    },
}

/// Kinds of errors that can occur during CONNECT tunnel setup.
#[derive(Debug)]
pub enum ConnectErrorKind {
    /// HTTP CONNECT upgrade future returned `None` or was absent.
    UpgradeFailed { detail: Option<String> },
    /// TCP connection to the target failed.
    ConnectFailed { error: String },
    /// Bidirectional copy between client and target failed.
    CopyFailed { error: String },
}

/// Kinds of errors that can occur during HTTP forwarding.
#[derive(Debug)]
pub enum ForwardErrorKind {
    /// TCP connection to the upstream failed.
    ConnectFailed { error: String },
    /// Hyper HTTP/1 handshake failed.
    HandshakeFailed { error: String },
    /// Sending the request to the upstream failed.
    SendRequestFailed { error: String },
}

impl fmt::Display for ForwardProxyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConnectDisabled => {
                write!(f, "CONNECT method is disabled for forward proxy")
            }
            Self::BadConnectRequest => {
                write!(f, "CONNECT request missing authority")
            }
            Self::PortDenied { port } => {
                write!(f, "port {port} denied by ACL")
            }
            Self::DomainDenied { domain } => {
                write!(f, "domain '{domain}' denied by domain ACL")
            }
            Self::UnsupportedScheme(scheme) => {
                write!(f, "unsupported scheme '{scheme}'")
            }
            Self::MissingHost => write!(f, "missing host in request URI"),
            Self::DnsUnresolved(host) => {
                write!(f, "can't resolve {host}")
            }
            Self::DnsUnavailable(host) => {
                write!(
                    f,
                    "secondary runtime not available for DNS resolution of {host}"
                )
            }
            Self::DnsDeniedIp { host, ip } => {
                write!(f, "host '{host}' resolved to denied IP {ip}")
            }
            Self::ConnectError { target, kind } => match kind {
                ConnectErrorKind::UpgradeFailed { detail } => match detail {
                    Some(d) => write!(f, "CONNECT upgrade failed for {target}: {d}"),
                    None => write!(f, "no upgrade future for CONNECT {target}"),
                },
                ConnectErrorKind::ConnectFailed { error } => {
                    write!(f, "cannot connect to {target}: {error}")
                }
                ConnectErrorKind::CopyFailed { error } => {
                    write!(f, "CONNECT tunnel error for {target}: {error}")
                }
            },
            Self::ForwardError { address, kind } => match kind {
                ForwardErrorKind::ConnectFailed { error } => {
                    write!(f, "cannot connect to {address}: {error}")
                }
                ForwardErrorKind::HandshakeFailed { error } => {
                    write!(f, "HTTP/1 handshake failed: {error}")
                }
                ForwardErrorKind::SendRequestFailed { error } => {
                    write!(f, "request to backend failed: {error}")
                }
            },
        }
    }
}

impl std::error::Error for ForwardProxyError {}

impl ForwardProxyError {
    /// Machine-friendly error type identifier.
    #[inline]
    #[must_use]
    pub const fn error_type(&self) -> &'static str {
        match self {
            Self::ConnectDisabled => "connect_disabled",
            Self::BadConnectRequest | Self::MissingHost => "bad_request",
            Self::PortDenied { .. } | Self::DomainDenied { .. } => "acl_denied",
            Self::UnsupportedScheme(_) => "unsupported_scheme",
            Self::DnsUnresolved(_) => "dns_unresolved",
            Self::DnsUnavailable(_) => "dns_unavailable",
            Self::DnsDeniedIp { .. } => "dns_denied_ip",
            Self::ConnectError { kind, .. } => match kind {
                ConnectErrorKind::UpgradeFailed { .. } => "upgrade_failed",
                ConnectErrorKind::ConnectFailed { .. } => "backend_connect_error",
                ConnectErrorKind::CopyFailed { .. } => "tunnel_error",
            },
            Self::ForwardError { kind, .. } => match kind {
                ForwardErrorKind::ConnectFailed { .. } => "backend_connect_error",
                ForwardErrorKind::HandshakeFailed { .. } => "handshake_failed",
                ForwardErrorKind::SendRequestFailed { .. } => "send_request_failed",
            },
        }
    }

    /// Short human-readable summary suitable for `LogEvent::summary`.
    #[inline]
    #[must_use]
    pub const fn summary(&self) -> &'static str {
        match self {
            Self::ConnectDisabled => "Forward proxy: CONNECT disabled",
            Self::BadConnectRequest => "Forward proxy: bad CONNECT request",
            Self::PortDenied { .. } => "Forward proxy: port denied by ACL",
            Self::DomainDenied { .. } => "Forward proxy: domain denied by ACL",
            Self::UnsupportedScheme(_) => "Forward proxy: unsupported scheme",
            Self::MissingHost => "Forward proxy: missing host",
            Self::DnsUnresolved(_) => "Forward proxy: DNS resolution failed",
            Self::DnsUnavailable(_) => "Forward proxy: DNS runtime unavailable",
            Self::DnsDeniedIp { .. } => "Forward proxy: resolved IP denied",
            Self::ConnectError { kind, .. } => match kind {
                ConnectErrorKind::UpgradeFailed { .. } => "Forward proxy: CONNECT upgrade failed",
                ConnectErrorKind::ConnectFailed { .. } => {
                    "Forward proxy: connection to target failed"
                }
                ConnectErrorKind::CopyFailed { .. } => "Forward proxy: CONNECT tunnel error",
            },
            Self::ForwardError { kind, .. } => match kind {
                ForwardErrorKind::ConnectFailed { .. } => "Forward proxy: upstream connect failed",
                ForwardErrorKind::HandshakeFailed { .. } => {
                    "Forward proxy: HTTP/1 handshake failed"
                }
                ForwardErrorKind::SendRequestFailed { .. } => {
                    "Forward proxy: request to backend failed"
                }
            },
        }
    }

    /// HTTP status code hint for mapping errors to builtin responses.
    #[inline]
    #[must_use]
    pub const fn http_status_hint(&self) -> Option<u16> {
        match self {
            Self::ConnectDisabled
            | Self::DomainDenied { .. }
            | Self::PortDenied { .. }
            | Self::DnsUnresolved(_)
            | Self::DnsDeniedIp { .. } => Some(403),
            Self::BadConnectRequest | Self::UnsupportedScheme(_) | Self::MissingHost => Some(400),
            Self::DnsUnavailable(_) => Some(503),
            Self::ConnectError { kind, .. } => match kind {
                ConnectErrorKind::UpgradeFailed { .. }
                | ConnectErrorKind::ConnectFailed { .. }
                | ConnectErrorKind::CopyFailed { .. } => Some(502),
            },
            Self::ForwardError { kind, .. } => match kind {
                ForwardErrorKind::ConnectFailed { .. } => None, // determined by io error kind
                ForwardErrorKind::HandshakeFailed { .. }
                | ForwardErrorKind::SendRequestFailed { .. } => Some(502),
            },
        }
    }
}

impl From<InvalidUri> for ForwardProxyError {
    fn from(e: InvalidUri) -> Self {
        Self::ForwardError {
            address: String::new(),
            kind: ForwardErrorKind::HandshakeFailed {
                error: e.to_string(),
            },
        }
    }
}

impl From<InvalidHeaderValue> for ForwardProxyError {
    fn from(e: InvalidHeaderValue) -> Self {
        Self::ForwardError {
            address: String::new(),
            kind: ForwardErrorKind::HandshakeFailed {
                error: e.to_string(),
            },
        }
    }
}
