use std::error::Error as StdError;
use std::fmt;

use http::StatusCode;

/// Typed errors for the HTTP reverse proxy.
#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum ProxyError {
    InvalidUpstreamUrl(String),
    ConnectFailed(String),
    ConnectFailedUnavailable(String),
    Io(std::io::Error),
    Hyper(hyper::Error),
    Http(http::Error),
    TlsHandshakeFailed(String),
    ProxyProtocolWriteFailed(String),
    RequestConstructError(String),
    SendRequestError(String),
    Timeout(String),
    Other(String),
}

impl fmt::Display for ProxyError {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUpstreamUrl(u) => write!(f, "Invalid upstream URL: {u}"),
            Self::ConnectFailed(s) | Self::ConnectFailedUnavailable(s) => {
                write!(f, "Connect failed: {s}")
            }
            Self::Io(e) => write!(f, "IO error: {e}"),
            Self::Hyper(e) => write!(f, "Hyper error: {e}"),
            Self::Http(e) => write!(f, "HTTP error: {e}"),
            Self::TlsHandshakeFailed(s) => write!(f, "TLS handshake failed: {s}"),
            Self::ProxyProtocolWriteFailed(s) => {
                write!(f, "PROXY protocol write failed: {s}")
            }
            Self::RequestConstructError(s) => write!(f, "Request construct failed: {s}"),
            Self::SendRequestError(s) => write!(f, "Send request failed: {s}"),
            Self::Timeout(s) => write!(f, "Timeout: {s}"),
            Self::Other(s) => write!(f, "{s}"),
        }
    }
}

impl StdError for ProxyError {
    #[inline]
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Hyper(e) => Some(e),
            Self::Http(e) => Some(e),
            Self::InvalidUpstreamUrl(_)
            | Self::ConnectFailed(_)
            | Self::ConnectFailedUnavailable(_)
            | Self::TlsHandshakeFailed(_)
            | Self::ProxyProtocolWriteFailed(_)
            | Self::RequestConstructError(_)
            | Self::SendRequestError(_)
            | Self::Timeout(_)
            | Self::Other(_) => None,
        }
    }
}

impl From<std::io::Error> for ProxyError {
    #[inline]
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<hyper::Error> for ProxyError {
    #[inline]
    fn from(e: hyper::Error) -> Self {
        Self::Hyper(e)
    }
}

impl From<http::Error> for ProxyError {
    #[inline]
    fn from(e: http::Error) -> Self {
        Self::Http(e)
    }
}

impl From<http::uri::InvalidUri> for ProxyError {
    #[inline]
    fn from(e: http::uri::InvalidUri) -> Self {
        Self::RequestConstructError(e.to_string())
    }
}

impl From<http::header::InvalidHeaderValue> for ProxyError {
    #[inline]
    fn from(e: http::header::InvalidHeaderValue) -> Self {
        Self::RequestConstructError(e.to_string())
    }
}

impl From<String> for ProxyError {
    #[inline]
    fn from(s: String) -> Self {
        Self::Other(s)
    }
}

impl From<&str> for ProxyError {
    #[inline]
    fn from(s: &str) -> Self {
        Self::Other(s.to_string())
    }
}

impl From<Box<dyn StdError + Send + Sync>> for ProxyError {
    #[inline]
    fn from(e: Box<dyn StdError + Send + Sync>) -> Self {
        Self::Other(e.to_string())
    }
}

impl ProxyError {
    /// Machine-friendly error type identifier.
    #[inline]
    #[must_use]
    pub(crate) const fn error_type(&self) -> &'static str {
        match self {
            Self::InvalidUpstreamUrl(_) => "invalid_upstream_url",
            Self::ConnectFailed(_) | Self::ConnectFailedUnavailable(_) => "connect_failed",
            Self::Io(_) => "io_error",
            Self::Hyper(_) => "hyper_error",
            Self::Http(_) => "http_error",
            Self::TlsHandshakeFailed(_) => "tls_handshake_failed",
            Self::ProxyProtocolWriteFailed(_) => "proxy_protocol_write_failed",
            Self::RequestConstructError(_) => "request_construct_error",
            Self::SendRequestError(_) => "send_request_error",
            Self::Timeout(_) => "timeout",
            Self::Other(_) => "other",
        }
    }

    /// Short human-readable summary suitable for log.summary.
    #[inline]
    #[must_use]
    pub(crate) const fn summary(&self) -> &'static str {
        match self {
            Self::InvalidUpstreamUrl(_) => "Reverse proxy: invalid upstream URL",
            Self::ConnectFailed(_) => "Reverse proxy: connect failed",
            Self::ConnectFailedUnavailable(_) => "Reverse proxy: connect failed (unavailable)",
            Self::Io(_) => "Reverse proxy: backend I/O error",
            Self::Hyper(_) => "Reverse proxy: hyper client error",
            Self::Http(_) => "Reverse proxy: HTTP error",
            Self::TlsHandshakeFailed(_) => "Reverse proxy: TLS handshake failed",
            Self::ProxyProtocolWriteFailed(_) => "Reverse proxy: PROXY protocol write failed",
            Self::RequestConstructError(_) => "Reverse proxy: request construction failed",
            Self::SendRequestError(_) => "Reverse proxy: sending request failed",
            Self::Timeout(_) => "Reverse proxy: timeout",
            Self::Other(_) => "Reverse proxy: other error",
        }
    }

    /// Optional HTTP status hint for mapping errors to builtin responses.
    ///
    /// This is the single mapping from proxy errors to HTTP statuses; the
    /// io-kind classification previously split across helpers lives here.
    #[inline]
    #[must_use]
    pub(crate) fn http_status_hint(&self) -> Option<StatusCode> {
        match self {
            Self::ConnectFailedUnavailable(_) => Some(StatusCode::SERVICE_UNAVAILABLE),
            Self::Timeout(_) => Some(StatusCode::GATEWAY_TIMEOUT),
            Self::Io(io_err) => Some(match io_err.kind() {
                std::io::ErrorKind::ConnectionRefused
                | std::io::ErrorKind::NotFound
                | std::io::ErrorKind::HostUnreachable => StatusCode::SERVICE_UNAVAILABLE,
                std::io::ErrorKind::TimedOut => StatusCode::GATEWAY_TIMEOUT,
                std::io::ErrorKind::PermissionDenied
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::UnexpectedEof
                | std::io::ErrorKind::Other
                | _ => StatusCode::BAD_GATEWAY,
            }),
            Self::Other(_) => None,
            // 502 Bad Gateway by default
            Self::InvalidUpstreamUrl(_)
            | Self::ConnectFailed(_)
            | Self::Hyper(_)
            | Self::Http(_)
            | Self::TlsHandshakeFailed(_)
            | Self::ProxyProtocolWriteFailed(_)
            | Self::RequestConstructError(_)
            | Self::SendRequestError(_) => Some(StatusCode::BAD_GATEWAY),
        }
    }
}
