//! Key extraction strategies for rate limiting.
//!
//! Supported key types:
//! - `remote_address`: the client's IP address
//! - `uri`: the request URI path
//! - `request.header.<name>`: value of a specific request header

use ferron_http::HttpContext;

/// Strategy for extracting a rate limit key from an HTTP request.
#[derive(Debug, Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum KeyExtractor {
    /// Use the client's remote IP address as the key.
    RemoteAddress,
    /// Use the request URI path as the key.
    Uri,
    /// Use the value of a specific request header as the key.
    Header(String),
}

impl KeyExtractor {
    /// Parse a key extractor from a configuration string.
    ///
    /// Supported formats:
    /// - `"remote_address"` -> `RemoteAddress`
    /// - `"uri"` -> `Uri`
    /// - `"request.header.X-Api-Key"` -> `Header("X-Api-Key")`
    #[must_use]
    pub(crate) fn parse(s: &str) -> Option<Self> {
        match s {
            "remote_address" => Some(Self::RemoteAddress),
            "uri" => Some(Self::Uri),
            _ => s.strip_prefix("request.header.").and_then(|header_name| {
                if header_name.is_empty() {
                    None
                } else {
                    Some(Self::Header(header_name.to_string()))
                }
            }),
        }
    }

    /// Extract a rate limit key from the given HTTP context.
    ///
    /// Returns `None` if the key cannot be extracted (e.g., header not present).
    pub(crate) fn extract(&self, ctx: &HttpContext) -> Option<String> {
        match self {
            Self::RemoteAddress => ctx.remote_address.map(|a| a.ip().to_string()),
            Self::Uri => ctx.routing_uri.as_ref().map_or_else(
                || ctx.req.as_ref().map(|r| r.uri().path().to_string()),
                |uri| Some(uri.path().to_string()),
            ),
            Self::Header(name) => ctx.req.as_ref().and_then(|r| {
                r.headers()
                    .get(name.as_str())
                    .and_then(|v| v.to_str().ok())
                    .map(std::string::ToString::to_string)
            }),
        }
    }
}
