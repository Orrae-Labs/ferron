//! Configuration parsing for the HTTP headers module.

use std::error::Error;
use std::str::FromStr;

use ferron_core::config::{ServerConfigurationBlock, ServerConfigurationDirectiveEntry};
use ferron_http::HttpContext;
use http::header::HeaderName;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum HeaderAction {
    /// Append the given value to the header (allows duplicates).
    Append(HeaderName, String),
    /// Replace the header value (removes existing, sets new value).
    Replace(HeaderName, String),
    /// Remove all instances of the header.
    Remove(HeaderName),
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum AllowedOrigins {
    /// The `origins` list contains `*`.
    Any,
    /// Exact origins to echo back. An empty list allows no origin, which leaves CORS disabled.
    Listed(Vec<String>),
}

impl Default for AllowedOrigins {
    fn default() -> Self {
        Self::Listed(Vec::new())
    }
}

impl From<Vec<String>> for AllowedOrigins {
    fn from(origins: Vec<String>) -> Self {
        if origins.iter().any(|origin| origin == "*") {
            Self::Any
        } else {
            Self::Listed(origins)
        }
    }
}

#[derive(Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct CorsConfig {
    pub origins: AllowedOrigins,
    pub methods: Vec<String>,
    pub headers: Vec<String>,
    /// Whether credentials (cookies, auth) are allowed.
    pub credentials: bool,
    /// Preflight cache duration in seconds.
    pub max_age: Option<u32>,
    pub expose_headers: Vec<String>,
}

#[derive(Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct HeadersConfig {
    pub header_actions: Vec<HeaderAction>,
    pub cors: Option<CorsConfig>,
}

fn parse_header_entry(
    entry: &ServerConfigurationDirectiveEntry,
    cfg: &mut HeadersConfig,
    ctx: &HttpContext,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let first_arg = entry
        .args
        .first()
        .ok_or("header requires at least one argument")?
        .as_str()
        .ok_or("header name must be a string")?;

    if let Some(name) = first_arg.strip_prefix('+') {
        let value = entry
            .args
            .get(1)
            .and_then(|v| v.as_string_with_interpolations(ctx))
            .ok_or("header +Name requires a value")?;
        let header_name =
            HeaderName::from_str(name).map_err(|e| format!("Invalid header name '{name}': {e}"))?;
        cfg.header_actions
            .push(HeaderAction::Append(header_name, value));
    } else if let Some(name) = first_arg.strip_prefix('-') {
        let header_name =
            HeaderName::from_str(name).map_err(|e| format!("Invalid header name '{name}': {e}"))?;
        cfg.header_actions.push(HeaderAction::Remove(header_name));
    } else {
        let name = first_arg;
        let value = entry
            .args
            .get(1)
            .and_then(|v| v.as_string_with_interpolations(ctx))
            .ok_or("header Name requires a value")?;
        let header_name =
            HeaderName::from_str(name).map_err(|e| format!("Invalid header name '{name}': {e}"))?;
        cfg.header_actions
            .push(HeaderAction::Replace(header_name, value));
    }

    Ok(())
}

fn parse_cors_block(block: &ServerConfigurationBlock, cors: &mut CorsConfig, ctx: &HttpContext) {
    for (name, entries) in block.directives.iter() {
        match name.as_str() {
            "origins" => {
                cors.origins = AllowedOrigins::from(
                    entries
                        .iter()
                        .flat_map(|entry| &entry.args)
                        .filter_map(|arg| arg.as_string_with_interpolations(ctx))
                        .collect::<Vec<_>>(),
                );
            }
            "methods" => {
                for entry in entries {
                    for arg in &entry.args {
                        if let Some(method) = arg.as_str() {
                            cors.methods.push(method.to_string());
                        }
                    }
                }
            }
            "headers" => {
                for entry in entries {
                    for arg in &entry.args {
                        if let Some(header) = arg.as_str() {
                            cors.headers.push(header.to_string());
                        }
                    }
                }
            }
            "credentials" => {
                if let Some(credentials) = entries
                    .first()
                    .map(ferron_core::config::ServerConfigurationDirectiveEntry::get_flag)
                {
                    cors.credentials = credentials;
                }
            }
            "max_age" => {
                if let Some(max_age_secs) = entries
                    .first()
                    .and_then(|e| e.args.first())
                    .and_then(ferron_core::config::ServerConfigurationValue::as_duration)
                    .map(|d| d.as_secs())
                {
                    // `Access-Control-Max-Age` above `u32::MAX` seconds is capped, not wrapped.
                    cors.max_age = Some(u32::try_from(max_age_secs).unwrap_or(u32::MAX));
                }
            }
            "expose_headers" => {
                for entry in entries {
                    for arg in &entry.args {
                        if let Some(header) = arg.as_str() {
                            cors.expose_headers.push(header.to_string());
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn parse_headers_config(
    ctx: &ferron_http::HttpContext,
) -> Result<Option<HeadersConfig>, Box<dyn Error + Send + Sync>> {
    let header_entries = ctx.configuration.get_entries("header", false);
    let cors_entries = ctx.configuration.get_entries("cors", false);

    if header_entries.is_empty() && cors_entries.is_empty() {
        return Ok(None);
    }

    let mut cfg = HeadersConfig::default();

    for entry in &header_entries {
        parse_header_entry(entry, &mut cfg, ctx)?;
    }

    for entry in &cors_entries {
        let mut cors = CorsConfig::default();
        if let Some(block) = &entry.children {
            parse_cors_block(block, &mut cors, ctx);
        }
        cfg.cors = Some(cors);
    }

    Ok(Some(cfg))
}
