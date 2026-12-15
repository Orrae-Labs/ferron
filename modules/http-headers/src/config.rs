//! Configuration parsing for the HTTP headers module.

use std::error::Error;
use std::fmt;
use std::str::FromStr;

use ferron_core::config::{ServerConfigurationBlock, ServerConfigurationDirectiveEntry};
use ferron_http::HttpContext;
use http::header::{HeaderName, InvalidHeaderName};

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

#[derive(Clone, Copy)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum HeaderOperation {
    Append,
    Replace,
    Remove,
}

/// Splits the first `header` argument into its operation and header name: `+Name` appends,
/// `-Name` removes, and a bare `Name` replaces.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn split_header_target(arg: &str) -> (HeaderOperation, &str) {
    arg.strip_prefix('+')
        .map(|name| (HeaderOperation::Append, name))
        .or_else(|| {
            arg.strip_prefix('-')
                .map(|name| (HeaderOperation::Remove, name))
        })
        .unwrap_or((HeaderOperation::Replace, arg))
}

#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum HeaderEntryError {
    MissingArgument,
    NameNotString,
    MissingAppendValue,
    MissingReplaceValue,
    InvalidName {
        name: String,
        source: InvalidHeaderName,
    },
}

impl fmt::Display for HeaderEntryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingArgument => f.write_str("header requires at least one argument"),
            Self::NameNotString => f.write_str("header name must be a string"),
            Self::MissingAppendValue => f.write_str("header +Name requires a value"),
            Self::MissingReplaceValue => f.write_str("header Name requires a value"),
            Self::InvalidName { name, source } => {
                write!(f, "Invalid header name '{name}': {source}")
            }
        }
    }
}

impl Error for HeaderEntryError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::MissingArgument
            | Self::NameNotString
            | Self::MissingAppendValue
            | Self::MissingReplaceValue => None,
            // Display already prints `source`, so the chain continues below it.
            Self::InvalidName { source, .. } => source.source(),
        }
    }
}

fn parse_header_entry(
    entry: &ServerConfigurationDirectiveEntry,
    ctx: &HttpContext,
) -> Result<HeaderAction, HeaderEntryError> {
    let first_arg = entry
        .args
        .first()
        .ok_or(HeaderEntryError::MissingArgument)?
        .as_str()
        .ok_or(HeaderEntryError::NameNotString)?;
    let value = || {
        entry
            .args
            .get(1)
            .and_then(|v| v.as_string_with_interpolations(ctx))
    };
    let (operation, name) = split_header_target(first_arg);
    let header_name = || {
        HeaderName::from_str(name).map_err(|source| HeaderEntryError::InvalidName {
            name: name.to_string(),
            source,
        })
    };

    Ok(match operation {
        HeaderOperation::Append => {
            let value = value().ok_or(HeaderEntryError::MissingAppendValue)?;
            HeaderAction::Append(header_name()?, value)
        }
        HeaderOperation::Replace => {
            let value = value().ok_or(HeaderEntryError::MissingReplaceValue)?;
            HeaderAction::Replace(header_name()?, value)
        }
        HeaderOperation::Remove => HeaderAction::Remove(header_name()?),
    })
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
) -> Result<Option<HeadersConfig>, HeaderEntryError> {
    let header_entries = ctx.configuration.get_entries("header", false);
    let cors_entries = ctx.configuration.get_entries("cors", false);

    if header_entries.is_empty() && cors_entries.is_empty() {
        return Ok(None);
    }

    let mut cfg = HeadersConfig::default();

    for entry in &header_entries {
        cfg.header_actions.push(parse_header_entry(entry, ctx)?);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_target_prefix_selects_operation() {
        assert!(matches!(
            split_header_target("+X-A"),
            (HeaderOperation::Append, "X-A")
        ));
        assert!(matches!(
            split_header_target("-X-A"),
            (HeaderOperation::Remove, "X-A")
        ));
        assert!(matches!(
            split_header_target("X-A"),
            (HeaderOperation::Replace, "X-A")
        ));
    }

    #[test]
    fn invalid_name_error_prints_its_cause_once() {
        let source = HeaderName::from_str("bad name").unwrap_err();
        let error = HeaderEntryError::InvalidName {
            name: "bad name".to_string(),
            source,
        };
        assert_eq!(
            error.to_string(),
            "Invalid header name 'bad name': invalid HTTP header name"
        );
        assert!(error.source().is_none());
    }
}
