//! Configuration parsing for the forwarded authentication module.

use std::str::FromStr;
use std::time::Duration;

use ferron_core::config::ServerConfigurationValue;
use http::Method;
use http::header::HeaderName;

/// Parsed forwarded authentication configuration.
#[derive(Clone, Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ForwardedAuthConfig {
    /// Authentication backend URL
    pub backend_url: String,
    /// Unix socket path (optional)
    pub unix_socket: Option<String>,
    /// Connection limit for this backend
    pub connection_limit: Option<usize>,
    /// Idle timeout for connections
    pub idle_timeout: Duration,
    /// Disable TLS certificate verification
    pub no_verification: bool,
    /// Headers to copy from auth response to original request
    pub copy_headers: Vec<HeaderName>,
    /// Whether to intercept upstream error responses
    pub intercept_errors: bool,
    /// Headers to add to the auth request (`request_header +Name`)
    pub headers_to_add: Vec<(HeaderName, String)>,
    /// Headers to replace on the auth request (`request_header Name`)
    pub headers_to_replace: Vec<(HeaderName, String)>,
    /// Headers to remove from the auth request (`request_header -Name`)
    pub headers_to_remove: Vec<HeaderName>,
    /// Whether to append the original URI to the auth request URL
    pub append_uri: bool,
    /// HTTP method used for forwarded authentication:
    pub method: Method,
}

impl Default for ForwardedAuthConfig {
    fn default() -> Self {
        Self {
            backend_url: String::new(),
            unix_socket: None,
            connection_limit: None,
            idle_timeout: Duration::from_millis(60_000), // 60 seconds
            no_verification: false,
            copy_headers: Vec::new(),
            intercept_errors: false,
            headers_to_add: Vec::new(),
            headers_to_replace: Vec::new(),
            headers_to_remove: Vec::new(),
            append_uri: false,
            method: Method::GET,
        }
    }
}

/// Parse a single `request_header` entry into the given config, supporting
/// `+Name` (append), `-Name` (remove), and bare `Name` (replace) forms.
fn parse_request_header_entry(
    entry: &ferron_core::config::ServerConfigurationDirectiveEntry,
    cfg: &mut ForwardedAuthConfig,
    ctx: &ferron_http::HttpContext,
) -> Result<(), Box<dyn std::error::Error>> {
    let Some(first_arg) = entry.args.first() else {
        return Err("request_header requires at least one argument".into());
    };

    let first_arg = first_arg
        .as_str()
        .ok_or("request_header name must be a string")?;

    match first_arg.chars().next() {
        Some('+') => {
            let name = &first_arg[1..];
            let value = entry
                .args
                .get(1)
                .and_then(|v| v.as_string_with_interpolations(ctx))
                .ok_or("request_header +Name requires a value")?;
            let header_name = HeaderName::from_str(name)
                .map_err(|e| format!("Invalid header name '{name}': {e}"))?;
            cfg.headers_to_add.push((header_name, value));
        }
        Some('-') => {
            let name = &first_arg[1..];
            let header_name = HeaderName::from_str(name)
                .map_err(|e| format!("Invalid header name '{name}': {e}"))?;
            cfg.headers_to_remove.push(header_name);
        }
        _ => {
            let name = first_arg;
            let value = entry
                .args
                .get(1)
                .and_then(|v| v.as_string_with_interpolations(ctx))
                .ok_or("request_header Name requires a value")?;
            let header_name = HeaderName::from_str(name)
                .map_err(|e| format!("Invalid header name '{name}': {e}"))?;
            cfg.headers_to_replace.push((header_name, value));
        }
    }

    Ok(())
}

/// Parse forwarded authentication configuration from HTTP context.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn parse_forwarded_auth_from_context(
    ctx: &ferron_http::HttpContext,
) -> Result<Vec<ForwardedAuthConfig>, Box<dyn std::error::Error>> {
    let block = &ctx.configuration;

    let auth_to_entries = block.get_entries("auth_to", false);
    let mut parsed_auth_to_entries = Vec::with_capacity(auth_to_entries.len());

    for auth_to_entry in auth_to_entries {
        let mut config = ForwardedAuthConfig::default();

        // Parse backend URL (required)
        let mut backend_url = match &auth_to_entry.args.first() {
            Some(ServerConfigurationValue::String(url, _)) => Some(url.clone()),
            Some(url @ ServerConfigurationValue::InterpolatedString(_, _)) => {
                url.as_string_with_interpolations(ctx)
            }
            Some(ServerConfigurationValue::Boolean(false, _)) => return Ok(vec![]), // Disabled
            Some(ServerConfigurationValue::Boolean(true, _)) | None => None,
            Some(ServerConfigurationValue::Number(..) | ServerConfigurationValue::Float(..)) => {
                return Err("auth_to backend URL must be a string".into());
            }
        };

        let last = match &auth_to_entry.children {
            Some(children) => parse_auth_to_children(children, &mut config, &mut backend_url, ctx)?,
            None => false,
        };

        if let Some(backend_url) = backend_url {
            config.backend_url = backend_url;
        } else {
            return Err("auth_to directive requires a backend URL".into());
        }

        parsed_auth_to_entries.push(config);

        if last {
            break;
        }
    }

    Ok(parsed_auth_to_entries)
}

/// Applies the sub-directives of an `auth_to { ... }` block to `config`. Fills `backend_url`
/// from `url` when the directive itself gave none.
///
/// Returns whether the block sets `last`.
///
/// # Errors
///
/// Returns an error when a `request_header` entry is invalid.
fn parse_auth_to_children(
    children: &ferron_core::config::ServerConfigurationBlock,
    config: &mut ForwardedAuthConfig,
    backend_url: &mut Option<String>,
    ctx: &ferron_http::HttpContext,
) -> Result<bool, Box<dyn std::error::Error>> {
    // Parse backend URL (if not set)
    if backend_url.is_none()
        && let Some(url_entries) = children.directives.get("url")
        && let Some(entry) = url_entries.first()
        && let Some(url) = entry
            .args
            .first()
            .and_then(|a| a.as_string_with_interpolations(ctx))
    {
        *backend_url = Some(url);
    }

    if let Some(unix_entries) = children.directives.get("unix")
        && let Some(entry) = unix_entries.first()
        && let Some(path) = entry
            .args
            .first()
            .and_then(|a| a.as_string_with_interpolations(ctx))
    {
        config.unix_socket = Some(path);
    }

    if let Some(limit_entries) = children.directives.get("limit")
        && let Some(entry) = limit_entries.first()
        && let [limit_arg] = entry.args.as_slice()
    {
        match limit_arg {
            ServerConfigurationValue::Number(limit, _) => {
                // A negative limit has no meaning; treat it, like an oversized one, as unbounded.
                config.connection_limit = Some(usize::try_from(*limit).unwrap_or(usize::MAX));
            }
            ServerConfigurationValue::Boolean(false, _) => {
                config.connection_limit = None; // Explicitly disabled
            }
            ServerConfigurationValue::String(..)
            | ServerConfigurationValue::Float(..)
            | ServerConfigurationValue::Boolean(true, _)
            | ServerConfigurationValue::InterpolatedString(..) => {}
        }
    }

    if let Some(idle_timeout_entries) = children.directives.get("idle_timeout")
        && let Some(entry) = idle_timeout_entries.first()
        && let [timeout_arg] = entry.args.as_slice()
    {
        match timeout_arg {
            ServerConfigurationValue::Number(timeout_ms, _) => {
                // A negative timeout saturates to the longest one, as the old wrapping cast did for -1.
                config.idle_timeout =
                    Duration::from_millis(u64::try_from(*timeout_ms).unwrap_or(u64::MAX));
            }
            ServerConfigurationValue::String(timeout_str, _) => {
                if let Ok(timeout_ms) = timeout_str.parse::<u64>() {
                    config.idle_timeout = Duration::from_millis(timeout_ms);
                }
            }
            ServerConfigurationValue::Boolean(false, _) => {
                config.idle_timeout = Duration::from_millis(60_000);
                // Reset to default
            }
            ServerConfigurationValue::Float(..)
            | ServerConfigurationValue::Boolean(true, _)
            | ServerConfigurationValue::InterpolatedString(..) => {}
        }
    }

    if children.get_flag("no_verification") {
        config.no_verification = true;
    }

    if let Some(copy_entries) = children.directives.get("copy") {
        for entry in copy_entries {
            for arg in &entry.args {
                match arg {
                    ServerConfigurationValue::String(header_name, _) => {
                        if let Ok(header) = HeaderName::from_str(header_name) {
                            config.copy_headers.push(header);
                        }
                    }
                    ServerConfigurationValue::Number(..)
                    | ServerConfigurationValue::Float(..)
                    | ServerConfigurationValue::Boolean(..)
                    | ServerConfigurationValue::InterpolatedString(..) => {}
                }
            }
        }
    }

    if let Some(request_header_entries) = children.directives.get("request_header") {
        for entry in request_header_entries {
            parse_request_header_entry(entry, config, ctx)?;
        }
    }

    if children.get_flag("intercept_errors") {
        config.intercept_errors = true;
    }

    if children.get_flag("append_uri") {
        config.append_uri = true;
    }

    if let Some(method) = children
        .get_value("method")
        .and_then(|m| m.as_string_with_interpolations(ctx))
        .and_then(|m| Method::from_str(&m.to_ascii_uppercase()).ok())
    {
        config.method = method;
    }

    Ok(children.get_flag("last"))
}
