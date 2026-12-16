//! Configuration parsing for the forwarded authentication module.

use std::str::FromStr;

use ferron_core::config::{ServerConfigurationBlock, ServerConfigurationValue};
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

enum RequestHeaderEdit {
    Add(HeaderName, String),
    Replace(HeaderName, String),
    Remove(HeaderName),
}

/// The name argument of a `request_header` entry: `+Name` appends, `-Name` removes, and a bare
/// `Name` replaces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum RequestHeaderSpec<'spec> {
    Add(&'spec str),
    Replace(&'spec str),
    Remove(&'spec str),
}

/// A `request_header` name that is not a valid HTTP header name.
#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct InvalidRequestHeaderName {
    name: String,
    source: http::header::InvalidHeaderName,
}

impl std::fmt::Display for InvalidRequestHeaderName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Invalid header name '{}': {}", self.name, self.source)
    }
}

impl std::error::Error for InvalidRequestHeaderName {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

impl<'spec> RequestHeaderSpec<'spec> {
    pub(crate) fn parse(spec: &'spec str) -> Self {
        match (spec.strip_prefix('+'), spec.strip_prefix('-')) {
            (Some(name), _) => Self::Add(name),
            (None, Some(name)) => Self::Remove(name),
            (None, None) => Self::Replace(spec),
        }
    }

    pub(crate) const fn name(self) -> &'spec str {
        match self {
            Self::Add(name) | Self::Replace(name) | Self::Remove(name) => name,
        }
    }

    pub(crate) const fn needs_value(self) -> bool {
        match self {
            Self::Add(_) | Self::Replace(_) => true,
            Self::Remove(_) => false,
        }
    }

    /// # Errors
    ///
    /// Returns [`InvalidRequestHeaderName`] when the name is not a valid header name.
    pub(crate) fn header_name(self) -> Result<HeaderName, InvalidRequestHeaderName> {
        let name = self.name();
        HeaderName::from_str(name).map_err(|source| InvalidRequestHeaderName {
            name: name.to_owned(),
            source,
        })
    }
}

/// Parse a single `request_header` entry.
fn parse_request_header_entry(
    entry: &ferron_core::config::ServerConfigurationDirectiveEntry,
    ctx: &ferron_http::HttpContext,
) -> Result<RequestHeaderEdit, Box<dyn std::error::Error>> {
    let Some(first_arg) = entry.args.first() else {
        return Err("request_header requires at least one argument".into());
    };

    let first_arg = first_arg
        .as_str()
        .ok_or("request_header name must be a string")?;

    let spec = RequestHeaderSpec::parse(first_arg);
    match spec {
        RequestHeaderSpec::Add(_) => {
            let value = entry
                .args
                .get(1)
                .and_then(|v| v.as_string_with_interpolations(ctx))
                .ok_or("request_header +Name requires a value")?;
            Ok(RequestHeaderEdit::Add(spec.header_name()?, value))
        }
        RequestHeaderSpec::Remove(_) => Ok(RequestHeaderEdit::Remove(spec.header_name()?)),
        RequestHeaderSpec::Replace(_) => {
            let value = entry
                .args
                .get(1)
                .and_then(|v| v.as_string_with_interpolations(ctx))
                .ok_or("request_header Name requires a value")?;
            Ok(RequestHeaderEdit::Replace(spec.header_name()?, value))
        }
    }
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
        // Parse backend URL (required)
        let directive_url = match &auth_to_entry.args.first() {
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

        let children = auth_to_entry.children.as_ref();
        parsed_auth_to_entries.push(parse_auth_to_block(directive_url, children, ctx)?);

        if children.is_some_and(|block| block.get_flag("last")) {
            break;
        }
    }

    Ok(parsed_auth_to_entries)
}

fn first_entry_args<'block>(
    block: Option<&'block ServerConfigurationBlock>,
    name: &str,
) -> Option<&'block [ServerConfigurationValue]> {
    block
        .and_then(|block| block.directives.get(name))
        .and_then(|entries| entries.first())
        .map(|entry| entry.args.as_slice())
}

fn first_string_arg(
    block: Option<&ServerConfigurationBlock>,
    name: &str,
    ctx: &ferron_http::HttpContext,
) -> Option<String> {
    first_entry_args(block, name)
        .and_then(<[ServerConfigurationValue]>::first)
        .and_then(|arg| arg.as_string_with_interpolations(ctx))
}

/// Builds the configuration of one `auth_to` entry from the URL its directive gave (if any) and
/// its `auth_to { ... }` block (if any). The block's `url` applies only when the directive gave
/// none.
///
/// # Errors
///
/// Returns an error when a `request_header` entry is invalid, or when neither the directive nor
/// the block gives a backend URL.
fn parse_auth_to_block(
    directive_url: Option<String>,
    children: Option<&ServerConfigurationBlock>,
    ctx: &ferron_http::HttpContext,
) -> Result<ForwardedAuthConfig, Box<dyn std::error::Error>> {
    let backend_url = directive_url.or_else(|| first_string_arg(children, "url", ctx));

    let connection_limit = match first_entry_args(children, "limit") {
        Some([limit_arg]) => match limit_arg {
            ServerConfigurationValue::Number(limit, _) => {
                // A negative limit has no meaning; treat it, like an oversized one, as unbounded.
                Some(usize::try_from(*limit).unwrap_or(usize::MAX))
            }
            ServerConfigurationValue::Boolean(..)
            | ServerConfigurationValue::String(..)
            | ServerConfigurationValue::Float(..)
            | ServerConfigurationValue::InterpolatedString(..) => None,
        },
        Some([] | [_, _, ..]) | None => None,
    };

    // FIXME: the `idle_timeout` sub-directive is validated but ignored. The pool applies the
    // client-wide `DEFAULT_IDLE_TIMEOUT` to every backend.

    let mut copy_headers = Vec::new();
    for entry in children
        .and_then(|block| block.directives.get("copy"))
        .into_iter()
        .flatten()
    {
        for arg in &entry.args {
            match arg {
                ServerConfigurationValue::String(header_name, _) => {
                    if let Ok(header) = HeaderName::from_str(header_name) {
                        copy_headers.push(header);
                    }
                }
                ServerConfigurationValue::Number(..)
                | ServerConfigurationValue::Float(..)
                | ServerConfigurationValue::Boolean(..)
                | ServerConfigurationValue::InterpolatedString(..) => {}
            }
        }
    }

    let mut headers_to_add = Vec::new();
    let mut headers_to_replace = Vec::new();
    let mut headers_to_remove = Vec::new();
    for entry in children
        .and_then(|block| block.directives.get("request_header"))
        .into_iter()
        .flatten()
    {
        match parse_request_header_entry(entry, ctx)? {
            RequestHeaderEdit::Add(name, value) => headers_to_add.push((name, value)),
            RequestHeaderEdit::Replace(name, value) => headers_to_replace.push((name, value)),
            RequestHeaderEdit::Remove(name) => headers_to_remove.push(name),
        }
    }

    let Some(backend_url) = backend_url else {
        return Err("auth_to directive requires a backend URL".into());
    };

    Ok(ForwardedAuthConfig {
        backend_url,
        unix_socket: first_string_arg(children, "unix", ctx),
        connection_limit,
        no_verification: children.is_some_and(|block| block.get_flag("no_verification")),
        copy_headers,
        intercept_errors: children.is_some_and(|block| block.get_flag("intercept_errors")),
        headers_to_add,
        headers_to_replace,
        headers_to_remove,
        append_uri: children.is_some_and(|block| block.get_flag("append_uri")),
        method: children
            .and_then(|block| block.get_value("method"))
            .and_then(|m| m.as_string_with_interpolations(ctx))
            .and_then(|m| Method::from_str(&m.to_ascii_uppercase()).ok())
            .unwrap_or(Method::GET),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_header_spec_reads_the_leading_sign() {
        assert_eq!(
            RequestHeaderSpec::parse("+X-A"),
            RequestHeaderSpec::Add("X-A")
        );
        assert_eq!(
            RequestHeaderSpec::parse("-X-A"),
            RequestHeaderSpec::Remove("X-A")
        );
        assert_eq!(
            RequestHeaderSpec::parse("X-A"),
            RequestHeaderSpec::Replace("X-A")
        );
        assert_eq!(RequestHeaderSpec::parse("+"), RequestHeaderSpec::Add(""));
        assert_eq!(RequestHeaderSpec::parse(""), RequestHeaderSpec::Replace(""));
    }

    #[test]
    fn request_header_spec_only_remove_takes_no_value() {
        assert!(RequestHeaderSpec::Add("X-A").needs_value());
        assert!(RequestHeaderSpec::Replace("X-A").needs_value());
        assert!(!RequestHeaderSpec::Remove("X-A").needs_value());
    }

    #[test]
    fn request_header_spec_reports_an_invalid_name() {
        assert_eq!(
            RequestHeaderSpec::parse("+X-A").header_name().unwrap(),
            HeaderName::from_static("x-a")
        );
        let error = RequestHeaderSpec::parse("-bad name")
            .header_name()
            .unwrap_err();
        assert_eq!(error.name, "bad name");
        let message = error.to_string();
        assert!(
            message.starts_with("Invalid header name 'bad name': "),
            "{message}"
        );
    }
}
