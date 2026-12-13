use std::error::Error;
use std::str::FromStr;

use ferron_core::config::ServerConfigurationDirectiveEntry;
use http::header::HeaderName;

use super::types::ProxyConfig;
use super::{first_duration, first_flag, first_str};

/// Parses a `request_header` entry (`+Name value`, `-Name` or `Name value`).
///
/// # Errors
///
/// Returns an error when the name is missing or not a valid header name, or
/// when an add or replace form has no value.
#[inline]
pub(super) fn parse_request_header_entry(
    entry: &ServerConfigurationDirectiveEntry,
    cfg: &mut ProxyConfig,
    ctx: &ferron_http::HttpContext,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let first_arg = entry
        .args
        .first()
        .ok_or("request_header requires at least one argument")?
        .as_str()
        .ok_or("request_header name must be a string")?;

    if let Some(name) = first_arg.strip_prefix('+') {
        let value = entry
            .args
            .get(1)
            .and_then(|v| v.as_string_with_interpolations(ctx))
            .ok_or("request_header +Name requires a value")?;
        let header_name =
            HeaderName::from_str(name).map_err(|e| format!("Invalid header name '{name}': {e}"))?;
        cfg.headers_to_add.push((header_name, value));
    } else if let Some(name) = first_arg.strip_prefix('-') {
        let header_name =
            HeaderName::from_str(name).map_err(|e| format!("Invalid header name '{name}': {e}"))?;
        cfg.headers_to_remove.push(header_name);
    } else {
        let name = first_arg;
        let value = entry
            .args
            .get(1)
            .and_then(|v| v.as_string_with_interpolations(ctx))
            .ok_or("request_header Name requires a value")?;
        let header_name =
            HeaderName::from_str(name).map_err(|e| format!("Invalid header name '{name}': {e}"))?;
        cfg.headers_to_replace.push((header_name, value));
    }

    Ok(())
}

/// Parses the sub-block of a `cookie` affinity.
fn parse_cookie_affinity(
    entry: &ServerConfigurationDirectiveEntry,
) -> Result<crate::types::affinity::CookieAffinityConfig, Box<dyn Error + Send + Sync>> {
    use crate::types::affinity::{CookieAffinityConfig, SameSiteMode};

    let mut cookie_cfg = CookieAffinityConfig::default();
    let Some(block) = &entry.children else {
        return Ok(cookie_cfg);
    };
    for (name, entries) in block.directives.iter() {
        match name.as_str() {
            "name" => {
                if let Some(cookie_name) = first_str(entries) {
                    cookie_cfg.name = cookie_name.to_string();
                }
            }
            "ttl" => {
                if let Some(ttl) = first_duration(entries) {
                    cookie_cfg.ttl = Some(ttl);
                }
            }
            "path" => {
                if let Some(path) = first_str(entries) {
                    cookie_cfg.path = path.to_string();
                }
            }
            "domain" => {
                if let Some(domain) = first_str(entries) {
                    cookie_cfg.domain = Some(domain.to_string());
                }
            }
            "secure" => {
                cookie_cfg.secure = first_flag(entries).unwrap_or(true);
            }
            "httponly" => {
                cookie_cfg.httponly = first_flag(entries).unwrap_or(true);
            }
            "samesite" => {
                if let Some(mode) = first_str(entries) {
                    cookie_cfg.samesite = match mode.to_lowercase().as_str() {
                        "strict" => SameSiteMode::Strict,
                        "lax" => SameSiteMode::Lax,
                        "none" => SameSiteMode::None,
                        _ => {
                            return Err(format!(
                                "Invalid samesite mode: {mode}, must be strict, lax, or none"
                            )
                            .into())
                        }
                    };
                }
            }
            _ => {}
        }
    }
    Ok(cookie_cfg)
}

/// Parses an `affinity` directive of the given type.
///
/// # Errors
///
/// Returns an error for an unknown affinity type, an invalid cookie
/// `samesite` mode, or a missing or invalid header name or hash variable.
#[inline]
pub(super) fn parse_affinity_entry(
    affinity_name: &str,
    entry: &ServerConfigurationDirectiveEntry,
) -> Result<crate::types::affinity::AffinityConfig, Box<dyn Error + Send + Sync>> {
    use crate::types::affinity::{AffinityConfig, AffinityType};

    let affinity_type = match affinity_name {
        "cookie" => AffinityType::Cookie(parse_cookie_affinity(entry)?),
        "header" => {
            let header_name = entry
                .children
                .as_ref()
                .and_then(|block| block.directives.get("name"))
                .and_then(|entries| first_str(entries))
                .ok_or("header affinity requires a 'name' subdirective")?;
            let header_name = HeaderName::from_str(header_name)
                .map_err(|e| format!("Invalid header name '{header_name}': {e}"))?;
            AffinityType::Header(header_name)
        }
        "ip" => AffinityType::Ip,
        "hash" => {
            let mut variable: Option<String> = None;
            if let Some(block) = &entry.children {
                for (name, entries) in block.directives.iter() {
                    if name.as_str() == "variable" {
                        if let Some(name) = first_str(entries) {
                            variable = Some(name.to_string());
                        }
                    }
                }
            }
            let variable = variable.ok_or("hash affinity requires a 'variable' subdirective")?;
            AffinityType::Hash { variable }
        }
        _ => {
            return Err(format!(
                "Invalid affinity type: {affinity_name}, must be cookie, header, ip, or hash"
            )
            .into())
        }
    };

    Ok(AffinityConfig { affinity_type })
}
