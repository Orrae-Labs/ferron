//! Configuration parsing for `status`, `abort`, `block`, and `allow` directives.

use std::net::IpAddr;
use std::sync::Arc;

use cidr::IpCidr;
use ferron_core::config::ServerConfigurationValue;
use ferron_core::config::layer::LayeredConfiguration;
use ferron_http::HttpContext;
use http::StatusCode;
use regex::Regex;

use crate::ResponseEngine;

/// Operator-chosen identifier of a status rule, surfaced as the `ferron.rule_id` metric label.
/// It is built only from a plain string value, never an interpolated one, so the label set
/// stays bounded.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct RuleName(String);

impl RuleName {
    pub(crate) fn from_value(value: &ServerConfigurationValue) -> Option<Self> {
        value.as_str().map(|name| Self(name.to_string()))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// A rule for returning a custom status code.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct StatusRule {
    pub status_code: StatusCode,
    pub name: Option<RuleName>,
    /// Optional exact path match.
    pub url: Option<String>,
    /// Optional regex match against the request path.
    pub regex: Option<Arc<Regex>>,
    /// Optional redirect destination for 3xx responses.
    pub location: Option<String>,
    pub body: Option<String>,
}

/// Configuration for the `abort` directive.
#[derive(Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct AbortConfig {
    pub abort: bool,
}

/// Configuration for IP-based access control (`block` and `allow`).
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct IpAccessConfig {
    pub block_list: Vec<IpCidr>,
    pub allow_list: Vec<IpCidr>,
}

impl IpAccessConfig {
    const fn new() -> Self {
        Self {
            block_list: Vec::new(),
            allow_list: Vec::new(),
        }
    }

    pub(crate) fn is_blocked(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();

        if !self.allow_list.is_empty() && !self.allow_list.iter().any(|cidr| cidr.contains(&ip)) {
            return true;
        }

        if self.block_list.iter().any(|cidr| cidr.contains(&ip)) {
            return true;
        }

        false
    }
}

/// Parsed configuration for the `early_hints` directive.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct EarlyHintsConfig {
    /// Raw `Link` header values to send in a 103 Early Hints response.
    pub links: Vec<String>,
}

impl AbortConfig {
    pub(crate) fn from_config(config: &LayeredConfiguration) -> Self {
        let abort_directive = config.get_entries("abort", true);
        for entry in &abort_directive {
            if entry.get_flag() {
                return Self { abort: true };
            }
            if let Some(children) = &entry.children
                && children.get_flag("abort")
            {
                return Self { abort: true };
            }
        }
        Self::default()
    }
}

fn parse_ip_from_value(value: &ServerConfigurationValue) -> Option<IpCidr> {
    if let Some(s) = value.as_str()
        && let Ok(cidr) = s.parse::<IpCidr>()
    {
        return Some(cidr);
    }
    None
}

impl IpAccessConfig {
    pub(crate) fn from_config(config: &LayeredConfiguration) -> Self {
        let mut ip_access = Self::new();

        // Parse `block` directives, which can have multiple values on a single directive
        // e.g. `block "10.0.0.0/8" "192.168.1.100"`
        let block_entries = config.get_entries("block", false);
        for entry in &block_entries {
            for arg in &entry.args {
                if let Some(cidr) = parse_ip_from_value(arg) {
                    ip_access.block_list.push(cidr);
                }
            }
        }

        let allow_entries = config.get_entries("allow", false);
        for entry in &allow_entries {
            for arg in &entry.args {
                if let Some(cidr) = parse_ip_from_value(arg) {
                    ip_access.allow_list.push(cidr);
                }
            }
        }

        ip_access
    }
}

impl StatusRule {
    pub(crate) fn parse_all(ctx: &HttpContext, engine: &ResponseEngine) -> Vec<Self> {
        let mut rules = Vec::new();
        let status_entries = ctx.configuration.get_entries("status", true);

        for entry in &status_entries {
            let Some(status_code) = entry
                .args
                .first()
                .and_then(ServerConfigurationValue::as_number)
                .and_then(|n| u16::try_from(n).ok())
                .and_then(|code| StatusCode::from_u16(code).ok())
            else {
                continue;
            };

            let mut url = None;
            let mut regex = None;
            let mut location = None;
            let mut body = None;
            let mut name = None;

            if let Some(children) = &entry.children {
                name = children.get_value("name").and_then(RuleName::from_value);
                url = children
                    .get_value("url")
                    .and_then(|v| v.as_string_with_interpolations(ctx));
                location = children
                    .get_value("location")
                    .and_then(|v| v.as_string_with_interpolations(ctx));
                body = children
                    .get_value("body")
                    .and_then(|v| v.as_string_with_interpolations(ctx));

                if let Some(regex_str) = children.get_value("regex").and_then(|v| v.as_str()) {
                    let Some(compiled) = engine.compiled_regex(regex_str) else {
                        continue;
                    };
                    regex = Some(compiled);
                }
            }

            rules.push(Self {
                status_code,
                name,
                url,
                regex,
                location,
                body,
            });
        }

        rules
    }
}

impl EarlyHintsConfig {
    pub(crate) fn from_config(config: &LayeredConfiguration) -> Self {
        let mut links = Vec::new();
        let early_hints_entries = config.get_entries("early_hints", true);

        for entry in &early_hints_entries {
            if let Some(children) = &entry.children
                && let Some(link_entries) = children.directives.get("link")
            {
                for link_entry in link_entries {
                    for arg in &link_entry.args {
                        if let Some(link_value) = arg.as_str() {
                            links.push(link_value.to_string());
                        }
                    }
                }
            }
        }

        Self { links }
    }
}
