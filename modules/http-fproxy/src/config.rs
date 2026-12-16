//! Configuration parsing for the forward proxy module.

use std::error::Error;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use ferron_core::config::{ServerConfigurationBlock, ServerConfigurationValue};
use ipnet::IpNet;

/// Default denied IP ranges: current network, loopback, RFC 1918, link-local, shared,
/// documentation, IPv6 ULA, and cloud metadata.
const DEFAULT_DENIED_IPS: [IpNet; 14] = [
    IpNet::new_assert(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8),
    IpNet::new_assert(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 128),
    IpNet::new_assert(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)), 8),
    IpNet::new_assert(IpAddr::V6(Ipv6Addr::LOCALHOST), 128),
    IpNet::new_assert(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8),
    IpNet::new_assert(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 0)), 12),
    IpNet::new_assert(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 0)), 16),
    IpNet::new_assert(IpAddr::V4(Ipv4Addr::new(169, 254, 0, 0)), 16),
    IpNet::new_assert(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 0)), 10),
    IpNet::new_assert(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)), 24),
    IpNet::new_assert(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)), 24),
    IpNet::new_assert(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0)), 24),
    IpNet::new_assert(IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0)), 8),
    IpNet::new_assert(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), 32),
];

fn default_allowed_ports() -> Vec<u16> {
    vec![80, 443]
}

/// A parsed domain name (supports `*` wildcards).
#[derive(Clone)]
pub struct Domain {
    /// The domain name (e.g. `example.com`).
    pub name: String,
    /// Whether the domain name is a wildcard (e.g. `*.example.com`).
    pub wildcard: bool,
}

impl Domain {
    #[inline]
    pub fn matches(&self, domain: &str) -> bool {
        if self.wildcard {
            domain.ends_with(&self.name)
        } else {
            domain == self.name
        }
    }
}

/// A parsed forward proxy configuration block.
#[derive(Clone)]
pub struct ForwardProxyConfig {
    /// Allowed destination domains (supports `*` wildcards).
    /// If empty, all domains are denied (deny-by-default).
    pub allow_domains: Vec<Domain>,
    /// Allowed destination ports.
    pub allow_ports: Vec<u16>,
    /// Denied destination IP ranges (applied after DNS resolution).
    pub deny_ips: Vec<IpNet>,
    /// Enable HTTP CONNECT tunneling.
    pub connect_method: bool,
    /// HTTP version for upstream connections: 10 = HTTP/1.0, 11 = HTTP/1.1.
    pub http_version: u8,
}

impl Default for ForwardProxyConfig {
    fn default() -> Self {
        Self {
            allow_domains: Vec::new(),
            allow_ports: Vec::new(),
            deny_ips: DEFAULT_DENIED_IPS.to_vec(),
            connect_method: true,
            http_version: 11,
        }
    }
}

/// Parse forward proxy configuration from an `HttpContext`.
///
/// Returns `Some(config)` if `forward_proxy` is enabled, `None` otherwise.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn parse_forward_proxy_config(
    ctx: &ferron_http::HttpContext,
) -> Result<Option<ForwardProxyConfig>, Box<dyn Error + Send + Sync>> {
    let entries = ctx.configuration.get_entries("forward_proxy", false);
    let Some(entry) = entries.first() else {
        return Ok(None);
    };

    if let Some(first_arg) = entry.args.first()
        && first_arg.as_boolean() == Some(false)
    {
        return Ok(None);
    }

    // FIXME: without a block, `allow_ports` is empty instead of the documented 80 and 443. Every
    // request is still denied because `allow_domains` is empty too, but the log reports a port
    // denial instead of a domain denial.
    let Some(block) = &entry.children else {
        return Ok(Some(ForwardProxyConfig::default()));
    };
    parse_forward_proxy_block(block).map(Some)
}

fn directive_args<'a>(
    block: &'a ServerConfigurationBlock,
    name: &str,
) -> impl Iterator<Item = &'a ServerConfigurationValue> + use<'a> {
    block
        .directives
        .get(name)
        .into_iter()
        .flatten()
        .flat_map(|entry| &entry.args)
}

fn first_directive_arg<'a>(
    block: &'a ServerConfigurationBlock,
    name: &str,
) -> Option<&'a ServerConfigurationValue> {
    block
        .directives
        .get(name)
        .and_then(|entries| entries.first())
        .and_then(|entry| entry.args.first())
}

fn parse_deny_ip(value: &str) -> Option<IpNet> {
    IpNet::from_str(value).ok().or_else(|| {
        IpAddr::from_str(value)
            .ok()
            .map(|ip| IpNet::from(ip.to_canonical()))
    })
}

fn parse_forward_proxy_block(
    block: &ServerConfigurationBlock,
) -> Result<ForwardProxyConfig, Box<dyn Error + Send + Sync>> {
    let http_version = match first_directive_arg(block, "http_version").and_then(|v| v.as_str()) {
        None | Some("1.1") => 11,
        Some("1.0") => 10,
        Some(http_version) => {
            return Err(
                format!("Invalid `http_version`: {http_version}. Expected 1.0 or 1.1").into(),
            );
        }
    };

    let allow_domains = directive_args(block, "allow_domains")
        .filter_map(ServerConfigurationValue::as_str)
        .map(|pattern| Domain {
            name: pattern.strip_prefix("*").unwrap_or(pattern).to_string(),
            wildcard: pattern == "*" || pattern.starts_with("*."),
        })
        .collect();

    let allow_ports = if block.directives.contains_key("allow_ports") {
        directive_args(block, "allow_ports")
            .filter_map(ServerConfigurationValue::as_number)
            .filter_map(|port| u16::try_from(port).ok().filter(|&port| port != 0))
            .collect()
    } else {
        default_allowed_ports()
    };

    let deny_ips = if block.directives.contains_key("deny_ips") {
        directive_args(block, "deny_ips")
            .filter_map(ServerConfigurationValue::as_str)
            .filter_map(parse_deny_ip)
            .collect()
    } else {
        DEFAULT_DENIED_IPS.to_vec()
    };

    let connect_method = first_directive_arg(block, "connect_method")
        .and_then(ServerConfigurationValue::as_boolean)
        .unwrap_or(true);

    Ok(ForwardProxyConfig {
        allow_domains,
        allow_ports,
        deny_ips,
        connect_method,
        http_version,
    })
}

#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn domain_matches(allow_domains: &[Domain], domain: &str) -> bool {
    allow_domains.iter().any(|d| d.matches(domain))
}

#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn port_allowed(allow_ports: &[u16], port: u16) -> bool {
    allow_ports.contains(&port)
}

#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn ip_denied(deny_ips: &[IpNet], ip: IpAddr) -> bool {
    deny_ips.iter().any(|net| net.contains(&ip.to_canonical()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_domain_matches() {
        let patterns: Vec<Domain> = vec![
            Domain {
                name: "example.com".to_string(),
                wildcard: false,
            },
            Domain {
                name: ".example.com".to_string(),
                wildcard: true,
            },
        ];

        assert!(domain_matches(&patterns, "example.com"));
        assert!(domain_matches(&patterns, "api.example.com"));
        assert!(!domain_matches(&patterns, "evil.com"));
        assert!(!domain_matches(&patterns, "notexample.com"));
    }

    #[test]
    fn test_domain_matches_empty() {
        // deny-by-default when no patterns configured
        let patterns: Vec<Domain> = vec![];
        assert!(!domain_matches(&patterns, "example.com"));
    }

    #[test]
    fn test_port_allowed() {
        assert!(port_allowed(&[80, 443], 80));
        assert!(port_allowed(&[80, 443], 443));
        assert!(!port_allowed(&[80, 443], 8080));
        assert!(!port_allowed(&[], 80));
    }

    #[test]
    fn default_denied_ips_match_documented_ranges() {
        // Requirement: the default deny list is the table in
        // docs/configuration/proxy/forward-proxy.md, in that order.
        let documented: Vec<IpNet> = [
            "0.0.0.0/8",
            "::/128",
            "127.0.0.0/8",
            "::1/128",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
            "100.64.0.0/10",
            "192.0.2.0/24",
            "198.51.100.0/24",
            "203.0.113.0/24",
            "fd00::/8",
            "169.254.169.254/32",
        ]
        .iter()
        .map(|range| range.parse().unwrap())
        .collect();
        assert_eq!(DEFAULT_DENIED_IPS.to_vec(), documented);
    }

    #[test]
    fn test_ip_denied() {
        let denied = DEFAULT_DENIED_IPS;
        let localhost: IpAddr = "127.0.0.1".parse().unwrap();
        assert!(ip_denied(&denied, localhost));
        let private: IpAddr = "192.168.0.1".parse().unwrap();
        assert!(ip_denied(&denied, private));
        let rfc1918: IpAddr = "10.0.0.1".parse().unwrap();
        assert!(ip_denied(&denied, rfc1918));
        let metadata: IpAddr = "169.254.169.254".parse().unwrap();
        assert!(ip_denied(&denied, metadata));
        let public: IpAddr = "8.8.8.8".parse().unwrap();
        assert!(!ip_denied(&denied, public));
    }
}
