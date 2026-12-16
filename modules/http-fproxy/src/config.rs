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

/// An `allow_domains` pattern.
#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum DomainPattern {
    /// `*`: every domain.
    Any,
    /// A domain that must match exactly.
    Exact(String),
    /// `*.parent`: every domain below `parent`, but not `parent` itself. Holds `parent` without
    /// the leading dot.
    Subdomain(String),
}

impl From<&str> for DomainPattern {
    fn from(pattern: &str) -> Self {
        if pattern == "*" {
            Self::Any
        } else if let Some(parent) = pattern.strip_prefix("*.") {
            Self::Subdomain(parent.to_string())
        } else {
            // FIXME: any other leading `*` is dropped and the rest is an exact match, so
            // `*example.com` matches only `example.com`. The validator accepts such patterns.
            Self::Exact(pattern.strip_prefix('*').unwrap_or(pattern).to_string())
        }
    }
}

impl DomainPattern {
    #[inline]
    pub(crate) fn matches(&self, domain: &str) -> bool {
        match self {
            Self::Any => true,
            Self::Exact(name) => domain == name,
            Self::Subdomain(parent) => domain
                .strip_suffix(parent.as_str())
                .is_some_and(|labels| labels.ends_with('.')),
        }
    }
}

/// The HTTP version used for upstream connections.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum UpstreamHttpVersion {
    Http10,
    Http11,
}

/// An `http_version` argument other than `1.0` or `1.1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct UnsupportedHttpVersion;

impl TryFrom<&str> for UpstreamHttpVersion {
    type Error = UnsupportedHttpVersion;

    /// Parses an `http_version` argument.
    #[inline]
    fn try_from(value: &str) -> Result<Self, Self::Error> {
        match value {
            "1.0" => Ok(Self::Http10),
            "1.1" => Ok(Self::Http11),
            _ => Err(UnsupportedHttpVersion),
        }
    }
}

impl From<UpstreamHttpVersion> for http::Version {
    #[inline]
    fn from(version: UpstreamHttpVersion) -> Self {
        match version {
            UpstreamHttpVersion::Http10 => Self::HTTP_10,
            UpstreamHttpVersion::Http11 => Self::HTTP_11,
        }
    }
}

/// A parsed forward proxy configuration block.
#[derive(Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ForwardProxyConfig {
    /// Allowed destination domains (supports `*` wildcards).
    /// If empty, all domains are denied (deny-by-default).
    pub(crate) allow_domains: Vec<DomainPattern>,
    /// Allowed destination ports.
    pub(crate) allow_ports: Vec<u16>,
    /// Denied destination IP ranges (applied after DNS resolution).
    pub(crate) deny_ips: Vec<IpNet>,
    /// Enable HTTP CONNECT tunneling.
    pub(crate) connect_method: bool,
    pub(crate) http_version: UpstreamHttpVersion,
}

impl Default for ForwardProxyConfig {
    fn default() -> Self {
        Self {
            allow_domains: Vec::new(),
            allow_ports: Vec::new(),
            deny_ips: DEFAULT_DENIED_IPS.to_vec(),
            connect_method: true,
            http_version: UpstreamHttpVersion::Http11,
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
        None => UpstreamHttpVersion::Http11,
        Some(http_version) => {
            UpstreamHttpVersion::try_from(http_version).map_err(|UnsupportedHttpVersion| {
                format!("Invalid `http_version`: {http_version}. Expected 1.0 or 1.1")
            })?
        }
    };

    let allow_domains = directive_args(block, "allow_domains")
        .filter_map(ServerConfigurationValue::as_str)
        .map(DomainPattern::from)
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
pub(crate) fn domain_matches(allow_domains: &[DomainPattern], domain: &str) -> bool {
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
        let patterns = [
            DomainPattern::from("example.com"),
            DomainPattern::from("*.example.com"),
        ];

        assert!(domain_matches(&patterns, "example.com"));
        assert!(domain_matches(&patterns, "api.example.com"));
        assert!(!domain_matches(&patterns, "evil.com"));
        assert!(!domain_matches(&patterns, "notexample.com"));
    }

    #[test]
    fn test_domain_matches_empty() {
        // deny-by-default when no patterns configured
        let patterns: [DomainPattern; 0] = [];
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

    fn string(value: &str) -> ServerConfigurationValue {
        ServerConfigurationValue::String(value.to_string(), None)
    }

    fn number(value: i64) -> ServerConfigurationValue {
        ServerConfigurationValue::Number(value, None)
    }

    fn block(directives: Vec<(&str, Vec<ServerConfigurationValue>)>) -> ServerConfigurationBlock {
        ServerConfigurationBlock {
            directives: std::sync::Arc::new(
                directives
                    .into_iter()
                    .map(|(name, args)| {
                        (
                            name.to_string(),
                            vec![ferron_core::config::ServerConfigurationDirectiveEntry {
                                args,
                                children: None,
                                span: None,
                            }],
                        )
                    })
                    .collect(),
            ),
            ..ServerConfigurationBlock::default()
        }
    }

    #[test]
    fn domain_patterns_parse_documented_forms() {
        // Requirement: `*` allows every domain and `*.parent` allows the subdomains of `parent`.
        assert_eq!(DomainPattern::from("*"), DomainPattern::Any);
        assert_eq!(
            DomainPattern::from("*.example.com"),
            DomainPattern::Subdomain("example.com".to_string())
        );
        assert_eq!(
            DomainPattern::from("example.com"),
            DomainPattern::Exact("example.com".to_string())
        );
        assert!(DomainPattern::from("*").matches("any.host"));
        assert!(DomainPattern::from("*.example.com").matches("a.b.example.com"));
        assert!(!DomainPattern::from("*.example.com").matches("example.com"));
        assert!(!DomainPattern::from("example.com").matches("api.example.com"));
    }

    #[test]
    fn empty_block_uses_documented_defaults() {
        let config = parse_forward_proxy_block(&block(vec![])).unwrap();
        assert_eq!(config.allow_domains, Vec::<DomainPattern>::new());
        assert_eq!(config.allow_ports, [80, 443]);
        assert_eq!(config.deny_ips, DEFAULT_DENIED_IPS);
        assert!(config.connect_method);
        assert_eq!(config.http_version, UpstreamHttpVersion::Http11);
    }

    #[test]
    fn directives_set_their_fields() {
        let config = parse_forward_proxy_block(&block(vec![
            (
                "allow_domains",
                vec![string("example.com"), string("*.example.org")],
            ),
            ("allow_ports", vec![number(8080)]),
            (
                "connect_method",
                vec![ServerConfigurationValue::Boolean(false, None)],
            ),
            ("http_version", vec![string("1.0")]),
        ]))
        .unwrap();
        assert_eq!(
            config.allow_domains,
            [
                DomainPattern::Exact("example.com".to_string()),
                DomainPattern::Subdomain("example.org".to_string()),
            ]
        );
        assert_eq!(config.allow_ports, [8080]);
        assert!(!config.connect_method);
        assert_eq!(config.http_version, UpstreamHttpVersion::Http10);
        assert_eq!(
            http::Version::from(config.http_version),
            http::Version::HTTP_10
        );
    }

    #[test]
    fn deny_ips_replaces_the_default_list() {
        // Requirement: a configured `deny_ips` overrides the built-in list; a bare IP denies that
        // one address, and an IPv4-mapped IPv6 address denies the IPv4 address.
        let config = parse_forward_proxy_block(&block(vec![(
            "deny_ips",
            vec![string("10.0.0.0/8"), string("::ffff:127.0.0.1")],
        )]))
        .unwrap();
        let expected: Vec<IpNet> = vec![
            "10.0.0.0/8".parse().unwrap(),
            "127.0.0.1/32".parse().unwrap(),
        ];
        assert_eq!(config.deny_ips, expected);
    }

    #[test]
    fn unknown_http_version_is_an_error() {
        let Err(error) =
            parse_forward_proxy_block(&block(vec![("http_version", vec![string("2")])]))
        else {
            panic!("http_version 2 must be rejected");
        };
        assert_eq!(
            error.to_string(),
            "Invalid `http_version`: 2. Expected 1.0 or 1.1"
        );
    }
}
