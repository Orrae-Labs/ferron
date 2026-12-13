//! Connection establishment logic for the proxy.

use std::net::IpAddr;

use crate::types::error::ProxyError;
use crate::types::upstream::ProxyHeader;

/// The client and local addresses of a PROXY header, in one address family.
enum AddressPair {
    V4(std::net::Ipv4Addr, std::net::Ipv4Addr),
    V6(std::net::Ipv6Addr, std::net::Ipv6Addr),
}

impl AddressPair {
    /// Puts both addresses in one family. IPv4-mapped IPv6 addresses count as
    /// IPv4; when only one address is IPv4, it is mapped into IPv6.
    const fn new(client_ip: IpAddr, local_ip: IpAddr) -> Self {
        match (client_ip.to_canonical(), local_ip.to_canonical()) {
            (IpAddr::V4(client), IpAddr::V4(local)) => Self::V4(client, local),
            (client, local) => Self::V6(to_ipv6(client), to_ipv6(local)),
        }
    }
}

const fn to_ipv6(ip: IpAddr) -> std::net::Ipv6Addr {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        IpAddr::V6(v6) => v6,
    }
}

/// Build a PROXY protocol header for the given version and connection details.
///
/// When one address is IPv4 and the other IPv6, the IPv4 address is sent as
/// an IPv4-mapped IPv6 address.
///
/// # Errors
///
/// Returns [`ProxyError::ProxyProtocolWriteFailed`] when the version 2 header
/// builder fails.
#[inline]
pub(super) fn build_proxy_protocol_header(
    version: ProxyHeader,
    client_ip: IpAddr,
    local_ip: IpAddr,
    client_port: u16,
    local_port: u16,
) -> Result<Vec<u8>, ProxyError> {
    let pair = AddressPair::new(client_ip, local_ip);
    match version {
        ProxyHeader::V1 => {
            let (proto, client_str, local_str) = match pair {
                AddressPair::V4(client, local) => ("TCP4", client.to_string(), local.to_string()),
                AddressPair::V6(client, local) => ("TCP6", client.to_string(), local.to_string()),
            };
            Ok(
                format!("PROXY {proto} {client_str} {local_str} {client_port} {local_port}\r\n")
                    .into_bytes(),
            )
        }
        ProxyHeader::V2 => {
            let addresses = match pair {
                AddressPair::V4(client, local) => ppp::v2::Addresses::IPv4(ppp::v2::IPv4::new(
                    client,
                    local,
                    client_port,
                    local_port,
                )),
                AddressPair::V6(client, local) => ppp::v2::Addresses::IPv6(ppp::v2::IPv6::new(
                    client,
                    local,
                    client_port,
                    local_port,
                )),
            };
            let header = ppp::v2::Builder::with_addresses(
                ppp::v2::Version::Two | ppp::v2::Command::Proxy,
                ppp::v2::Protocol::Stream,
                addresses,
            )
            .build()
            .map_err(|e| ProxyError::ProxyProtocolWriteFailed(e.to_string()))?;
            Ok(header)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn v1(client: &str, local: &str) -> String {
        let header =
            build_proxy_protocol_header(ProxyHeader::V1, ip(client), ip(local), 1000, 443).unwrap();
        String::from_utf8(header).unwrap()
    }

    #[test]
    fn v1_uses_one_family_for_both_addresses() {
        assert_eq!(
            v1("192.0.2.1", "192.0.2.2"),
            "PROXY TCP4 192.0.2.1 192.0.2.2 1000 443\r\n"
        );
        assert_eq!(
            v1("192.0.2.1", "2001:db8::2"),
            "PROXY TCP6 ::ffff:192.0.2.1 2001:db8::2 1000 443\r\n"
        );
        assert_eq!(
            v1("::ffff:192.0.2.1", "192.0.2.2"),
            "PROXY TCP4 192.0.2.1 192.0.2.2 1000 443\r\n"
        );
    }

    #[test]
    fn v2_accepts_mixed_families() {
        for (client, local) in [("192.0.2.1", "2001:db8::2"), ("2001:db8::1", "192.0.2.2")] {
            let header =
                build_proxy_protocol_header(ProxyHeader::V2, ip(client), ip(local), 1000, 443)
                    .unwrap();
            let parsed = ppp::v2::Header::try_from(header.as_slice()).unwrap();
            assert!(
                matches!(parsed.addresses, ppp::v2::Addresses::IPv6(_)),
                "{client} {local}"
            );
        }
    }

    #[test]
    fn v2_keeps_ipv4_for_ipv4_mapped_addresses() {
        let header = build_proxy_protocol_header(
            ProxyHeader::V2,
            ip("::ffff:192.0.2.1"),
            ip("192.0.2.2"),
            1000,
            443,
        )
        .unwrap();
        let parsed = ppp::v2::Header::try_from(header.as_slice()).unwrap();
        assert!(matches!(parsed.addresses, ppp::v2::Addresses::IPv4(_)));
    }
}
