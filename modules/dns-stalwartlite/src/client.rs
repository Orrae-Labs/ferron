use std::net::AddrParseError;

use ferron_dns::{DnsClient, separate_subdomain_from_domain_name};

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct DnsStalwartClient {
    inner: dns_update_lite::DnsUpdater,
    min_ttl: u32,
}

impl DnsStalwartClient {
    pub(crate) const fn new(inner: dns_update_lite::DnsUpdater, min_ttl: u32) -> Self {
        Self { inner, min_ttl }
    }
}

#[async_trait::async_trait]
impl DnsClient for DnsStalwartClient {
    fn minimum_ttl(&self) -> u32 {
        self.min_ttl
    }

    async fn update_record(
        &self,
        record: &ferron_dns::DnsRecord,
    ) -> Result<(), ferron_dns::DnsProviderError> {
        let name = &record.name;
        let (_, origin) = separate_subdomain_from_domain_name(name).await;
        let ttl = record.ttl.max(self.min_ttl);
        let record = make_dns_record(record.record_type, &record.value)?;

        if self
            .inner
            .set_rrset(name, record.as_type(), ttl, vec![record.clone()], &origin)
            .await
            .is_err()
        {
            self.inner
                .add_to_rrset(name, record.as_type(), ttl, vec![record], &origin)
                .await
                .map_err(|e| ferron_dns::DnsProviderError::new(e.to_string()))?;
        }

        Ok(())
    }

    async fn delete_record(
        &self,
        name: &str,
        record_type: ferron_dns::DnsRecordType,
    ) -> Result<(), ferron_dns::DnsProviderError> {
        let (_, origin) = separate_subdomain_from_domain_name(name).await;

        // In `dns_update_lite` 0.5.x, set_rrset with no records deletes the record set.
        self.inner
            .set_rrset(
                name,
                match record_type {
                    ferron_dns::DnsRecordType::A => dns_update_lite::DnsRecordType::A,
                    ferron_dns::DnsRecordType::AAAA => dns_update_lite::DnsRecordType::AAAA,
                    ferron_dns::DnsRecordType::CNAME => dns_update_lite::DnsRecordType::CNAME,
                    ferron_dns::DnsRecordType::TXT => dns_update_lite::DnsRecordType::TXT,
                    ferron_dns::DnsRecordType::MX => dns_update_lite::DnsRecordType::MX,
                    ferron_dns::DnsRecordType::NS => dns_update_lite::DnsRecordType::NS,
                    ferron_dns::DnsRecordType::SRV => dns_update_lite::DnsRecordType::SRV,
                    ferron_dns::DnsRecordType::CAA => dns_update_lite::DnsRecordType::CAA,
                    ferron_dns::DnsRecordType::TLSA => dns_update_lite::DnsRecordType::TLSA,
                    ferron_dns::DnsRecordType::HTTPS => {
                        return Err(ferron_dns::DnsProviderError::new(
                            "HTTPS record type not supported",
                        ));
                    }
                },
                3600,
                vec![],
                origin,
            )
            .await
            .map_err(|e| ferron_dns::DnsProviderError::new(e.to_string()))?;

        Ok(())
    }
}

fn make_dns_record(
    record_type: ferron_dns::DnsRecordType,
    value: &str,
) -> Result<dns_update_lite::DnsRecord, ferron_dns::DnsProviderError> {
    Ok(match record_type {
        ferron_dns::DnsRecordType::A => dns_update_lite::DnsRecord::A(
            value
                .parse()
                .map_err(|e: AddrParseError| ferron_dns::DnsProviderError::new(e.to_string()))?,
        ),
        ferron_dns::DnsRecordType::AAAA => dns_update_lite::DnsRecord::AAAA(
            value
                .parse()
                .map_err(|e: AddrParseError| ferron_dns::DnsProviderError::new(e.to_string()))?,
        ),
        ferron_dns::DnsRecordType::CNAME => dns_update_lite::DnsRecord::CNAME(value.to_owned()),
        ferron_dns::DnsRecordType::TXT => dns_update_lite::DnsRecord::TXT(value.to_owned()),
        ferron_dns::DnsRecordType::MX => dns_update_lite::DnsRecord::MX(parse_mx_record(value)?),
        ferron_dns::DnsRecordType::NS => dns_update_lite::DnsRecord::NS(value.to_owned()),
        ferron_dns::DnsRecordType::SRV => dns_update_lite::DnsRecord::SRV(parse_srv_record(value)?),
        ferron_dns::DnsRecordType::CAA => dns_update_lite::DnsRecord::CAA(parse_caa_record(value)?),
        ferron_dns::DnsRecordType::TLSA => {
            dns_update_lite::DnsRecord::TLSA(parse_tlsa_record(value)?)
        }
        ferron_dns::DnsRecordType::HTTPS => {
            dns_update_lite::DnsRecord::HTTPS(parse_https_record(value)?)
        }
    })
}

/// Parses an MX record value in the form `<priority> <exchange>`.
///
/// Fields are separated by exactly one space; any further space is part of the exchange.
// FIXME: a second space after the priority is kept as a leading space in the exchange name
// instead of being refused.
fn parse_mx_record(value: &str) -> Result<dns_update_lite::MXRecord, ferron_dns::DnsProviderError> {
    let (priority, exchange) = value
        .split_once(' ')
        .ok_or_else(|| ferron_dns::DnsProviderError::new("invalid MX record"))?;
    let priority = priority
        .parse()
        .map_err(|_| ferron_dns::DnsProviderError::new("invalid MX priority"))?;
    Ok(dns_update_lite::MXRecord {
        exchange: exchange.to_string(),
        priority,
    })
}

/// Parses an SRV record value in the form `<priority> <weight> <port> <target>`.
///
/// Fields are separated by exactly one space; any other separator is refused.
fn parse_srv_record(
    value: &str,
) -> Result<dns_update_lite::SRVRecord, ferron_dns::DnsProviderError> {
    let fields = value.split(' ').collect::<Vec<_>>();
    let [priority, weight, port, target] = fields.as_slice() else {
        return Err(ferron_dns::DnsProviderError::new("invalid SRV record"));
    };
    let priority = priority
        .parse()
        .map_err(|_| ferron_dns::DnsProviderError::new("invalid SRV record"))?;
    let weight = weight
        .parse()
        .map_err(|_| ferron_dns::DnsProviderError::new("invalid SRV record"))?;
    let port = port
        .parse()
        .map_err(|_| ferron_dns::DnsProviderError::new("invalid SRV record"))?;
    Ok(dns_update_lite::SRVRecord {
        priority,
        weight,
        port,
        target: (*target).to_string(),
    })
}

/// Parses a CAA record value in the form `<flags> <tag> <value>`.
///
/// Fields are separated by exactly one space; any further space is part of the value.
fn parse_caa_record(
    value: &str,
) -> Result<dns_update_lite::CAARecord, ferron_dns::DnsProviderError> {
    let (flags, rest) = value
        .split_once(' ')
        .ok_or_else(|| ferron_dns::DnsProviderError::new("invalid CAA record"))?;
    let flags: u8 = flags
        .parse::<u8>()
        .map_err(|_| ferron_dns::DnsProviderError::new("invalid CAA flags"))?;
    let (tag, tag_value) = rest
        .split_once(' ')
        .ok_or_else(|| ferron_dns::DnsProviderError::new("invalid CAA record"))?;
    // FIXME: the issuer critical bit is only seen when `flags` is exactly 128, so a value with
    // other bits also set (such as 129) is treated as non-critical.
    Ok(match tag {
        "iodef" => dns_update_lite::CAARecord::Iodef {
            issuer_critical: flags == 128,
            url: tag_value.to_string(),
        },
        "issue" => dns_update_lite::CAARecord::Issue {
            issuer_critical: flags == 128,
            name: Some(tag_value.to_string()),
            options: vec![],
        },
        "issuewild" => dns_update_lite::CAARecord::IssueWild {
            issuer_critical: flags == 128,
            name: Some(tag_value.to_string()),
            options: vec![],
        },
        _ => return Err(ferron_dns::DnsProviderError::new("invalid CAA record")),
    })
}

/// Parses a TLSA record value in the form `<usage> <selector> <matching> <hex data>`.
///
/// Fields are separated by exactly one space; any other separator is refused.
fn parse_tlsa_record(
    value: &str,
) -> Result<dns_update_lite::TLSARecord, ferron_dns::DnsProviderError> {
    let fields = value.split(' ').collect::<Vec<_>>();
    let [cert_usage, selector, matching, cert_data] = fields.as_slice() else {
        return Err(ferron_dns::DnsProviderError::new("invalid TLSA record"));
    };
    let cert_usage = match *cert_usage {
        "0" => dns_update_lite::TlsaCertUsage::PkixTa,
        "1" => dns_update_lite::TlsaCertUsage::PkixEe,
        "2" => dns_update_lite::TlsaCertUsage::DaneTa,
        "3" => dns_update_lite::TlsaCertUsage::DaneEe,
        _ => return Err(ferron_dns::DnsProviderError::new("invalid TLSA record")),
    };
    let selector = match *selector {
        "0" => dns_update_lite::TlsaSelector::Full,
        "1" => dns_update_lite::TlsaSelector::Spki,
        _ => return Err(ferron_dns::DnsProviderError::new("invalid TLSA record")),
    };
    let matching = match *matching {
        "0" => dns_update_lite::TlsaMatching::Raw,
        "1" => dns_update_lite::TlsaMatching::Sha256,
        "2" => dns_update_lite::TlsaMatching::Sha512,
        _ => return Err(ferron_dns::DnsProviderError::new("invalid TLSA record")),
    };
    // Hex decode the certificate
    let cert_data: Vec<u8> = hex::decode(cert_data)
        .map_err(|_| ferron_dns::DnsProviderError::new("invalid TLSA record"))?;
    Ok(dns_update_lite::TLSARecord {
        cert_usage,
        selector,
        matching,
        cert_data,
    })
}

/// Parses an HTTPS record value in the form `<priority> <target> <params...>`.
///
/// The value is split at every single space. Each parameter is split at its first `=`, and
/// double quotes around the value are removed.
// FIXME: repeated spaces and parameters without `=` are not refused. A second space after the
// priority gives an empty target name, a second space between parameters gives a parameter with
// an empty key and value, and a parameter without `=` gets an empty value.
fn parse_https_record(
    value: &str,
) -> Result<dns_update_lite::HTTPSRecord, ferron_dns::DnsProviderError> {
    let mut fields = value.splitn(3, ' ');
    let svc_priority = fields
        .next()
        .ok_or_else(|| ferron_dns::DnsProviderError::new("invalid HTTPS record"))?
        .parse::<u16>()
        // FIXME: a priority that is not a `u16` becomes 0 (alias mode) instead of being refused.
        .unwrap_or(0);
    let target_name = fields
        .next()
        .ok_or_else(|| ferron_dns::DnsProviderError::new("invalid HTTPS record"))?
        .to_string();
    let svc_params_orig = fields
        .next()
        .ok_or_else(|| ferron_dns::DnsProviderError::new("invalid HTTPS record"))?
        .to_string();
    let svc_params = svc_params_orig
        .split(' ')
        .map(|s| {
            let mut parts = s.splitn(2, '=');
            dns_update_lite::KeyValue {
                key: parts.next().unwrap_or("").to_string(),
                value: parts.next().unwrap_or("").trim_matches('"').to_string(),
            }
        })
        .collect::<Vec<_>>();
    Ok(dns_update_lite::HTTPSRecord {
        svc_priority,
        target_name,
        svc_params,
    })
}

#[cfg(test)]
mod tests {
    use dns_update_lite::{
        CAARecord, HTTPSRecord, KeyValue, MXRecord, SRVRecord, TLSARecord, TlsaCertUsage,
        TlsaMatching, TlsaSelector,
    };

    use super::{
        parse_caa_record, parse_https_record, parse_mx_record, parse_srv_record, parse_tlsa_record,
    };

    fn error_text<T: std::fmt::Debug>(result: Result<T, ferron_dns::DnsProviderError>) -> String {
        result.unwrap_err().to_string()
    }

    // Requirement: an MX value is `<priority> <exchange>`.
    #[test]
    fn mx_record_parses_priority_and_exchange() {
        assert_eq!(
            parse_mx_record("10 mx.example.com").unwrap(),
            MXRecord {
                exchange: "mx.example.com".to_string(),
                priority: 10,
            }
        );
    }

    #[test]
    fn mx_record_refuses_missing_exchange_and_bad_priority() {
        assert_eq!(
            error_text(parse_mx_record("mx.example.com")),
            "DNS provider error: invalid MX record"
        );
        assert_eq!(
            error_text(parse_mx_record("ten mx.example.com")),
            "DNS provider error: invalid MX priority"
        );
        assert_eq!(
            error_text(parse_mx_record("65536 mx.example.com")),
            "DNS provider error: invalid MX priority"
        );
    }

    // Requirement: an SRV value is `<priority> <weight> <port> <target>`.
    #[test]
    fn srv_record_parses_four_fields() {
        assert_eq!(
            parse_srv_record("10 5 443 target.example.com").unwrap(),
            SRVRecord {
                target: "target.example.com".to_string(),
                priority: 10,
                weight: 5,
                port: 443,
            }
        );
    }

    #[test]
    fn srv_record_refuses_wrong_field_count_and_bad_numbers() {
        for value in [
            "10 5 443",
            "10 5 443 target.example.com extra",
            "10  5 443 target.example.com",
            "ten 5 443 target.example.com",
            "10 five 443 target.example.com",
            "10 5 70000 target.example.com",
        ] {
            assert_eq!(
                error_text(parse_srv_record(value)),
                "DNS provider error: invalid SRV record",
                "{value}"
            );
        }
    }

    // Requirement: a CAA value is `<flags> <tag> <value>` with the tag `issue`, `issuewild` or
    // `iodef`, and flags 128 mark the record as issuer critical.
    #[test]
    fn caa_record_parses_each_tag() {
        assert_eq!(
            parse_caa_record("0 issue letsencrypt.org").unwrap(),
            CAARecord::Issue {
                issuer_critical: false,
                name: Some("letsencrypt.org".to_string()),
                options: vec![],
            }
        );
        assert_eq!(
            parse_caa_record("128 issuewild letsencrypt.org").unwrap(),
            CAARecord::IssueWild {
                issuer_critical: true,
                name: Some("letsencrypt.org".to_string()),
                options: vec![],
            }
        );
        assert_eq!(
            parse_caa_record("0 iodef mailto:security@example.com").unwrap(),
            CAARecord::Iodef {
                issuer_critical: false,
                url: "mailto:security@example.com".to_string(),
            }
        );
    }

    #[test]
    fn caa_record_refuses_bad_flags_tag_and_shape() {
        assert_eq!(
            error_text(parse_caa_record("critical issue letsencrypt.org")),
            "DNS provider error: invalid CAA flags"
        );
        assert_eq!(
            error_text(parse_caa_record("256 issue letsencrypt.org")),
            "DNS provider error: invalid CAA flags"
        );
        assert_eq!(
            error_text(parse_caa_record("0 contactemail security@example.com")),
            "DNS provider error: invalid CAA record"
        );
        assert_eq!(
            error_text(parse_caa_record("0 issue")),
            "DNS provider error: invalid CAA record"
        );
        assert_eq!(
            error_text(parse_caa_record("0")),
            "DNS provider error: invalid CAA record"
        );
    }

    // Requirement: a TLSA value is `<usage 0-3> <selector 0-1> <matching 0-2> <hex data>`.
    #[test]
    fn tlsa_record_parses_four_fields() {
        assert_eq!(
            parse_tlsa_record("3 1 1 abcdef").unwrap(),
            TLSARecord {
                cert_usage: TlsaCertUsage::DaneEe,
                selector: TlsaSelector::Spki,
                matching: TlsaMatching::Sha256,
                cert_data: vec![0xab, 0xcd, 0xef],
            }
        );
        assert_eq!(
            parse_tlsa_record("0 0 2 00").unwrap(),
            TLSARecord {
                cert_usage: TlsaCertUsage::PkixTa,
                selector: TlsaSelector::Full,
                matching: TlsaMatching::Sha512,
                cert_data: vec![0x00],
            }
        );
    }

    #[test]
    fn tlsa_record_refuses_out_of_range_fields_and_bad_data() {
        for value in [
            "4 1 1 abcdef",
            "3 2 1 abcdef",
            "3 1 3 abcdef",
            "3 1 1 xyz",
            "3 1 1",
            "3  1 1 abcdef",
        ] {
            assert_eq!(
                error_text(parse_tlsa_record(value)),
                "DNS provider error: invalid TLSA record",
                "{value}"
            );
        }
    }

    // Requirement: an HTTPS value is `<priority> <target> <key=value>...`, with quotes removed
    // from parameter values.
    #[test]
    fn https_record_parses_priority_target_and_params() {
        assert_eq!(
            parse_https_record("1 . alpn=h2,h3 ech=\"AEX+\"").unwrap(),
            HTTPSRecord {
                svc_priority: 1,
                target_name: ".".to_string(),
                svc_params: vec![
                    KeyValue {
                        key: "alpn".to_string(),
                        value: "h2,h3".to_string(),
                    },
                    KeyValue {
                        key: "ech".to_string(),
                        value: "AEX+".to_string(),
                    },
                ],
            }
        );
    }

    #[test]
    fn https_record_refuses_missing_fields() {
        for value in ["1", "1 ."] {
            assert_eq!(
                error_text(parse_https_record(value)),
                "DNS provider error: invalid HTTPS record",
                "{value}"
            );
        }
    }
}
