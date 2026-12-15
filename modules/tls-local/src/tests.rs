use crate::cache::LocalTlsCache;
use crate::provision::provision_local_cert;
use ferron_core::config::ServerConfigurationHostFilters;
use tempfile::tempdir;

#[test]
fn test_local_tls_provisioning() {
    let temp_dir = tempdir().unwrap();
    let cache = LocalTlsCache::new(temp_dir.path().to_path_buf());
    let filters = ServerConfigurationHostFilters {
        host: Some("localhost".to_string()),
        ip: None,
    };

    let certified_key = provision_local_cert(&cache, &filters, None).unwrap();
    assert_ne!(
        certified_key.cert,
        [] as [rustls_pki_types::CertificateDer<'_>; 0]
    );

    assert!(temp_dir.path().join("ca.crt").exists());
    assert!(temp_dir.path().join("ca.key").exists());

    let san_hash =
        crate::provision::compute_san_hash(&crate::provision::normalize_san_set(&filters));
    let files: std::collections::BTreeSet<String> = std::fs::read_dir(temp_dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    let expected: std::collections::BTreeSet<String> = [
        "ca.crt".to_owned(),
        "ca.key".to_owned(),
        format!("{san_hash}.crt"),
        format!("{san_hash}.key"),
    ]
    .into();
    assert_eq!(files, expected);
}

#[test]
fn test_local_tls_cache_reuse() {
    let temp_dir = tempdir().unwrap();
    let cache = LocalTlsCache::new(temp_dir.path().to_path_buf());
    let filters = ServerConfigurationHostFilters {
        host: Some("localhost".to_string()),
        ip: None,
    };

    let first_result = provision_local_cert(&cache, &filters, None).unwrap();
    let second_result = provision_local_cert(&cache, &filters, None).unwrap();

    assert_eq!(first_result.cert, second_result.cert);
}

fn localhost_filters() -> ServerConfigurationHostFilters {
    ServerConfigurationHostFilters {
        host: Some("localhost".to_string()),
        ip: None,
    }
}

fn cached_ca_der(dir: &std::path::Path) -> rustls_pki_types::CertificateDer<'static> {
    use rustls_pki_types::pem::PemObject;
    rustls_pki_types::CertificateDer::from_pem_file(dir.join("ca.crt")).unwrap()
}

#[test]
fn test_local_tls_issues_ml_dsa_certificates() {
    let temp_dir = tempdir().unwrap();
    let cache = LocalTlsCache::new(temp_dir.path().to_path_buf());

    let certified_key = provision_local_cert(&cache, &localhost_filters(), None).unwrap();

    assert!(crate::mldsa::is_ml_dsa_leaf(&certified_key.cert[0]));
    let ca_key_pem = cache.get_ca_key().unwrap();
    assert!(crate::mldsa::MlDsaSigningKey::from_pem(&crate::mldsa::CA_LEVEL, &ca_key_pem).is_ok());
}

#[test]
fn test_local_tls_reuses_cached_ml_dsa_ca() {
    let temp_dir = tempdir().unwrap();
    let cache = LocalTlsCache::new(temp_dir.path().to_path_buf());
    provision_local_cert(&cache, &localhost_filters(), None).unwrap();
    let ca_before = cache.get_ca_cert().unwrap();

    // A second host loads the cached CA key from PEM to sign its leaf.
    let other = ServerConfigurationHostFilters {
        host: Some("example.test".to_string()),
        ip: None,
    };
    let certified_key = provision_local_cert(&cache, &other, None).unwrap();

    assert_eq!(cache.get_ca_cert().unwrap(), ca_before);
    assert!(crate::mldsa::is_ml_dsa_leaf(&certified_key.cert[0]));
}

#[test]
fn test_local_tls_replaces_legacy_ecdsa_cache() {
    let temp_dir = tempdir().unwrap();
    let cache = LocalTlsCache::new(temp_dir.path().to_path_buf());

    // Cache contents as earlier releases wrote them: an ECDSA P-256 CA and leaf.
    let legacy_ca_key = rcgen::KeyPair::generate().unwrap();
    let mut legacy_ca_params = rcgen::CertificateParams::default();
    legacy_ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let legacy_ca = legacy_ca_params.self_signed(&legacy_ca_key).unwrap();
    cache
        .save_ca(&legacy_ca.pem(), &legacy_ca_key.serialize_pem())
        .unwrap();
    let legacy_leaf_key = rcgen::KeyPair::generate().unwrap();
    let issuer = rcgen::Issuer::from_params(&legacy_ca_params, &legacy_ca_key);
    let legacy_leaf = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
        .unwrap()
        .signed_by(&legacy_leaf_key, &issuer)
        .unwrap();
    let san_hash = crate::provision::compute_san_hash(&crate::provision::normalize_san_set(
        &localhost_filters(),
    ));
    cache
        .save_leaf(
            &san_hash,
            &legacy_leaf.pem(),
            &legacy_leaf_key.serialize_pem(),
        )
        .unwrap();

    let certified_key = provision_local_cert(&cache, &localhost_filters(), None).unwrap();

    assert_ne!(cache.get_ca_cert().unwrap(), legacy_ca.pem());
    assert!(crate::mldsa::is_ml_dsa_leaf(&certified_key.cert[0]));
    let cached_leaf =
        <rustls_pki_types::CertificateDer<'_> as rustls_pki_types::pem::PemObject>::from_pem_slice(
            cache.get_leaf_cert(&san_hash).unwrap().as_bytes(),
        )
        .unwrap();
    assert_eq!(cached_leaf, certified_key.cert[0]);
}

#[test]
fn test_local_tls_handshake_with_ml_dsa_certificate() {
    use std::sync::Arc;

    let temp_dir = tempdir().unwrap();
    let cache = LocalTlsCache::new(temp_dir.path().to_path_buf());
    let certified_key = provision_local_cert(&cache, &localhost_filters(), None).unwrap();

    let server_config = ferron_tls::builder::server_config_builder()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(
            certified_key,
        )));
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cached_ca_der(temp_dir.path())).unwrap();
    let client_config = ferron_tls::builder::client_config_builder()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();

    let mut client = rustls::ClientConnection::new(
        Arc::new(client_config),
        rustls_pki_types::ServerName::try_from("localhost").unwrap(),
    )
    .unwrap();
    let mut server = rustls::ServerConnection::new(Arc::new(server_config)).unwrap();
    // Bounded so a stalled handshake fails the test instead of hanging it.
    for _ in 0..16 {
        if !(client.is_handshaking() || server.is_handshaking()) {
            break;
        }
        transfer(&mut client, &mut server);
        transfer(&mut server, &mut client);
    }

    // The client verified the ML-DSA-65 leaf and its ML-DSA-87 CA signature.
    assert!(!client.is_handshaking());
    assert_eq!(
        client.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
}

/// Moves every pending TLS byte from `from` to `to`. An empty read would tell
/// rustls the peer closed the connection, so nothing is read when nothing was
/// written.
fn transfer<A, B, DA, DB>(from: &mut A, to: &mut B)
where
    A: std::ops::DerefMut<Target = rustls::ConnectionCommon<DA>>,
    B: std::ops::DerefMut<Target = rustls::ConnectionCommon<DB>>,
    DA: rustls::SideData,
    DB: rustls::SideData,
{
    let mut buf = Vec::new();
    while from.wants_write() {
        from.write_tls(&mut buf).unwrap();
    }
    let mut pending = buf.as_slice();
    while !pending.is_empty() {
        to.read_tls(&mut pending).unwrap();
        to.process_new_packets().unwrap();
    }
}

#[test]
fn test_local_tls_rejects_non_ia5_host() {
    let temp_dir = tempdir().unwrap();
    let cache = LocalTlsCache::new(temp_dir.path().to_path_buf());
    let filters = ServerConfigurationHostFilters {
        host: Some("bücher.test".to_string()),
        ip: None,
    };

    let error = provision_local_cert(&cache, &filters, None).unwrap_err();

    // Requirement: a SAN that is not IA5 fails leaf generation with this text.
    assert_eq!(
        error.to_string(),
        "Leaf certificate generation failed: Invalid SAN entry"
    );
    std::assert_matches!(
        error,
        crate::provision::ProvisionError::LeafGeneration(
            crate::provision::LeafGenerationError::InvalidSan { ref san }
        ) if san == "bücher.test"
    );
}

fn certificate_valid_between(
    not_before_unix_seconds: i64,
    not_after_unix_seconds: i64,
) -> rustls_pki_types::CertificateDer<'static> {
    let mut params = rcgen::CertificateParams::default();
    params.not_before = time::OffsetDateTime::from_unix_timestamp(not_before_unix_seconds).unwrap();
    params.not_after = time::OffsetDateTime::from_unix_timestamp(not_after_unix_seconds).unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    params.self_signed(&key).unwrap().der().clone()
}

fn at(unix_seconds: i64) -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::from_timestamp(unix_seconds, 0).unwrap()
}

// Requirement: a certificate is renewed once less than min(half its lifetime,
// one day) remains before notAfter.
#[test]
fn test_renewal_window_is_one_day_for_long_lifetimes() {
    use crate::provision::is_outside_renewal_window;
    const DAY: i64 = 24 * 60 * 60;
    let not_after = 2_000_000_000;
    let certificate = certificate_valid_between(not_after - 365 * DAY, not_after);

    assert!(is_outside_renewal_window(&certificate, at(not_after - DAY)).unwrap());
    assert!(!is_outside_renewal_window(&certificate, at(not_after - DAY + 1)).unwrap());
    assert!(!is_outside_renewal_window(&certificate, at(not_after + 1)).unwrap());
}

#[test]
fn test_renewal_window_is_half_of_short_lifetimes() {
    use crate::provision::is_outside_renewal_window;
    const HOUR: i64 = 60 * 60;
    let not_after = 2_000_000_000;
    let certificate = certificate_valid_between(not_after - 2 * HOUR, not_after);

    assert!(is_outside_renewal_window(&certificate, at(not_after - HOUR)).unwrap());
    assert!(!is_outside_renewal_window(&certificate, at(not_after - HOUR + 1)).unwrap());
}
