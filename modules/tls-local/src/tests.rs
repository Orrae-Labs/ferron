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

    let result = provision_local_cert(&cache, &filters, None);
    assert!(result.is_ok());
    let certified_key = result.unwrap();
    assert_ne!(
        certified_key.cert,
        [] as [rustls_pki_types::CertificateDer<'_>; 0]
    );

    assert!(temp_dir.path().join("ca.crt").exists());
    assert!(temp_dir.path().join("ca.key").exists());

    let files: Vec<_> = std::fs::read_dir(temp_dir.path()).unwrap().collect();
    assert!(files.len() >= 4); // ca.cert, ca.key, hash.cert, hash.key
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
