//! Reusable TLS builder utilities.
//!
//! Functions in this module take [`TlsCryptoConfig`](crate::config::TlsCryptoConfig), [`TlsClientAuthConfig`](crate::config::TlsClientAuthConfig),
//! and related types from the [`config`] module and produce
//! ready-to-use `rustls` objects. Any TLS provider can call these instead
//! of duplicating cipher/curve/version/client-auth logic.

use std::sync::Arc;

use ferron_core::config::ServerConfigurationBlock;

use crate::config::{
    TlsCipherSuite, TlsClientAuthConfig, TlsCryptoConfig, TlsKxGroup, TlsVersion,
    build_root_cert_store,
};

use crate::tickets::{
    TicketKey, TicketKeyRotationConfig, TicketKeyRotator, generate_initial_ticket_keys,
    load_ticket_keys, validate_ticket_keys_file,
};

use rustls::crypto::aws_lc_rs::cipher_suite::{
    TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256,
};
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::crypto::aws_lc_rs::kx_group::{
    MLKEM768, MLKEM1024, SECP256R1MLKEM768, SECP384R1MLKEM1024, X25519MLKEM768,
};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::server::danger::ClientCertVerifier;
use rustls::server::{ProducesTickets, WebPkiClientVerifier};
use rustls::version::TLS13;

/// The protocol versions Ferron negotiates, as a client and as a server.
///
/// TLS 1.3 only: the ML-KEM key exchange groups exist only in TLS 1.3.
pub static PROTOCOL_VERSIONS: &[&rustls::SupportedProtocolVersion] = &[&TLS13];

/// The key exchange groups Ferron offers and accepts, in preference order.
///
/// Every group uses ML-KEM (FIPS 203). `X25519MLKEM768` comes first because
/// browsers and most TLS libraries offer it; as a client, Ferron sends its key
/// share in the first `ClientHello`. Classical-only groups are left out, so a
/// peer without ML-KEM support fails the handshake instead of falling back.
pub static POST_QUANTUM_KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    X25519MLKEM768,
    SECP256R1MLKEM768,
    SECP384R1MLKEM1024,
    MLKEM1024,
    MLKEM768,
];

/// The aws-lc-rs crypto provider restricted to post-quantum key exchange and
/// TLS 1.3 cipher suites.
///
/// Every TLS client and server in Ferron starts from this provider. Under the
/// `fips` feature, groups and suites that are not FIPS-approved are removed.
#[must_use]
pub fn post_quantum_provider() -> CryptoProvider {
    let mut provider = default_provider();
    provider
        .cipher_suites
        .retain(|suite| suite.version() == &TLS13);
    provider.kx_groups = POST_QUANTUM_KX_GROUPS.to_vec();
    // STUB: Intentional FIPS stub filtering. Under `fips`, only FIPS-approved
    // key exchange groups are kept; without `fips` every group above is used.
    #[cfg(feature = "fips")]
    provider.kx_groups.retain(|group| group.fips());
    provider
}

/// A TLS client builder with the [`post_quantum_provider`] and
/// [`PROTOCOL_VERSIONS`].
///
/// # Errors
///
/// Returns an error if rustls rejects the provider, which only happens if it
/// is left with no cipher suites or key exchange groups.
pub fn client_config_builder()
-> Result<rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier>, rustls::Error> {
    rustls::ClientConfig::builder_with_provider(Arc::new(post_quantum_provider()))
        .with_protocol_versions(PROTOCOL_VERSIONS)
}

/// A TLS server builder with the [`post_quantum_provider`] and
/// [`PROTOCOL_VERSIONS`].
///
/// # Errors
///
/// Returns an error if rustls rejects the provider, which only happens if it
/// is left with no cipher suites or key exchange groups.
pub fn server_config_builder()
-> Result<rustls::ConfigBuilder<rustls::ServerConfig, rustls::WantsVerifier>, rustls::Error> {
    rustls::ServerConfig::builder_with_provider(Arc::new(post_quantum_provider()))
        .with_protocol_versions(PROTOCOL_VERSIONS)
}

/// Build a `CryptoProvider` with cipher suites and key exchange groups
/// from the given [`TlsCryptoConfig`].
///
/// Starts from [`post_quantum_provider`]. If `cipher_suites` or `kx_groups`
/// are empty, all of that provider's suites or groups are used.
///
/// # Errors
///
/// Returns an error if none of the configured cipher suites or key exchange
/// groups can be used (for example, all are filtered out under `fips`).
pub fn build_crypto_provider(
    crypto: &TlsCryptoConfig,
) -> Result<CryptoProvider, Box<dyn std::error::Error>> {
    let mut provider = post_quantum_provider();

    if !crypto.cipher_suites.is_empty() {
        // STUB: Intentional FIPS stub filtering. Under `fips`, only FIPS-approved
        // cipher suites are kept; the full implementation is the `#[cfg(not(feature = "fips"))]`
        // variant below.
        #[cfg(feature = "fips")]
        let cipher_suites = crypto
            .cipher_suites
            .iter()
            .map(|cs| cipher_suite_to_rustls(*cs))
            .filter(rustls::SupportedCipherSuite::fips)
            .collect::<Vec<_>>();
        #[cfg(not(feature = "fips"))]
        let cipher_suites = crypto
            .cipher_suites
            .iter()
            .map(|cs| cipher_suite_to_rustls(*cs))
            .collect::<Vec<_>>();
        if cipher_suites.is_empty() {
            return Err("No valid cipher suites could be resolved from config".into());
        }
        provider.cipher_suites = cipher_suites;
    }

    if !crypto.kx_groups.is_empty() {
        // STUB: Intentional FIPS stub filtering. Under `fips`, only FIPS-approved
        // key exchange groups are kept; the full implementation is the
        // `#[cfg(not(feature = "fips"))]` variant below.
        #[cfg(feature = "fips")]
        let kx_groups = crypto
            .kx_groups
            .iter()
            .map(|kg| kx_group_to_rustls(*kg))
            .filter(|kg| kg.fips())
            .collect::<Vec<_>>();
        #[cfg(not(feature = "fips"))]
        let kx_groups = crypto
            .kx_groups
            .iter()
            .map(|kg| kx_group_to_rustls(*kg))
            .collect::<Vec<_>>();
        if kx_groups.is_empty() {
            return Err("No valid key exchange groups could be resolved from config".into());
        }
        provider.kx_groups = kx_groups;
    }

    Ok(provider)
}

/// Map a [`TlsCipherSuite`] to the corresponding `rustls` cipher suite.
const fn cipher_suite_to_rustls(cs: TlsCipherSuite) -> rustls::SupportedCipherSuite {
    match cs {
        TlsCipherSuite::Tls13Aes128GcmSha256 => TLS13_AES_128_GCM_SHA256,
        TlsCipherSuite::Tls13Aes256GcmSha384 => TLS13_AES_256_GCM_SHA384,
        TlsCipherSuite::Tls13Chacha20Poly1305Sha256 => TLS13_CHACHA20_POLY1305_SHA256,
    }
}

/// Map a [`TlsKxGroup`] to the corresponding `rustls` key exchange group.
const fn kx_group_to_rustls(kg: TlsKxGroup) -> &'static dyn rustls::crypto::SupportedKxGroup {
    match kg {
        TlsKxGroup::X25519Mlkem768 => X25519MLKEM768,
        TlsKxGroup::Secp256r1Mlkem768 => SECP256R1MLKEM768,
        TlsKxGroup::Secp384r1Mlkem1024 => SECP384R1MLKEM1024,
        TlsKxGroup::Mlkem768 => MLKEM768,
        TlsKxGroup::Mlkem1024 => MLKEM1024,
    }
}

/// Resolve the TLS protocol version slice from [`TlsCryptoConfig`].
///
/// Always [`PROTOCOL_VERSIONS`] (TLS 1.3): `min_version` and `max_version`
/// accept only `TLSv1.3`, which the configuration validator enforces.
///
/// # Errors
///
/// Does not fail today; the `Result` keeps the signature stable for callers.
pub fn resolve_protocol_versions(
    crypto: &TlsCryptoConfig,
) -> Result<&'static [&'static rustls::SupportedProtocolVersion], Box<dyn std::error::Error>> {
    let (None | Some(TlsVersion::Tls13), None | Some(TlsVersion::Tls13)) =
        (crypto.min_version, crypto.max_version);
    Ok(PROTOCOL_VERSIONS)
}

/// Build a `ProducesTickets` implementation from a TLS configuration block.
///
/// If a `ticket_keys` block is found, attempts to set up a `TicketKeyRotator`.
/// Falls back to the default rustls ticketer if no block is found or if setup fails.
#[must_use]
pub fn build_ticketer(config: &ServerConfigurationBlock) -> Option<Arc<dyn ProducesTickets>> {
    let Some(rot_config) = TicketKeyRotationConfig::from_config(config) else {
        return rustls::crypto::aws_lc_rs::Ticketer::new().ok();
    };

    // Ensure key file exists (generate if missing)
    if !std::path::Path::new(&rot_config.file).exists() {
        if !rot_config.auto_rotate {
            ferron_core::log_warn!(
                "Ticket keys file {} does not exist and auto-rotation is disabled; \
                TLS session tickets will not be used",
                rot_config.file
            );
            return rustls::crypto::aws_lc_rs::Ticketer::new().ok();
        }
        ferron_core::log_info!(
            "Generating initial ticket keys at {} ({} keys)",
            rot_config.file,
            rot_config.max_keys
        );
        if let Err(e) = generate_initial_ticket_keys(&rot_config.file, rot_config.max_keys) {
            ferron_core::log_warn!("Failed to generate initial ticket keys: {e}");
            return rustls::crypto::aws_lc_rs::Ticketer::new().ok();
        }
    } else if let Err(e) = validate_ticket_keys_file(&rot_config.file) {
        ferron_core::log_warn!("Invalid ticket keys file: {e}");
        return rustls::crypto::aws_lc_rs::Ticketer::new().ok();
    }

    match load_ticket_keys(&rot_config.file) {
        Ok(raw_keys) => {
            ferron_core::log_info!(
                "Loaded {} ticket keys from {}{}",
                raw_keys.len(),
                rot_config.file,
                if rot_config.auto_rotate {
                    format!(" (rotation interval: {:?})", rot_config.rotation_interval)
                } else {
                    String::new()
                }
            );

            let ticket_keys: Vec<TicketKey> = raw_keys
                .iter()
                .map(|(name, aes, hmac)| TicketKey::new(*name, *aes, *hmac))
                .collect();

            match TicketKeyRotator::new(
                &ticket_keys,
                rot_config
                    .auto_rotate
                    .then_some(rot_config.rotation_interval),
                rot_config.file.clone(),
                rot_config.max_keys,
            ) {
                Ok(rotator) => {
                    if rot_config.auto_rotate {
                        ferron_core::log_info!(
                            "TLS session ticket key rotation enabled \
                              (interval: {:?}, max_keys: {})",
                            rot_config.rotation_interval,
                            rot_config.max_keys
                        );
                    }
                    Some(Arc::new(rotator) as Arc<dyn ProducesTickets>)
                }
                Err(e) => {
                    ferron_core::log_warn!("Failed to create ticket key rotator: {e}");
                    rustls::crypto::aws_lc_rs::Ticketer::new().ok()
                }
            }
        }
        Err(e) => {
            ferron_core::log_warn!("Failed to load ticket keys: {e}");
            rustls::crypto::aws_lc_rs::Ticketer::new().ok()
        }
    }
}

/// Build a `ClientCertVerifier` from [`TlsClientAuthConfig`].
///
/// When `client_auth.enabled` is `false`, returns `WebPkiClientVerifier::no_client_auth()`.
///
/// When enabled:
/// - `required = true` → clients must present a valid cert
/// - `required = false` → clients may present a cert (optional / `.allow_unauthenticated()`)
///
/// The `provider` is forwarded to `WebPkiClientVerifier::builder_with_provider`
/// so the verifier uses the same crypto backend.
///
/// # Errors
///
/// Returns an error if the CA source cannot be loaded or the verifier cannot
/// be built from it.
pub fn build_client_cert_verifier(
    client_auth: &TlsClientAuthConfig,
    provider: &Arc<CryptoProvider>,
) -> Result<Arc<dyn ClientCertVerifier>, Box<dyn std::error::Error>> {
    if !client_auth.enabled {
        return Ok(WebPkiClientVerifier::no_client_auth());
    }

    let root_store = build_root_cert_store(&client_auth.ca_source)?;

    let mut builder = WebPkiClientVerifier::builder_with_provider(root_store, provider.clone());

    if !client_auth.required {
        builder = builder.allow_unauthenticated();
    }

    Ok(builder.build()?)
}

/// Build a `rustls::ConfigBuilder` for a server, pre-configured with
/// crypto, protocol versions, and client certificate verifier.
///
/// This is a common starting point for TLS providers.
///
/// # Errors
///
/// Returns an error if the crypto provider, protocol versions or client
/// certificate verifier cannot be built from the configuration.
pub fn build_server_config_builder(
    crypto: &TlsCryptoConfig,
    client_auth: &TlsClientAuthConfig,
) -> Result<
    rustls::ConfigBuilder<rustls::ServerConfig, rustls::server::WantsServerCert>,
    Box<dyn std::error::Error>,
> {
    let provider = Arc::new(build_crypto_provider(crypto)?);
    let protocol_versions = resolve_protocol_versions(crypto)?;
    let client_verifier = build_client_cert_verifier(client_auth, &provider)?;

    Ok(rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(protocol_versions)?
        .with_client_cert_verifier(client_verifier))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::crypto::aws_lc_rs::kx_group::{SECP256R1, X25519};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};

    /// A self-signed certificate for `localhost` and a root store that trusts it.
    fn test_identity() -> (
        CertificateDer<'static>,
        PrivateKeyDer<'static>,
        rustls::RootCertStore,
    ) {
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
            .unwrap()
            .self_signed(&key_pair)
            .unwrap();
        let cert_der = cert.der().clone();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der.clone()).unwrap();
        (cert_der, key, roots)
    }

    /// Run a handshake in memory and return the group the server chose.
    fn handshake(
        server: rustls::ServerConfig,
        client: rustls::ClientConfig,
    ) -> Result<rustls::NamedGroup, rustls::Error> {
        let mut client = rustls::ClientConnection::new(
            Arc::new(client),
            ServerName::try_from("localhost").unwrap(),
        )?;
        let mut server = rustls::ServerConnection::new(Arc::new(server))?;
        while client.is_handshaking() || server.is_handshaking() {
            let mut buf = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut buf).unwrap();
            }
            server.read_tls(&mut buf.as_slice()).unwrap();
            server.process_new_packets()?;
            buf.clear();
            while server.wants_write() {
                server.write_tls(&mut buf).unwrap();
            }
            client.read_tls(&mut buf.as_slice()).unwrap();
            client.process_new_packets()?;
        }
        Ok(server.negotiated_key_exchange_group().unwrap().name())
    }

    fn ferron_server(
        cert: CertificateDer<'static>,
        key: PrivateKeyDer<'static>,
    ) -> rustls::ServerConfig {
        server_config_builder()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap()
    }

    /// A client config with the given groups and protocol versions, trusting `roots`.
    fn client_with(
        groups: Vec<&'static dyn SupportedKxGroup>,
        versions: &[&'static rustls::SupportedProtocolVersion],
        roots: rustls::RootCertStore,
    ) -> rustls::ClientConfig {
        let mut provider = default_provider();
        provider.kx_groups = groups;
        rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(versions)
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth()
    }

    #[test]
    fn provider_offers_only_post_quantum_groups_and_tls13_suites() {
        let provider = post_quantum_provider();
        let groups: Vec<_> = provider.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(
            groups,
            [
                rustls::NamedGroup::X25519MLKEM768,
                rustls::NamedGroup::secp256r1MLKEM768,
                rustls::NamedGroup::secp384r1MLKEM1024,
                rustls::NamedGroup::MLKEM1024,
                rustls::NamedGroup::MLKEM768,
            ]
        );
        // AES-128-GCM and AES-256-GCM, plus ChaCha20-Poly1305 outside FIPS builds.
        let expected_suites = if cfg!(feature = "fips") { 2 } else { 3 };
        assert_eq!(provider.cipher_suites.len(), expected_suites);
        assert!(
            provider
                .cipher_suites
                .iter()
                .all(|suite| suite.version() == &TLS13)
        );
    }

    #[test]
    fn server_negotiates_hybrid_ml_kem_with_a_browser_like_client() {
        let (cert, key, roots) = test_identity();
        let server = server_config_builder()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        let client = client_with(vec![X25519MLKEM768, X25519], &[&TLS13], roots);
        assert_eq!(
            handshake(server, client).unwrap(),
            rustls::NamedGroup::X25519MLKEM768
        );
    }

    #[test]
    fn server_refuses_a_client_without_ml_kem() {
        let (cert, key, roots) = test_identity();
        let client = client_with(vec![X25519, SECP256R1], &[&TLS13], roots);
        assert!(handshake(ferron_server(cert, key), client).is_err());
    }

    #[test]
    fn server_refuses_tls12() {
        let (cert, key, roots) = test_identity();
        let client = client_with(vec![X25519, SECP256R1], &[&rustls::version::TLS12], roots);
        assert!(handshake(ferron_server(cert, key), client).is_err());
    }

    #[test]
    fn client_refuses_a_server_without_ml_kem() {
        let (cert, key, roots) = test_identity();
        let mut provider = default_provider();
        provider.kx_groups = vec![X25519, SECP256R1];
        let server = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        let client = client_config_builder()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        assert!(handshake(server, client).is_err());
    }

    #[test]
    fn client_negotiates_hybrid_ml_kem_with_a_ferron_server() {
        let (cert, key, roots) = test_identity();
        let server = server_config_builder()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        let client = client_config_builder()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        assert_eq!(
            handshake(server, client).unwrap(),
            rustls::NamedGroup::X25519MLKEM768
        );
    }

    #[test]
    fn protocol_versions_are_tls13_only() {
        let crypto = TlsCryptoConfig {
            min_version: Some(TlsVersion::Tls13),
            max_version: Some(TlsVersion::Tls13),
            ..Default::default()
        };
        assert_eq!(
            resolve_protocol_versions(&crypto).unwrap(),
            PROTOCOL_VERSIONS
        );
        let defaults = resolve_protocol_versions(&TlsCryptoConfig::default()).unwrap();
        assert_eq!(defaults, PROTOCOL_VERSIONS);
    }

    #[test]
    fn build_crypto_provider_keeps_the_configured_groups() {
        let crypto = TlsCryptoConfig {
            cipher_suites: vec![TlsCipherSuite::Tls13Aes128GcmSha256],
            kx_groups: vec![TlsKxGroup::Mlkem1024],
            ..Default::default()
        };
        let provider = build_crypto_provider(&crypto).unwrap();
        assert_eq!(provider.cipher_suites.len(), 1);
        assert_eq!(provider.kx_groups.len(), 1);
        assert_eq!(provider.kx_groups[0].name(), rustls::NamedGroup::MLKEM1024);
    }
}
