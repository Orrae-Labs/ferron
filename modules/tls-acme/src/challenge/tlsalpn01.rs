//! TLS-ALPN-01 ACME challenge implementation.
//!
//! The TLS-ALPN-01 challenge requires responding with a self-signed certificate
//! when the client connects with the `acme-tls/1` ALPN protocol and matching SNI.

use std::sync::Arc;

use instant_acme::KeyAuthorization;
use rcgen::{CertificateParams, CustomExtension, KeyPair};
use rustls::sign::CertifiedKey;
use rustls_pki_types::PrivateKeyDer;

use super::TlsAlpn01DataLock;

/// A TLS-ALPN-01 challenge certificate, with its PEM material for sharing
/// with peer nodes.
pub struct ChallengeCert {
    pub certified_key: Arc<CertifiedKey>,
    pub certificate_chain_pem: String,
    pub private_key_pem: String,
}

/// Generates a self-signed certificate for a TLS-ALPN-01 challenge.
///
/// The certificate contains the ACME identifier extension with the
/// SHA-256 digest of the key authorization.
///
/// The PEM-encoded certificate chain and private key let the challenge be
/// shared with peer nodes via the shared `cache` directory (see
/// `challenge_sync`).
///
/// # Errors
///
/// Returns an error when the certificate parameters are invalid for
/// `identifier`, or when key generation, self-signing or loading the
/// signing key fails.
pub fn generate_challenge_cert(
    identifier: &str,
    key_authorization: &KeyAuthorization,
) -> Result<ChallengeCert, Box<dyn std::error::Error + Send + Sync>> {
    let mut params = CertificateParams::new(vec![identifier.to_string()])?;
    params
        .custom_extensions
        .push(CustomExtension::new_acme_identifier(
            key_authorization.digest().as_ref(),
        ));
    let key_pair = KeyPair::generate()?;
    let certificate = params.self_signed(&key_pair)?;
    let certificate_chain_pem = certificate.pem();
    let private_key_pem = key_pair.serialize_pem();
    let private_key = PrivateKeyDer::try_from(key_pair.serialize_der())?;

    let signing_key = rustls::crypto::aws_lc_rs::default_provider()
        .key_provider
        .load_private_key(private_key)?;

    let certified_key = Arc::new(CertifiedKey::new(
        vec![certificate.der().to_owned()],
        signing_key,
    ));

    Ok(ChallengeCert {
        certified_key,
        certificate_chain_pem,
        private_key_pem,
    })
}

/// Returns the challenge certificate published for `server_name`, if any.
///
/// Data locks that are being written are skipped.
pub(crate) fn find_challenge_key(
    data_locks: &[TlsAlpn01DataLock],
    server_name: &str,
) -> Option<Arc<CertifiedKey>> {
    data_locks.iter().find_map(|lock| {
        lock.try_read()
            .ok()?
            .as_ref()
            .filter(|challenge| challenge.identifier == server_name)
            .map(|challenge| Arc::clone(&challenge.certified_key))
    })
}
