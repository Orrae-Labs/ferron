//! ACME configuration types and parsing from `ServerConfigurationBlock`.
//!
//! Two modes are supported:
//! - **Eager** (`AcmeConfig`): Certificates are obtained at startup for known domains.
//! - **On-demand** (`AcmeOnDemandConfig`): Certificates are obtained lazily on first TLS handshake.
//!
//! A `fallback` block may be specified to provide alternative ACME directories
//! for retrying when the primary provider fails.

use std::path::PathBuf;
use std::sync::Arc;

use base64::Engine;
use ferron_core::config::ServerConfigurationBlock;
use ferron_dns::DnsClient;
use instant_acme::{ChallengeType, ExternalAccountKey};
use rustls::ClientConfig;
use tokio::sync::RwLock;

use crate::cache::{AcmeCache, MemoryCache};
use crate::challenge::{Http01DataLock, TlsAlpn01DataLock};

const LETS_ENCRYPT_PRODUCTION: &str = "https://acme-v02.api.letsencrypt.org/directory";

/// Shared type for SNI resolver locks used in on-demand mode.
pub type SniResolverLock =
    Arc<RwLock<std::collections::HashMap<String, Arc<dyn rustls::server::ResolvesServerCert>>>>;

/// Shared state that parsed ACME configurations register their resolvers and
/// challenge data into.
#[derive(Clone)]
pub struct AcmeSharedHandles {
    /// In-memory ACME account cache, used when no file cache is configured.
    pub memory_account_cache: MemoryCache,
    /// SNI resolvers populated by on-demand issuance.
    pub sni_resolver_lock: SniResolverLock,
    /// Shared TLS-ALPN-01 challenge data locks.
    pub tls_alpn_01_resolvers: Arc<RwLock<Vec<TlsAlpn01DataLock>>>,
    /// Shared HTTP-01 challenge data locks.
    pub http_01_resolvers: Arc<RwLock<Vec<Http01DataLock>>>,
}

/// A single ACME provider configuration (directory + optional parameters).
#[derive(Clone)]
pub struct AcmeProviderConfig {
    /// ACME directory URL.
    pub directory: String,
    /// Contact information for the ACME account.
    pub contact: Vec<String>,
    /// Optional EAB key.
    pub eab_key: Option<Arc<ExternalAccountKey>>,
    /// Optional ACME profile name.
    pub profile: Option<String>,
}

impl AcmeProviderConfig {
    /// Builds a provider config from a configuration block.
    #[must_use]
    pub fn from_block(block: &ServerConfigurationBlock) -> Self {
        let directory = resolve_directory(block);
        let contact = first_value(block, "contact").map_or_default(|c| vec![format!("mailto:{c}")]);
        let eab_key = parse_eab(block);
        let profile = first_value(block, "profile");

        Self {
            directory,
            contact,
            eab_key,
            profile,
        }
    }
}

/// List of ACME providers with fallback support.
#[derive(Clone)]
pub struct AcmeProviderList {
    /// The primary provider.
    pub primary: AcmeProviderConfig,
    /// Fallback providers.
    pub fallbacks: Vec<AcmeProviderConfig>,
}

impl AcmeProviderList {
    #[cfg(test)]
    pub(crate) fn empty() -> Self {
        Self {
            primary: AcmeProviderConfig {
                directory: "https://directory.placeholder.invalid".into(),
                contact: vec![],
                eab_key: None,
                profile: None,
            },
            fallbacks: Vec::new(),
        }
    }

    /// Builds a provider list from a configuration block.
    ///
    /// The primary provider is extracted from the enclosing `tls { }` block,
    /// and fallbacks are extracted from `fallback { ... }` blocks.
    #[must_use]
    pub fn from_block(config: &ServerConfigurationBlock) -> Self {
        let primary = AcmeProviderConfig::from_block(config);
        let fallbacks = config
            .directives
            .get("fallback")
            .into_iter()
            .flatten()
            .filter_map(|entry| entry.children.as_ref())
            .map(AcmeProviderConfig::from_block)
            .collect();

        Self { primary, fallbacks }
    }
}

/// Eager ACME configuration for obtaining certificates at startup.
pub struct AcmeConfig {
    /// The Rustls client configuration for ACME communication.
    pub rustls_client_config: ClientConfig,
    /// The domains for which to request certificates.
    pub domains: Vec<String>,
    /// The port of the TLS listener the certificate is for.
    pub port: u16,
    /// The type of challenge to use.
    pub challenge_type: ChallengeType,
    /// Contact information for the ACME account.
    pub contact: Vec<String>,
    /// ACME directory URL (set from the selected provider during provisioning).
    pub directory: String,
    /// Optional EAB key (set from the selected provider during provisioning).
    pub eab_key: Option<Arc<ExternalAccountKey>>,
    /// Optional ACME profile name (set from the selected provider during provisioning).
    pub profile: Option<String>,
    /// The list of ACME providers (primary + fallbacks).
    pub provider_list: Arc<RwLock<AcmeProviderList>>,
    /// Cache for ACME account data.
    pub account_cache: AcmeCache,
    /// Cache for ACME certificate data.
    pub certificate_cache: AcmeCache,
    /// Lock for the certified key (updated after certificate issuance).
    pub certified_key_lock: Arc<RwLock<Option<Arc<rustls::sign::CertifiedKey>>>>,
    /// Lock for TLS-ALPN-01 challenge data.
    pub tls_alpn_01_data_lock: TlsAlpn01DataLock,
    /// Lock for HTTP-01 challenge data.
    pub http_01_data_lock: Http01DataLock,
    /// DNS provider for DNS-01 challenges (if configured).
    pub dns_client: Option<Arc<dyn DnsClient>>,
    /// The ACME account (once loaded/created).
    pub account: Option<instant_acme::Account>,
    /// Paths to save the certificate and private key files.
    pub save_paths: Option<(PathBuf, PathBuf)>,
    /// Command to run after certificate issuance.
    pub post_obtain_command: Option<String>,
    /// Error message lock
    pub error_message: Arc<parking_lot::RwLock<Option<String>>>,
    pub cert_key: CertKeySpec,
}

/// On-demand ACME configuration for lazy certificate issuance.
pub struct AcmeOnDemandConfig {
    /// The Rustls client configuration for ACME communication.
    pub rustls_client_config: ClientConfig,
    /// The type of challenge to use.
    pub challenge_type: ChallengeType,
    /// Contact information for the ACME account.
    pub contact: Vec<String>,
    /// The list of ACME providers (primary + fallbacks).
    pub provider_list: Arc<RwLock<AcmeProviderList>>,
    /// Path to the cache directory for on-domain caching.
    pub cache_path: Option<PathBuf>,
    /// Lock for SNI resolvers (shared across on-demand configs).
    pub sni_resolver_lock: SniResolverLock,
    /// Lock for TLS-ALPN-01 resolvers (shared).
    pub tls_alpn_01_resolver_lock: Arc<RwLock<Vec<TlsAlpn01DataLock>>>,
    /// Lock for HTTP-01 resolvers (shared).
    pub http_01_resolver_lock: Arc<RwLock<Vec<Http01DataLock>>>,
    /// DNS provider for DNS-01 challenges.
    pub dns_client: Option<Arc<dyn DnsClient>>,
    /// The SNI hostname pattern to match.
    pub sni_hostname: Option<String>,
    /// The port this config applies to.
    pub port: u16,
    /// Optional endpoint to ask before issuing a certificate.
    pub on_demand_ask: Option<AskEndpoint>,
    /// Error message lock
    pub error_message: Arc<parking_lot::RwLock<Option<String>>>,
    /// The profile for this provider.
    pub profile: Option<String>,
    pub cert_key: CertKeySpec,
}

/// A cloneable subset of on-demand config data used by the background task.
///
/// This struct contains only the data fields needed for on-demand config
/// conversion, excluding shared Arc locks and trait objects.
#[derive(Clone)]
pub struct AcmeOnDemandConfigData {
    /// The Rustls client configuration for ACME communication.
    pub rustls_client_config: ClientConfig,
    /// The type of challenge to use.
    pub challenge_type: ChallengeType,
    /// Contact information for the ACME account.
    pub contact: Vec<String>,
    /// The list of ACME providers (primary + fallbacks).
    pub provider_list: Arc<RwLock<AcmeProviderList>>,
    /// Path to the cache directory for on-domain caching.
    pub cache_path: Option<PathBuf>,
    /// DNS provider for DNS-01 challenges.
    pub dns_client: Option<Arc<dyn DnsClient>>,
    /// The SNI hostname pattern to match.
    pub sni_hostname: Option<String>,
    /// The profile for this provider.
    pub profile: Option<String>,
    /// ACME directory URL (from the primary provider's data).
    pub directory: String,
    /// Optional EAB key (from the primary provider's data).
    pub eab_key: Option<Arc<ExternalAccountKey>>,
    /// The port this config applies to.
    pub port: u16,
    /// Optional endpoint to ask before issuing a certificate.
    pub on_demand_ask: Option<AskEndpoint>,
    /// Error message lock
    pub error_message: Arc<parking_lot::RwLock<Option<String>>>,
    pub cert_key: CertKeySpec,
}

/// The approval endpoint asked before an on-demand certificate is issued.
#[derive(Clone)]
pub struct AskEndpoint {
    pub url: String,
    /// Value of the `Authorization` header sent to the endpoint.
    pub auth: Option<String>,
    /// Skips TLS certificate verification of the endpoint.
    pub no_verification: bool,
}

// FIXME: `NonRsa` and `Rsa` take any rcgen algorithm, so `NonRsa` can hold
// an RSA algorithm and `Rsa` an ECDSA one with a key size. Only
// `parse_cert_key_spec` keeps them apart; closed RSA and non-RSA algorithm
// enums would make the type refuse them.
/// Key type and signature algorithm of issued certificates, from the
/// `key_algo` and `key_size` directives.
///
/// The variants without an explicit algorithm leave the algorithm out of the
/// certificate cache key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertKeySpec {
    /// Neither directive: ECDSA P-256 with SHA-256, the rcgen default.
    Default,
    /// `key_size` without `key_algo`: RSA with SHA-256.
    DefaultRsa(rcgen::RsaKeySize),
    /// A non-RSA `key_algo`, which takes no `key_size`.
    NonRsa(&'static rcgen::SignatureAlgorithm),
    /// An RSA `key_algo`, with the `key_size` if one is set.
    Rsa {
        algo: &'static rcgen::SignatureAlgorithm,
        key_size: Option<rcgen::RsaKeySize>,
    },
}

/// Why the `key_algo` and `key_size` directives do not form a [`CertKeySpec`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertKeySpecError {
    UnsupportedAlgorithm,
    UnsupportedRsaKeySize,
    RsaKeySizeWithNonRsaAlgorithm,
}

impl CertKeySpecError {
    /// The directive the error is reported on.
    #[must_use]
    pub const fn directive(self) -> &'static str {
        match self {
            Self::UnsupportedAlgorithm => "key_algo",
            Self::UnsupportedRsaKeySize | Self::RsaKeySizeWithNonRsaAlgorithm => "key_size",
        }
    }
}

impl std::fmt::Display for CertKeySpecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::UnsupportedAlgorithm => "unsupported private key signature algorithm",
            Self::UnsupportedRsaKeySize => "unsupported RSA key size",
            Self::RsaKeySizeWithNonRsaAlgorithm => "RSA key sizes cannot be used with non-RSA keys",
        })
    }
}

impl std::error::Error for CertKeySpecError {}

impl AcmeOnDemandConfig {
    /// Extracts the cloneable data portion for use by the background task.
    #[must_use]
    pub fn clone_for_state(&self) -> AcmeOnDemandConfigData {
        let provider_list = self.provider_list.blocking_read();
        let profile = provider_list.primary.profile.clone();
        let directory = provider_list.primary.directory.clone();
        let eab_key = provider_list.primary.eab_key.clone();
        drop(provider_list);
        AcmeOnDemandConfigData {
            rustls_client_config: self.rustls_client_config.clone(),
            challenge_type: self.challenge_type.clone(),
            contact: self.contact.clone(),
            provider_list: self.provider_list.clone(),
            cache_path: self.cache_path.clone(),
            dns_client: self.dns_client.clone(),
            sni_hostname: self.sni_hostname.clone(),
            port: self.port,
            on_demand_ask: self.on_demand_ask.clone(),
            error_message: self.error_message.clone(),
            profile,
            directory,
            eab_key,
            cert_key: self.cert_key,
        }
    }

    /// Converts from a portable data config back to a full config with shared state.
    pub fn from_data_with_state(
        data: AcmeOnDemandConfigData,
        sni_resolver_lock: SniResolverLock,
        tls_alpn_01_resolver_lock: Arc<RwLock<Vec<TlsAlpn01DataLock>>>,
        http_01_resolver_lock: Arc<RwLock<Vec<Http01DataLock>>>,
    ) -> Self {
        Self {
            rustls_client_config: data.rustls_client_config,
            challenge_type: data.challenge_type,
            contact: data.contact,
            provider_list: data.provider_list,
            cache_path: data.cache_path,
            sni_resolver_lock,
            tls_alpn_01_resolver_lock,
            http_01_resolver_lock,
            dns_client: data.dns_client,
            sni_hostname: data.sni_hostname,
            port: data.port,
            on_demand_ask: data.on_demand_ask,
            error_message: data.error_message,
            profile: data.profile,
            cert_key: data.cert_key,
        }
    }
}

/// Get the first string value for a directive.
fn first_value(config: &ServerConfigurationBlock, name: &str) -> Option<String> {
    config
        .get_value(name)
        .and_then(|v| v.as_string_with_interpolations(&std::collections::HashMap::new()))
}

/// Resolves the ACME directory URL from config.
///
/// Supports both single-value and multi-value syntax:
/// - `directory "https://..."`
/// - `directory "https://..." "https://..."`
///
/// Defaults to Let's Encrypt Production.
#[must_use]
pub fn resolve_directory(config: &ServerConfigurationBlock) -> String {
    config
        .directives
        .get("directory")
        .and_then(|entries| entries.first())
        .and_then(|entry| entry.args.first())
        .and_then(|v| v.as_string_with_interpolations(&std::collections::HashMap::new()))
        .unwrap_or_else(|| LETS_ENCRYPT_PRODUCTION.to_string())
}

/// Parses the EAB key from configuration.
///
/// Expects: `eab "key-id" "hmac-base64"`
#[must_use]
pub fn parse_eab(config: &ServerConfigurationBlock) -> Option<Arc<ExternalAccountKey>> {
    let entries = config.directives.get("eab")?;
    let entry = entries.first()?;
    let [key_id, hmac_str, ..] = entry.args.as_slice() else {
        return None;
    };

    let key_id = key_id.as_string_with_interpolations(&std::collections::HashMap::new())?;
    let hmac_str = hmac_str.as_string_with_interpolations(&std::collections::HashMap::new())?;

    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(hmac_str.trim_end_matches('='))
        .ok()?;

    Some(Arc::new(ExternalAccountKey::new(key_id, &decoded)))
}

/// Resolves the ACME cache path from config.
///
/// If not specified, defaults to the platform data directory.
#[must_use]
pub fn resolve_cache_path(config: &ServerConfigurationBlock) -> Option<PathBuf> {
    if let Some(path_str) = first_value(config, "cache") {
        return Some(PathBuf::from(&path_str));
    }

    // /var/cache/ferron-acme heuristic for the Docker image
    #[cfg(not(unix))]
    let mut fallback_path = None;
    #[cfg(unix)]
    let mut fallback_path = {
        use nix::fcntl::{AT_FDCWD, AtFlags};
        use nix::unistd::{AccessFlags, faccessat};

        if std::fs::metadata("/var/cache/ferron-acme").is_ok_and(|m| m.is_dir())
            && faccessat(
                AT_FDCWD,
                "/var/cache/ferron-acme",
                AccessFlags::R_OK | AccessFlags::W_OK,
                AtFlags::empty(),
            )
            .is_ok()
        {
            Some(PathBuf::from("/var/cache/ferron-acme"))
        } else {
            None
        }
    };

    // Default to platform data directory (if writable)
    if fallback_path.is_none() {
        fallback_path = dirs::data_local_dir().map(|mut p| {
            p.push("ferron-acme");
            p
        });
    }

    fallback_path
}

/// Builds a Rustls client configuration for ACME.
///
/// If `no_verification` is true, all certificate validation is skipped
/// (for testing or internal ACME directories).
///
/// # Errors
///
/// Returns an error when the crypto provider supports none of the default
/// TLS protocol versions, or (with verification on) when no root
/// certificates can be loaded.
pub fn build_rustls_client_config(
    no_verification: bool,
) -> Result<ClientConfig, Box<dyn std::error::Error + Send + Sync>> {
    if no_verification {
        #[derive(Debug)]
        struct NoVerifier;

        impl rustls::client::danger::ServerCertVerifier for NoVerifier {
            fn verify_server_cert(
                &self,
                _end_entity: &rustls_pki_types::CertificateDer<'_>,
                _intermediates: &[rustls_pki_types::CertificateDer<'_>],
                _server_name: &rustls_pki_types::ServerName<'_>,
                _ocsp_response: &[u8],
                _now: rustls_pki_types::UnixTime,
            ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
                Ok(rustls::client::danger::ServerCertVerified::assertion())
            }

            fn verify_tls12_signature(
                &self,
                _message: &[u8],
                _cert: &rustls_pki_types::CertificateDer<'_>,
                _dss: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
            }

            fn verify_tls13_signature(
                &self,
                _message: &[u8],
                _cert: &rustls_pki_types::CertificateDer<'_>,
                _dss: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
            }

            fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
                use rustls::SignatureScheme as Scheme;
                vec![
                    Scheme::ECDSA_NISTP384_SHA384,
                    Scheme::ECDSA_NISTP256_SHA256,
                    Scheme::ED25519,
                    Scheme::RSA_PSS_SHA512,
                    Scheme::RSA_PSS_SHA384,
                    Scheme::RSA_PSS_SHA256,
                    Scheme::RSA_PKCS1_SHA512,
                    Scheme::RSA_PKCS1_SHA384,
                    Scheme::RSA_PKCS1_SHA256,
                ]
            }
        }

        Ok(ferron_tls::builder::client_config_builder()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth())
    } else {
        let root_store = build_root_cert_store()?;

        Ok(ferron_tls::builder::client_config_builder()?
            .with_root_certificates(root_store)
            .with_no_client_auth())
    }
}

/// The signature algorithm a `key_algo` value names.
enum KeyAlgo {
    Rsa(&'static rcgen::SignatureAlgorithm),
    NonRsa(&'static rcgen::SignatureAlgorithm),
}

/// Parses the `key_algo` and `key_size` directives.
///
/// # Errors
///
/// Returns an error for an unknown `key_algo`, a `key_size` other than 2048,
/// 3072 or 4096, or a `key_size` with a non-RSA `key_algo`, checked in that
/// order.
pub(crate) fn parse_cert_key_spec(
    config: &ServerConfigurationBlock,
) -> Result<CertKeySpec, CertKeySpecError> {
    let algo = match first_value(config, "key_algo")
        .map(|v| v.to_uppercase())
        .as_deref()
    {
        None => None,
        Some("PKCS_ECDSA_P256_SHA256" | "ECDSA") => {
            Some(KeyAlgo::NonRsa(&rcgen::PKCS_ECDSA_P256_SHA256))
        }
        Some("PKCS_ECDSA_P384_SHA384") => Some(KeyAlgo::NonRsa(&rcgen::PKCS_ECDSA_P384_SHA384)),
        Some("PKCS_ECDSA_P521_SHA256") => Some(KeyAlgo::NonRsa(&rcgen::PKCS_ECDSA_P521_SHA256)),
        Some("PKCS_ECDSA_P521_SHA384") => Some(KeyAlgo::NonRsa(&rcgen::PKCS_ECDSA_P521_SHA384)),
        Some("PKCS_ECDSA_P521_SHA512") => Some(KeyAlgo::NonRsa(&rcgen::PKCS_ECDSA_P521_SHA512)),

        Some("PKCS_ED25519") => Some(KeyAlgo::NonRsa(&rcgen::PKCS_ED25519)),

        Some("PKCS_ML_DSA_44") => Some(KeyAlgo::NonRsa(&rcgen::PKCS_ML_DSA_44)),
        Some("PKCS_ML_DSA_65") => Some(KeyAlgo::NonRsa(&rcgen::PKCS_ML_DSA_65)),
        Some("PKCS_ML_DSA_87") => Some(KeyAlgo::NonRsa(&rcgen::PKCS_ML_DSA_87)),

        Some("PKCS_RSA_SHA256" | "RSA") => Some(KeyAlgo::Rsa(&rcgen::PKCS_RSA_SHA256)),
        Some("PKCS_RSA_SHA384") => Some(KeyAlgo::Rsa(&rcgen::PKCS_RSA_SHA384)),
        Some("PKCS_RSA_SHA512") => Some(KeyAlgo::Rsa(&rcgen::PKCS_RSA_SHA512)),

        Some(_) => return Err(CertKeySpecError::UnsupportedAlgorithm),
    };

    let key_size = config
        .get_value("key_size")
        .and_then(ferron_core::config::ServerConfigurationValue::as_number)
        .map(|sz| match sz {
            2048 => Ok(rcgen::RsaKeySize::_2048),
            3072 => Ok(rcgen::RsaKeySize::_3072),
            4096 => Ok(rcgen::RsaKeySize::_4096),
            _ => Err(CertKeySpecError::UnsupportedRsaKeySize),
        })
        .transpose()?;

    match (algo, key_size) {
        (None, None) => Ok(CertKeySpec::Default),
        (None, Some(key_size)) => Ok(CertKeySpec::DefaultRsa(key_size)),
        (Some(KeyAlgo::NonRsa(algo)), None) => Ok(CertKeySpec::NonRsa(algo)),
        (Some(KeyAlgo::NonRsa(_)), Some(_)) => Err(CertKeySpecError::RsaKeySizeWithNonRsaAlgorithm),
        (Some(KeyAlgo::Rsa(algo)), key_size) => Ok(CertKeySpec::Rsa { algo, key_size }),
    }
}

/// Build a `RootCertStore` with native system certificates, falling back to
/// embedded `webpki-roots` if native certs cannot be loaded.
fn build_root_cert_store() -> Result<rustls::RootCertStore, Box<dyn std::error::Error + Send + Sync>>
{
    let mut root_store = rustls::RootCertStore::empty();
    let mut found_any = false;

    // Try native certs first
    match rustls_native_certs::load_native_certs() {
        cert_result if !cert_result.errors.is_empty() => {
            ferron_core::log_warn!(
                "native root CA certificate loading errors: {:?}",
                cert_result.errors
            );
        }
        cert_result if cert_result.certs.is_empty() => {
            ferron_core::log_warn!("no native root CA certificates found");
        }
        cert_result => {
            for cert in cert_result.certs {
                match root_store.add(cert) {
                    Err(err) => {
                        ferron_core::log_warn!("native certificate parsing failed: {:?}", err);
                    }
                    _ => {
                        found_any = true;
                    }
                }
            }
        }
    }

    // Always add webpki-roots as fallback
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    if !found_any {
        ferron_core::log_warn!("using webpki-roots as fallback (no native root CAs available)");
    }

    if root_store.is_empty() {
        return Err("No root certificates available".into());
    }

    Ok(root_store)
}

/// Parses the `save` directive into certificate and key paths.
///
/// Two `save` entries give the certificate and key paths. A single entry gives
/// the certificate path, and the key goes next to it with a `.key` extension.
fn parse_save_paths(config: &ServerConfigurationBlock) -> Option<(PathBuf, PathBuf)> {
    first_value(config, "save").and_then(|path_str| {
        // Check if there's a second value (separate directive entry)
        let entries = config.directives.get("save")?;
        if let [cert_entry, key_entry, ..] = entries.as_slice() {
            let cert_path = cert_entry
                .args
                .first()
                .and_then(|v| v.as_string_with_interpolations(&std::collections::HashMap::new()))?;
            let key_path = key_entry
                .args
                .first()
                .and_then(|v| v.as_string_with_interpolations(&std::collections::HashMap::new()))?;
            Some((PathBuf::from(cert_path), PathBuf::from(key_path)))
        } else {
            // Single value: just the cert path, key at same location with .key extension
            let p = PathBuf::from(&path_str);
            let mut key_path = p.clone();
            key_path.set_extension("key");
            Some((p, key_path))
        }
    })
}

/// Parse TLS configuration block for ACME settings.
///
/// This is the entry point for parsing the `tls { provider acme; ... }` block.
///
/// # Errors
///
/// Returns an error when the ACME HTTPS client configuration cannot be built
/// (see [`build_rustls_client_config`]) or when the certificate algorithm or
/// key size settings are invalid.
pub fn parse_acme_config(
    config: &ServerConfigurationBlock,
    domain: &str,
    port: u16,
    shared: AcmeSharedHandles,
    dns_client: Option<Arc<dyn DnsClient>>,
) -> Result<AcmeConfigOrOnDemand, Box<dyn std::error::Error + Send + Sync>> {
    let AcmeSharedHandles {
        memory_account_cache,
        sni_resolver_lock,
        tls_alpn_01_resolvers,
        http_01_resolvers,
    } = shared;
    let challenge_type = first_value(config, "challenge")
        .and_then(|s| crate::challenge::parse_challenge_type(&s))
        .unwrap_or(ChallengeType::Http01);

    let contact = first_value(config, "contact").map_or_default(|c| vec![format!("mailto:{c}")]);

    let provider_list = AcmeProviderList::from_block(config);

    let on_demand = config.get_flag("on_demand");
    let no_verification = config.get_flag("no_verification");

    let save_paths = parse_save_paths(config);

    let post_obtain_command = first_value(config, "post_obtain_command");

    let client_config = build_rustls_client_config(no_verification)?;
    let cert_key = parse_cert_key_spec(config)?;

    if on_demand {
        let cache_path = resolve_cache_path(config);

        let on_demand_ask = first_value(config, "on_demand_ask").map(|url| AskEndpoint {
            url,
            auth: first_value(config, "on_demand_ask_auth"),
            no_verification: config.get_flag("on_demand_ask_no_verification"),
        });

        Ok(AcmeConfigOrOnDemand::OnDemand(AcmeOnDemandConfig {
            rustls_client_config: client_config,
            challenge_type,
            contact,
            provider_list: Arc::new(RwLock::new(provider_list)),
            cache_path,
            sni_resolver_lock,
            tls_alpn_01_resolver_lock: tls_alpn_01_resolvers,
            http_01_resolver_lock: http_01_resolvers,
            dns_client,
            sni_hostname: Some(domain.to_string()),
            port,
            on_demand_ask,
            error_message: Arc::new(parking_lot::RwLock::new(None)),
            profile: None,
            cert_key,
        }))
    } else {
        let certified_key_lock = Arc::new(RwLock::new(None));
        let tls_alpn_01_data_lock = Arc::new(RwLock::new(None));
        let http_01_data_lock = Arc::new(RwLock::new(None));

        // Add challenge data locks to shared resolver lists
        match &challenge_type {
            ChallengeType::TlsAlpn01 => {
                tls_alpn_01_resolvers
                    .blocking_write()
                    .push(tls_alpn_01_data_lock.clone());
            }
            ChallengeType::Http01 => {
                http_01_resolvers
                    .blocking_write()
                    .push(http_01_data_lock.clone());
            }
            ChallengeType::Dns01
            | ChallengeType::DeviceAttest01
            | ChallengeType::Unknown(_)
            | _ => {}
        }

        let cache_path = resolve_cache_path(config);

        let account_cache = cache_path
            .as_ref()
            .map_or(AcmeCache::Memory(memory_account_cache), |path| {
                AcmeCache::File(path.clone())
            });

        let certificate_cache = cache_path.as_ref().map_or_else(
            || AcmeCache::Memory(Arc::new(RwLock::new(std::collections::HashMap::new()))),
            |path| AcmeCache::File(path.clone()),
        );

        Ok(AcmeConfigOrOnDemand::Eager(AcmeConfig {
            rustls_client_config: client_config,
            domains: vec![domain.to_string()],
            port,
            challenge_type,
            contact,
            directory: provider_list.primary.directory.clone(),
            eab_key: provider_list.primary.eab_key.clone(),
            profile: provider_list.primary.profile.clone(),
            provider_list: Arc::new(RwLock::new(provider_list)),
            account_cache,
            certificate_cache,
            certified_key_lock,
            tls_alpn_01_data_lock,
            http_01_data_lock,
            dns_client,
            account: None,
            save_paths,
            post_obtain_command,
            error_message: Arc::new(parking_lot::RwLock::new(None)),
            cert_key,
        }))
    }
}

/// Represents either an eager or on-demand ACME config.
pub enum AcmeConfigOrOnDemand {
    Eager(AcmeConfig),
    OnDemand(AcmeOnDemandConfig),
}

#[cfg(test)]
mod tests {
    use ferron_core::config::{ServerConfigurationDirectiveEntry, ServerConfigurationValue};

    use super::*;

    fn block(directives: Vec<(&str, ServerConfigurationValue)>) -> ServerConfigurationBlock {
        ServerConfigurationBlock {
            directives: Arc::new(
                directives
                    .into_iter()
                    .map(|(name, value)| {
                        (
                            name.to_string(),
                            vec![ServerConfigurationDirectiveEntry {
                                args: vec![value],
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

    fn key_algo(name: &str) -> (&'static str, ServerConfigurationValue) {
        (
            "key_algo",
            ServerConfigurationValue::String(name.to_string(), None),
        )
    }

    fn key_size(bits: i64) -> (&'static str, ServerConfigurationValue) {
        ("key_size", ServerConfigurationValue::Number(bits, None))
    }

    #[test]
    fn cert_key_spec_from_valid_directives() {
        assert_eq!(
            parse_cert_key_spec(&block(vec![])),
            Ok(CertKeySpec::Default)
        );
        assert_eq!(
            parse_cert_key_spec(&block(vec![key_size(3072)])),
            Ok(CertKeySpec::DefaultRsa(rcgen::RsaKeySize::_3072))
        );
        // `key_algo` is matched case-insensitively.
        assert_eq!(
            parse_cert_key_spec(&block(vec![key_algo("ecdsa")])),
            Ok(CertKeySpec::NonRsa(&rcgen::PKCS_ECDSA_P256_SHA256))
        );
        assert_eq!(
            parse_cert_key_spec(&block(vec![key_algo("PKCS_RSA_SHA384")])),
            Ok(CertKeySpec::Rsa {
                algo: &rcgen::PKCS_RSA_SHA384,
                key_size: None,
            })
        );
        assert_eq!(
            parse_cert_key_spec(&block(vec![key_algo("rsa"), key_size(4096)])),
            Ok(CertKeySpec::Rsa {
                algo: &rcgen::PKCS_RSA_SHA256,
                key_size: Some(rcgen::RsaKeySize::_4096),
            })
        );
    }

    #[test]
    fn cert_key_spec_errors_name_the_failing_directive() {
        let unknown_algo = parse_cert_key_spec(&block(vec![key_algo("dsa")]));
        assert_eq!(unknown_algo, Err(CertKeySpecError::UnsupportedAlgorithm));
        // The algorithm is checked before the key size.
        assert_eq!(
            parse_cert_key_spec(&block(vec![key_algo("dsa"), key_size(1024)])),
            Err(CertKeySpecError::UnsupportedAlgorithm)
        );
        assert_eq!(
            parse_cert_key_spec(&block(vec![key_size(1024)])),
            Err(CertKeySpecError::UnsupportedRsaKeySize)
        );
        // An unsupported size is reported before a size with a non-RSA algorithm.
        assert_eq!(
            parse_cert_key_spec(&block(vec![key_algo("ecdsa"), key_size(1024)])),
            Err(CertKeySpecError::UnsupportedRsaKeySize)
        );
        assert_eq!(
            parse_cert_key_spec(&block(vec![key_algo("ecdsa"), key_size(2048)])),
            Err(CertKeySpecError::RsaKeySizeWithNonRsaAlgorithm)
        );

        assert_eq!(
            CertKeySpecError::UnsupportedAlgorithm.directive(),
            "key_algo"
        );
        assert_eq!(
            CertKeySpecError::UnsupportedRsaKeySize.directive(),
            "key_size"
        );
        assert_eq!(
            CertKeySpecError::RsaKeySizeWithNonRsaAlgorithm.directive(),
            "key_size"
        );
        assert_eq!(
            CertKeySpecError::UnsupportedAlgorithm.to_string(),
            "unsupported private key signature algorithm"
        );
        assert_eq!(
            CertKeySpecError::UnsupportedRsaKeySize.to_string(),
            "unsupported RSA key size"
        );
        assert_eq!(
            CertKeySpecError::RsaKeySizeWithNonRsaAlgorithm.to_string(),
            "RSA key sizes cannot be used with non-RSA keys"
        );
    }
}
