//! Shared TLS configuration types and parsing.
//!
//! Provides configuration structs that can be parsed from a
//! [`ServerConfigurationBlock`].
//! These types are reusable across any TLS resolver provider.

use ferron_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationSpan,
    ServerConfigurationValue,
};
use rustls_pki_types::pem::PemObject;
use std::sync::Arc;

/// Supported TLS cipher suites.
///
/// Only TLS 1.3 suites are listed: Ferron negotiates TLS 1.3 only, because
/// the post-quantum key exchange groups exist only in TLS 1.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsCipherSuite {
    /// `TLS_AES_128_GCM_SHA256` (TLS 1.3)
    Tls13Aes128GcmSha256,
    /// `TLS_AES_256_GCM_SHA384` (TLS 1.3)
    Tls13Aes256GcmSha384,
    /// `TLS_CHACHA20_POLY1305_SHA256` (TLS 1.3)
    Tls13Chacha20Poly1305Sha256,
}

impl TlsCipherSuite {
    /// Parse a cipher suite name from a string.
    #[must_use]
    pub fn try_parse(s: &str) -> Option<Self> {
        match s {
            "TLS_AES_128_GCM_SHA256" => Some(Self::Tls13Aes128GcmSha256),
            "TLS_AES_256_GCM_SHA384" => Some(Self::Tls13Aes256GcmSha384),
            "TLS_CHACHA20_POLY1305_SHA256" => Some(Self::Tls13Chacha20Poly1305Sha256),
            _ => None,
        }
    }
}

/// Supported key exchange groups.
///
/// Every group uses ML-KEM (FIPS 203), alone or in a hybrid with a classical
/// curve. Classical-only groups such as `x25519` are not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsKxGroup {
    /// X25519 with ML-KEM-768 hybrid key exchange.
    X25519Mlkem768,
    /// NIST P-256 with ML-KEM-768 hybrid key exchange.
    Secp256r1Mlkem768,
    /// NIST P-384 with ML-KEM-1024 hybrid key exchange.
    Secp384r1Mlkem1024,
    /// ML-KEM-768 standalone.
    Mlkem768,
    /// ML-KEM-1024 standalone.
    Mlkem1024,
}

impl TlsKxGroup {
    /// Parse a key exchange group name from a string.
    #[must_use]
    pub fn try_parse(s: &str) -> Option<Self> {
        match s {
            "x25519mlkem768" => Some(Self::X25519Mlkem768),
            "secp256r1mlkem768" => Some(Self::Secp256r1Mlkem768),
            "secp384r1mlkem1024" => Some(Self::Secp384r1Mlkem1024),
            "mlkem768" => Some(Self::Mlkem768),
            "mlkem1024" => Some(Self::Mlkem1024),
            _ => None,
        }
    }
}

/// Supported TLS protocol versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsVersion {
    /// TLS 1.3, the only version Ferron negotiates.
    Tls13,
}

impl TlsVersion {
    /// Parse a TLS version string.
    #[must_use]
    pub fn try_parse(s: &str) -> Option<Self> {
        match s {
            "TLSv1.3" => Some(Self::Tls13),
            _ => None,
        }
    }
}

/// Crypto provider settings parsed from configuration.
#[derive(Debug, Clone, Default)]
pub struct TlsCryptoConfig {
    /// Cipher suites to use (empty = all TLS 1.3 suites).
    pub cipher_suites: Vec<TlsCipherSuite>,
    /// Key exchange groups to use (empty = all post-quantum groups).
    pub kx_groups: Vec<TlsKxGroup>,
    /// Minimum TLS version (None = TLS 1.3).
    pub min_version: Option<TlsVersion>,
    /// Maximum TLS version (None = TLS 1.3).
    pub max_version: Option<TlsVersion>,
}

impl TlsCryptoConfig {
    /// Parse crypto settings from a TLS configuration block.
    ///
    /// Recognized directives:
    /// - `cipher_suite <name>` (multiple allowed)
    /// - `ecdh_curve <name>` (multiple allowed)
    /// - `min_version <version>`
    /// - `max_version <version>`
    #[must_use]
    pub fn from_config(config: &ServerConfigurationBlock) -> Self {
        let cipher_suites = collect_multi_values(config, "cipher_suite")
            .iter()
            .filter_map(|s| TlsCipherSuite::try_parse(s))
            .collect();

        let kx_groups = collect_multi_values(config, "ecdh_curve")
            .iter()
            .filter_map(|s| TlsKxGroup::try_parse(s))
            .collect();

        let min_version =
            collect_first_string(config, "min_version").and_then(|s| TlsVersion::try_parse(&s));

        let max_version =
            collect_first_string(config, "max_version").and_then(|s| TlsVersion::try_parse(&s));

        Self {
            cipher_suites,
            kx_groups,
            min_version,
            max_version,
        }
    }
}

/// Source of trusted CA certificates for client certificate verification.
#[derive(Debug, Clone)]
pub enum TlsClientAuthCaSource {
    /// Use the system native trust store (via `rustls-native-certs`).
    SystemRoots,
    /// Use the Mozilla root certificates bundle (via `webpki-roots`).
    WebPkiRoots,
    /// Load a single CA certificate from the given file path.
    SingleCaCert(String),
}

/// Client authentication (mTLS) configuration.
#[derive(Debug, Clone)]
pub struct TlsClientAuthConfig {
    /// Whether client authentication is enabled.
    pub enabled: bool,
    /// Whether client certificates are required (`true`) or optional (`false`).
    /// When optional, the server offers client certs but allows anonymous connections.
    pub required: bool,
    /// Source of trusted CA certificates for verifying client certificates.
    pub ca_source: TlsClientAuthCaSource,
}

impl TlsClientAuthConfig {
    /// Parse client auth settings from a TLS configuration block.
    ///
    /// Recognized directives:
    /// - `client_auth true|false`: enables/disables mTLS (default: `false`).
    /// - `client_auth true|false`: enables/disables mTLS authenticated requirement
    ///   (default: `true`).
    /// - `client_auth_ca <path|system|webpki>`: CA certificate source:
    ///   - A file path: load a single CA cert
    ///   - `system`: native OS trust store
    ///   - `webpki`: Mozilla roots fallback
    ///
    /// If `client_auth_ca` is omitted, defaults to `webpki`.
    #[must_use]
    pub fn from_config(config: &ServerConfigurationBlock) -> Self {
        let enabled = config.get_flag("client_auth");
        let required = enabled
            && config
                .get_value("client_auth_required")
                .and_then(ferron_core::config::ServerConfigurationValue::as_boolean)
                .unwrap_or(true);

        let ca_source = match collect_first_string(config, "client_auth_ca").as_deref() {
            Some("system") => TlsClientAuthCaSource::SystemRoots,
            Some("webpki") | None => TlsClientAuthCaSource::WebPkiRoots,
            Some(path) => TlsClientAuthCaSource::SingleCaCert(path.to_string()),
        };

        Self {
            enabled,
            required,
            ca_source,
        }
    }
}

/// Complete TLS server configuration parsed from a TLS config block.
#[derive(Debug, Clone)]
pub struct TlsServerConfig {
    /// Path to the server certificate file.
    pub cert_path: Option<String>,
    /// Path to the server private key file.
    pub key_path: Option<String>,
    /// Crypto provider settings (cipher suites, curves, versions).
    pub crypto: TlsCryptoConfig,
    /// Client authentication (mTLS) settings.
    pub client_auth: TlsClientAuthConfig,
    /// OCSP stapling settings.
    pub ocsp: OcspConfig,
}

/// Configuration for OCSP stapling.
#[derive(Debug, Clone, Default)]
pub struct OcspConfig {
    /// Whether OCSP stapling is enabled (default: true).
    pub enabled: bool,
}

impl OcspConfig {
    /// Parse OCSP stapling configuration from a `ServerConfigurationBlock`.
    ///
    /// Looks for a nested `ocsp` block:
    /// ```text
    /// tls {
    ///     cert /path/cert.pem
    ///     key /path/key.pem
    ///     ocsp
    /// }
    /// ```
    ///
    /// Returns `OcspConfig` with `enabled: true` by default if no block is found.
    #[must_use]
    pub fn from_config(config: &ServerConfigurationBlock) -> Self {
        let Some(ocsp_directive) = config.directives.get("ocsp") else {
            return Self { enabled: true };
        };
        let Some(ocsp_entry) = ocsp_directive.first() else {
            return Self { enabled: true };
        };

        let enabled = ocsp_entry.get_flag();

        // Check if it's a nested block (has children)
        /*if let Some(ref ocsp_block) = ocsp_entry.children {
            let enabled = ocsp_block
                .get_value("enabled")
                .and_then(|v| v.as_boolean())
                .unwrap_or(true);
            Self { enabled }
        } else {
            Self { enabled }
        }*/
        Self { enabled }
    }
}

impl TlsServerConfig {
    /// Parse full TLS config from a TLS configuration block.
    #[must_use]
    pub fn from_config(config: &ServerConfigurationBlock) -> Self {
        let cert_path = collect_first_string(config, "cert");
        let key_path = collect_first_string(config, "key");

        let crypto = TlsCryptoConfig::from_config(config);
        let client_auth = TlsClientAuthConfig::from_config(config);
        let ocsp = OcspConfig::from_config(config);

        Self {
            cert_path,
            key_path,
            crypto,
            client_auth,
            ocsp,
        }
    }
}

/// Collect all string values for a multi-value directive (e.g. `cipher_suite`).
fn collect_multi_values(config: &ServerConfigurationBlock, name: &str) -> Vec<String> {
    config.directives.get(name).map_or_default(|entries| {
        entries
            .iter()
            .filter_map(|e| e.args.first())
            .filter_map(|v| {
                v.as_string_with_interpolations(&std::collections::HashMap::<String, String>::new())
            })
            .collect()
    })
}

/// Get the first string value for a directive.
fn collect_first_string(config: &ServerConfigurationBlock, name: &str) -> Option<String> {
    config.get_value(name).and_then(|v| {
        v.as_string_with_interpolations(&std::collections::HashMap::<String, String>::new())
    })
}

/// Build a `rustls::RootCertStore` from a [`TlsClientAuthCaSource`].
///
/// This is a helper used by the builder module and by any provider
/// that needs to construct a root store for client verification.
///
/// # Errors
///
/// Returns an error if the CA source cannot be loaded or holds an invalid
/// certificate.
pub fn build_root_cert_store(
    ca_source: &TlsClientAuthCaSource,
) -> Result<Arc<rustls::RootCertStore>, Box<dyn std::error::Error>> {
    let mut root_store = rustls::RootCertStore::empty();

    match ca_source {
        TlsClientAuthCaSource::SingleCaCert(path) => {
            let certs = load_ca_cert_file(path)?;
            for cert in certs {
                root_store.add(cert)?;
            }
        }
        TlsClientAuthCaSource::SystemRoots => {
            let native_certs = rustls_native_certs::load_native_certs();
            for err in native_certs.errors {
                ferron_core::log_warn!("Failed to load native root cert: {}", err);
            }
            let count = native_certs.certs.len();
            root_store.add_parsable_certificates(native_certs.certs);
            ferron_core::log_info!("Loaded {} native root certificates", count);
        }
        TlsClientAuthCaSource::WebPkiRoots => {
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            ferron_core::log_info!(
                "Loaded {} webpki root certificates",
                webpki_roots::TLS_SERVER_ROOTS.len()
            );
        }
    }

    Ok(Arc::new(root_store))
}

/// Load CA certificates from a PEM file.
fn load_ca_cert_file(
    path: &str,
) -> Result<Vec<rustls_pki_types::CertificateDer<'static>>, std::io::Error> {
    let mut file = std::fs::File::open(path)?;
    rustls_pki_types::CertificateDer::pem_reader_iter(&mut file)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| match e {
            rustls_pki_types::pem::Error::Io(err) => err,
            err @ (rustls_pki_types::pem::Error::MissingSectionEnd { .. }
            | rustls_pki_types::pem::Error::IllegalSectionStart { .. }
            | rustls_pki_types::pem::Error::Base64Decode(_)
            | rustls_pki_types::pem::Error::NoItemsFound
            | rustls_pki_types::pem::Error::SectionTooLarge
            | _) => std::io::Error::other(err),
        })
}

fn value_span(value: &ServerConfigurationValue) -> Option<ServerConfigurationSpan> {
    match value {
        ServerConfigurationValue::String(_, span)
        | ServerConfigurationValue::Number(_, span)
        | ServerConfigurationValue::Float(_, span)
        | ServerConfigurationValue::Boolean(_, span)
        | ServerConfigurationValue::InterpolatedString(_, span) => span.clone(),
    }
}

fn entry_span(entry: &ServerConfigurationDirectiveEntry) -> Option<ServerConfigurationSpan> {
    entry
        .span
        .clone()
        .or_else(|| entry.args.first().and_then(value_span))
}

fn directive_value<'a>(
    config: &'a ServerConfigurationBlock,
    name: &str,
) -> Option<(
    &'a ServerConfigurationValue,
    Option<ServerConfigurationSpan>,
)> {
    let entry = config.directives.get(name)?.last()?;
    let value = entry.get_value()?;
    Some((value, entry_span(entry)))
}

/// Reject TLS settings that would allow a key exchange without ML-KEM.
///
/// Ferron negotiates only TLS 1.3 with post-quantum key exchange groups, so
/// an `ecdh_curve`, `cipher_suite`, `min_version` or `max_version` value
/// outside that set is a configuration error rather than an ignored value.
///
/// # Errors
///
/// Returns an error naming the first value that is not allowed.
pub fn validate_tls_crypto(
    config: &ServerConfigurationBlock,
) -> Result<(), ferron_core::config::validator::ConfigurationValidationError> {
    let invalid = |message: String, entry: &ServerConfigurationDirectiveEntry| {
        ferron_core::config::validator::ConfigurationValidationError {
            inner: message.into(),
            span: entry_span(entry),
        }
    };
    let string_args = |name: &str| {
        config
            .directives
            .get(name)
            .into_iter()
            .flatten()
            .flat_map(|entry| {
                entry.args.iter().filter_map(move |value| {
                    value
                        .as_string_with_interpolations(
                            &std::collections::HashMap::<String, String>::new(),
                        )
                        .map(|text| (text, entry))
                })
            })
            .collect::<Vec<_>>()
    };

    for (curve, entry) in string_args("ecdh_curve") {
        if TlsKxGroup::try_parse(&curve).is_none() {
            return Err(invalid(
                format!(
                    "`ecdh_curve {curve}` is not allowed: Ferron uses post-quantum key exchange only. \
                     Use x25519mlkem768, secp256r1mlkem768, secp384r1mlkem1024, mlkem768 or mlkem1024"
                ),
                entry,
            ));
        }
    }
    for (suite, entry) in string_args("cipher_suite") {
        if TlsCipherSuite::try_parse(&suite).is_none() {
            return Err(invalid(
                format!(
                    "`cipher_suite {suite}` is not allowed: Ferron negotiates TLS 1.3 only. \
                     Use TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384 or TLS_CHACHA20_POLY1305_SHA256"
                ),
                entry,
            ));
        }
    }
    for name in ["min_version", "max_version"] {
        for (version, entry) in string_args(name) {
            if TlsVersion::try_parse(&version).is_none() {
                return Err(invalid(
                    format!(
                        "`{name} {version}` is not allowed: Ferron negotiates TLS 1.3 only, \
                         because post-quantum key exchange needs TLS 1.3"
                    ),
                    entry,
                ));
            }
        }
    }
    Ok(())
}

/// Where OCSP stapling was turned off; the span is `None` when the entry has no location.
struct OcspDisabledAt(Option<ServerConfigurationSpan>);

fn ocsp_disabled(config: &ServerConfigurationBlock) -> Option<OcspDisabledAt> {
    let entry = config.directives.get("ocsp")?.first()?;

    if entry
        .args
        .first()
        .and_then(ServerConfigurationValue::as_boolean)
        == Some(false)
    {
        return Some(OcspDisabledAt(entry_span(entry)));
    }

    let ocsp_block = entry.children.as_ref()?;
    let enabled_entry = ocsp_block.directives.get("enabled")?.first()?;
    if enabled_entry.get_flag() {
        None
    } else {
        Some(OcspDisabledAt(entry_span(enabled_entry)))
    }
}

fn ticket_keys_enabled(entry: &ServerConfigurationDirectiveEntry) -> bool {
    entry
        .args
        .first()
        .and_then(ServerConfigurationValue::as_boolean)
        .unwrap_or(true)
}

fn ticket_keys_auto_rotate(block: &ServerConfigurationBlock) -> bool {
    block
        .directives
        .get("auto_rotate")
        .and_then(|entries| entries.first())
        .is_some_and(ServerConfigurationDirectiveEntry::get_flag)
}

/// Emit best-practice diagnostics for common TLS misconfigurations.
///
/// Checks for:
/// - `client_auth` with public trust stores (should use private CA)
/// - `ocsp` disabled
/// - `ticket_keys` without `auto_rotate`
/// - `ticket_keys.max_keys` outside 2-5 range
/// - `ticket_keys.rotation_interval` longer than 24 hours
pub fn add_tls_common_best_practice_diagnostics(
    config: &ServerConfigurationBlock,
    validator_ctx: &mut ferron_core::config::validator::ConfigurationValidatorContext,
) {
    if config.get_flag("client_auth") {
        if let Some((ServerConfigurationValue::Boolean(false, _), span)) =
            directive_value(config, "client_auth_required")
        {
            validator_ctx.add_best_practice_violation(
                "`client_auth_required false` allows unauthenticated connections; if possible, prefer denying unauthenticated connections",
                span,
            );
        }
        match directive_value(config, "client_auth_ca") {
            Some((ServerConfigurationValue::String(source, _), span))
                if source == "system" || source == "webpki" =>
            {
                validator_ctx.add_best_practice_violation(
                    "`client_auth_ca` uses a public trust store; for mTLS, prefer a private CA bundle file that only trusts your client certificates",
                    span,
                );
            }
            None => {
                validator_ctx.add_best_practice_violation(
                    "`client_auth true` without `client_auth_ca` uses the default public webpki roots; prefer a private CA bundle file for mTLS",
                    config.span.clone(),
                );
            }
            Some(_) => {}
        }
    }

    if let Some(OcspDisabledAt(span)) = ocsp_disabled(config) {
        validator_ctx.add_best_practice_violation(
            "`ocsp` is disabled; keep OCSP stapling enabled for better TLS privacy, performance, and revocation behavior",
            span,
        );
    }

    if let Some(entry) = config
        .directives
        .get("ticket_keys")
        .and_then(|entries| entries.first())
        .filter(|entry| ticket_keys_enabled(entry))
    {
        if let Some(block) = entry.children.as_ref() {
            if !ticket_keys_auto_rotate(block) {
                validator_ctx.add_best_practice_violation(
                    "`ticket_keys` is configured without `auto_rotate`; enable automatic rotation for production session ticket keys",
                    entry_span(entry),
                );
            }

            if let Some((ServerConfigurationValue::Number(max_keys, _), span)) =
                directive_value(block, "max_keys")
            {
                if *max_keys < 2 || *max_keys > 5 {
                    validator_ctx.add_best_practice_violation(
                        "`ticket_keys.max_keys` should be between 2 and 5 so rotation keeps overlap without retaining too many old keys",
                        span,
                    );
                }
            }

            if ticket_keys_auto_rotate(block) {
                if let Some((value, span)) = directive_value(block, "rotation_interval") {
                    if value
                        .as_duration()
                        .is_some_and(|duration| duration > std::time::Duration::from_hours(24))
                    {
                        validator_ctx.add_best_practice_violation(
                            "`ticket_keys.rotation_interval` is longer than 24 hours; rotate session ticket keys every 12-24 hours in production",
                            span,
                        );
                    }
                }
            }
        }
    }
}

/// Validate common TLS configuration directives and emit best-practice diagnostics.
///
/// This macro validates the standard TLS directives (`cert`, `key`, `client_auth`,
/// `cipher_suite`, `ecdh_curve`, `min_version`, `max_version`, `ocsp`, `ticket_keys`)
/// and calls [`add_tls_common_best_practice_diagnostics`] for advisory checks.
///
/// # Usage
///
/// ```ignore
/// validate_tls_common!(config, validator_ctx);
/// ```
#[macro_export]
macro_rules! validate_tls_common {
    ($config:expr, $validator_ctx: expr) => {
       {
           use ferron_core::config::ServerConfigurationValue;
           use ferron_core::{validate_directive, validate_nested};

           {
           let used = &mut $validator_ctx.used_directives;

           // TLS certificate configuration
           validate_directive!($config, used, cert, optional args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});
           validate_directive!($config, used, key, optional args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});

           // mTLS configuration
           validate_directive!($config, used, client_auth, optional args(1) => [ServerConfigurationValue::Boolean(_, _)], {});
           validate_directive!($config, used, client_auth_required, optional args(1) => [ServerConfigurationValue::Boolean(_, _)], {});
           validate_directive!($config, used, client_auth_ca, optional args(*) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});

           // TLS protocol configuration
           validate_directive!($config, used, cipher_suite, optional args(*) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});
           validate_directive!($config, used, ecdh_curve, optional args(*) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});
           validate_directive!($config, used, min_version, optional args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});
           validate_directive!($config, used, max_version, optional args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});

           // OCSP stapling configuration
           validate_directive!($config, used, ocsp, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)], {
           /*let mut ocsp_used = std::collections::HashSet::new();
                validate_nested!(ocsp, used(ocsp_used), enabled, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)]);
                ferron_core::check_unused_subdirectives!(ocsp, ocsp_used, &mut $validator_ctx.diagnostics, $validator_ctx.scope.clone());*/
                let _ = ocsp;
           });

           // Session ticket keys configuration
           validate_directive!($config, used, ticket_keys, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)], {
                 let mut tk_used = std::collections::HashSet::new();
                 validate_nested!(ticket_keys, used(tk_used), file, args(1) => [ServerConfigurationValue::String(_, _) |
                     ServerConfigurationValue::InterpolatedString(_, _)]);
                 validate_nested!(ticket_keys, used(tk_used), auto_rotate, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)]);
                 validate_nested!(ticket_keys, used(tk_used), rotation_interval, args(1) => [ServerConfigurationValue::String(_, _) |
                     ServerConfigurationValue::InterpolatedString(_, _) |
                     ServerConfigurationValue::Number(_, _)]);
                 validate_nested!(ticket_keys, used(tk_used), max_keys, args(1) => [ServerConfigurationValue::Number(_, _)]);
                 ferron_core::check_unused_subdirectives!(ticket_keys, tk_used, &mut $validator_ctx.diagnostics, $validator_ctx.scope.clone());
           });
           }

           $crate::config::validate_tls_crypto($config)?;
           $crate::config::add_tls_common_best_practice_diagnostics($config, $validator_ctx);
       }
    };
}

#[cfg(test)]
mod crypto_validation_tests {
    use super::*;

    /// A block with one entry per `(directive, value)` pair.
    fn block(directives: &[(&str, &str)]) -> ServerConfigurationBlock {
        let mut map: std::collections::HashMap<String, Vec<ServerConfigurationDirectiveEntry>> =
            std::collections::HashMap::new();
        for (name, value) in directives {
            map.entry((*name).to_owned())
                .or_default()
                .push(ServerConfigurationDirectiveEntry {
                    args: vec![ServerConfigurationValue::String((*value).to_owned(), None)],
                    children: None,
                    span: None,
                });
        }
        ServerConfigurationBlock {
            directives: Arc::new(map.into_iter().collect()),
            matchers: rustc_hash::FxHashMap::default(),
            span: None,
        }
    }

    #[test]
    fn accepts_post_quantum_groups_tls13_suites_and_versions() {
        let config = block(&[
            ("ecdh_curve", "x25519mlkem768"),
            ("ecdh_curve", "secp256r1mlkem768"),
            ("ecdh_curve", "secp384r1mlkem1024"),
            ("ecdh_curve", "mlkem768"),
            ("ecdh_curve", "mlkem1024"),
            ("cipher_suite", "TLS_AES_256_GCM_SHA384"),
            ("min_version", "TLSv1.3"),
            ("max_version", "TLSv1.3"),
        ]);
        assert!(validate_tls_crypto(&config).is_ok());
        assert!(validate_tls_crypto(&block(&[])).is_ok());
    }

    #[test]
    fn rejects_classical_groups() {
        for curve in ["x25519", "secp256r1", "secp384r1", "no-such-curve"] {
            let err = validate_tls_crypto(&block(&[("ecdh_curve", curve)])).unwrap_err();
            assert!(err.to_string().contains("post-quantum"), "{curve}: {err}");
        }
    }

    #[test]
    fn rejects_tls12_cipher_suites_and_versions() {
        let suite = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256";
        assert!(validate_tls_crypto(&block(&[("cipher_suite", suite)])).is_err());
        assert!(validate_tls_crypto(&block(&[("min_version", "TLSv1.2")])).is_err());
        assert!(validate_tls_crypto(&block(&[("max_version", "TLSv1.2")])).is_err());
    }
}
