use std::collections::BTreeSet;
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::SystemTime;

use ferron_observability::CompositeEventSink;
use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, IsCa, KeyIdMethod, SanType};
use rustls::sign::CertifiedKey;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use time::{Duration, OffsetDateTime};

use crate::cache::LocalTlsCache;
use crate::mldsa::{CA_LEVEL, KeyLoadError, LEAF_LEVEL, MlDsaSigningKey, is_ml_dsa_leaf};
use ferron_core::config::ServerConfigurationHostFilters;

const RENEWAL_WINDOW: std::time::Duration = std::time::Duration::from_hours(24);
const CA_LIFETIME: Duration = Duration::days(3650);

/// Checks if a TLS certificate is still valid (not needing renewal).
///
/// # Errors
///
/// Returns an error when the certificate does not decode as X.509.
pub fn check_certificate_validity(
    certificate: &CertificateDer,
) -> Result<bool, rasn::error::DecodeError> {
    let x509_certificate = rasn::der::decode::<rasn_pkix::Certificate>(certificate)?;
    let validity = &x509_certificate.tbs_certificate.validity;
    let time_to_expiration_delta = match &validity.not_after {
        rasn_pkix::Time::Utc(t) => {
            t.signed_duration_since(chrono::DateTime::<chrono::Utc>::from(SystemTime::now()))
        }
        rasn_pkix::Time::General(t) => {
            t.signed_duration_since(chrono::DateTime::<chrono::Utc>::from(SystemTime::now()))
        }
    };
    if let Ok(time_to_expiration) = time_to_expiration_delta.to_std() {
        let valid_duration_delta = match (&validity.not_before, &validity.not_after) {
            (rasn_pkix::Time::Utc(b), rasn_pkix::Time::Utc(a)) => a.signed_duration_since(b),
            (rasn_pkix::Time::Utc(b), rasn_pkix::Time::General(a)) => a.signed_duration_since(b),
            (rasn_pkix::Time::General(b), rasn_pkix::Time::Utc(a)) => a.signed_duration_since(b),
            (rasn_pkix::Time::General(b), rasn_pkix::Time::General(a)) => {
                a.signed_duration_since(b)
            }
        };
        let time_before_expiration =
            valid_duration_delta
                .to_std()
                .map_or(RENEWAL_WINDOW, |valid_duration| {
                    std::time::Duration::from_secs(valid_duration.as_secs() / 2).min(RENEWAL_WINDOW)
                });
        if time_to_expiration >= time_before_expiration {
            return Ok(true);
        }
    }
    Ok(false)
}

fn emit_cert_metric(
    event_sink: Option<&Arc<CompositeEventSink>>,
    host: &str,
    certified_key: &CertifiedKey,
) {
    if let (Some(sink), Some(leaf)) = (event_sink, certified_key.cert.first()) {
        ferron_tls::observability::emit_certificate_not_after(sink, "local", host, leaf);
    }
}

/// Returns the cached leaf certificate for the host filters, or issues a new
/// one from the local CA (created on first use).
///
/// # Errors
///
/// Returns an error when the CA or the leaf certificate cannot be generated.
pub fn provision_local_cert(
    cache: &LocalTlsCache,
    filters: &ServerConfigurationHostFilters,
    event_sink: Option<&Arc<CompositeEventSink>>,
) -> Result<Arc<CertifiedKey>, ProvisionError> {
    let host = filters
        .host
        .clone()
        .or_else(|| filters.ip.map(|i| i.to_canonical().to_string()))
        .unwrap_or_default();

    let san_set = normalize_san_set(filters);
    let san_hash = compute_san_hash(&san_set);

    if let (Some(cert_pem), Some(key_pem)) = (
        cache.get_leaf_cert(&san_hash),
        cache.get_leaf_key(&san_hash),
    ) && let Ok(certified_key) = parse_certified_key(&cert_pem, &key_pem)
        && certified_key
            .cert
            .first()
            .is_some_and(|c| is_ml_dsa_leaf(c) && check_certificate_validity(c).unwrap_or(false))
    {
        emit_cert_metric(event_sink, &host, &certified_key);
        return Ok(Arc::new(certified_key));
    }

    let (ca_params, ca_key) = get_or_generate_ca(cache).map_err(ProvisionError::CaGeneration)?;
    ferron_core::log_info!(
        "Local CA certificate can be found in \"{}\". Import the CA certificate into your \
    system trust store to trust the generated certificates.",
        cache.ca_path().display()
    );

    generate_leaf_cert(
        cache, &ca_params, ca_key, san_set, &san_hash, event_sink, &host,
    )
    .map_err(ProvisionError::LeafGeneration)
}

fn generate_leaf_cert(
    cache: &LocalTlsCache,
    ca_params: &CertificateParams,
    ca_key: MlDsaSigningKey,
    san_set: BTreeSet<String>,
    san_hash: &str,
    event_sink: Option<&Arc<CompositeEventSink>>,
    host: &str,
) -> Result<Arc<CertifiedKey>, LeafGenerationError> {
    let mut leaf_cert_params = CertificateParams::default();
    leaf_cert_params.not_before = OffsetDateTime::now_utc().saturating_sub(Duration::days(1));
    leaf_cert_params.not_after = OffsetDateTime::now_utc().saturating_add(Duration::days(365));
    leaf_cert_params.distinguished_name = DistinguishedName::new();
    leaf_cert_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Ferron Local TLS");
    leaf_cert_params.subject_alt_names = Vec::new();
    for san in san_set {
        leaf_cert_params
            .subject_alt_names
            .push(if let Ok(ip) = san.parse::<IpAddr>() {
                SanType::IpAddress(ip)
            } else {
                SanType::DnsName(
                    san.as_str()
                        .try_into()
                        .map_err(|_| LeafGenerationError::InvalidSan { san })?,
                )
            });
    }
    leaf_cert_params.is_ca = IsCa::NoCa;

    let leaf_key_pair = LEAF_LEVEL
        .generate()
        .map_err(LeafGenerationError::KeyGeneration)?;
    let issuer = rcgen::Issuer::from_params(ca_params, ca_key);
    let leaf_cert = leaf_cert_params
        .signed_by(&leaf_key_pair, &issuer)
        .map_err(LeafGenerationError::Signing)?;
    let cert_pem = leaf_cert.pem();
    let key_pem = leaf_key_pair.serialize_pem();

    if let Err(e) = cache.save_leaf(san_hash, &cert_pem, &key_pem) {
        ferron_core::log_warn!(
            "Failed to save leaf certificate and key to cache \
            (they will be regenerated on restart): {e}"
        );
    }

    let certified_key =
        parse_certified_key(&cert_pem, &key_pem).map_err(LeafGenerationError::CertifiedKey)?;
    emit_cert_metric(event_sink, host, &certified_key);
    Ok(Arc::new(certified_key))
}

pub(crate) fn normalize_san_set(filters: &ServerConfigurationHostFilters) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    if let Some(ref host) = filters.host {
        set.insert(host.clone());
    }
    if let Some(ref ip) = filters.ip {
        set.insert(ip.to_string());
    }

    if set.contains("localhost") || set.contains("127.0.0.1") || set.contains("::1") {
        set.insert("localhost".to_string());
        set.insert("127.0.0.1".to_string());
        set.insert("::1".to_string());
    }

    set
}

pub(crate) fn compute_san_hash(set: &BTreeSet<String>) -> String {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    for san in set {
        san.hash(&mut hasher);
    }
    format!("{:x}", hasher.finish())
}

/// Leaves take their issuer name and authority key identifier from these, so
/// a CA loaded from the cache needs no validity period.
fn ca_params() -> CertificateParams {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Ferron Local Root CA");
    params.key_identifier_method = KeyIdMethod::Sha256;
    params
}

fn get_or_generate_ca(
    cache: &LocalTlsCache,
) -> Result<(CertificateParams, MlDsaSigningKey), CaGenerationError> {
    if let (Some(_cert_pem), Some(key_pem)) = (cache.get_ca_cert(), cache.get_ca_key()) {
        match MlDsaSigningKey::from_pem(&CA_LEVEL, &key_pem) {
            Ok(key) => return Ok((ca_params(), key)),
            Err(e) => ferron_core::log_warn!(
                "Replacing the cached local CA in \"{}\" with an ML-DSA CA ({e}). Remove the \
                old CA from your system trust store and import the new one.",
                cache.ca_path().display()
            ),
        }
    }

    let mut params = ca_params();
    params.not_before = OffsetDateTime::now_utc().saturating_sub(Duration::days(1));
    params.not_after = OffsetDateTime::now_utc().saturating_add(CA_LIFETIME);

    let key_pair = CA_LEVEL
        .generate()
        .map_err(CaGenerationError::KeyGeneration)?;
    let ca_cert = params
        .self_signed(&key_pair)
        .map_err(CaGenerationError::Signing)?;
    let cert_pem = ca_cert.pem();
    let key_pem = key_pair.serialize_pem();

    if let Err(e) = cache.save_ca(&cert_pem, &key_pem) {
        ferron_core::log_warn!(
            "Failed to save CA certificate and key to cache \
            (they will be regenerated on restart): {e}"
        );
    }

    let key = MlDsaSigningKey::from_pkcs8_der(&CA_LEVEL, key_pair.serialized_der())
        .map_err(CaGenerationError::KeyLoad)?;
    Ok((params, key))
}

fn parse_certified_key(cert_pem: &str, key_pem: &str) -> Result<CertifiedKey, CertifiedKeyError> {
    let cert_chain = CertificateDer::pem_reader_iter(&mut cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(CertifiedKeyError::Pem)?;
    let private_key =
        PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).map_err(CertifiedKeyError::Pem)?;

    let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&private_key)
        .map_err(CertifiedKeyError::SigningKey)?;
    Ok(CertifiedKey::new(cert_chain, signing_key))
}

/// Why [`provision_local_cert`] failed.
#[derive(Debug)]
pub enum ProvisionError {
    CaGeneration(CaGenerationError),
    LeafGeneration(LeafGenerationError),
}

impl std::fmt::Display for ProvisionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CaGeneration(e) => write!(f, "CA certificate generation failed: {e}"),
            Self::LeafGeneration(e) => write!(f, "Leaf certificate generation failed: {e}"),
        }
    }
}

// Every Display here already prints the wrapped error, so `source` skips that error and a chain
// reporter prints each message once.
impl std::error::Error for ProvisionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::CaGeneration(e) => e.source(),
            Self::LeafGeneration(e) => e.source(),
        }
    }
}

#[derive(Debug)]
pub enum CaGenerationError {
    KeyGeneration(rcgen::Error),
    Signing(rcgen::Error),
    KeyLoad(KeyLoadError),
}

impl std::fmt::Display for CaGenerationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::KeyGeneration(e) | Self::Signing(e) => e.fmt(f),
            Self::KeyLoad(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for CaGenerationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::KeyGeneration(e) | Self::Signing(e) => e.source(),
            Self::KeyLoad(e) => e.source(),
        }
    }
}

#[derive(Debug)]
pub enum LeafGenerationError {
    /// A SAN that is neither an IP address nor a valid IA5 DNS name.
    InvalidSan {
        san: String,
    },
    KeyGeneration(rcgen::Error),
    Signing(rcgen::Error),
    CertifiedKey(CertifiedKeyError),
}

impl std::fmt::Display for LeafGenerationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidSan { .. } => f.write_str("Invalid SAN entry"),
            Self::KeyGeneration(e) | Self::Signing(e) => e.fmt(f),
            Self::CertifiedKey(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for LeafGenerationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidSan { .. } => None,
            Self::KeyGeneration(e) | Self::Signing(e) => e.source(),
            Self::CertifiedKey(e) => e.source(),
        }
    }
}

#[derive(Debug)]
pub enum CertifiedKeyError {
    Pem(rustls_pki_types::pem::Error),
    SigningKey(rustls::Error),
}

impl std::fmt::Display for CertifiedKeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pem(e) => e.fmt(f),
            Self::SigningKey(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for CertifiedKeyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Pem(e) => e.source(),
            Self::SigningKey(e) => e.source(),
        }
    }
}
