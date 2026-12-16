//! HTTP fetching, OCSP request building, and response decoding.

use std::time::{Duration, SystemTime};

use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper::body::Bytes;
use hyper_util::client::legacy::Client;
use rand::random_range;
use rasn::error::{DecodeError, EncodeError};
use rasn::prelude::*;
use rasn::types::{OctetString, Oid};
use rasn_ocsp::{
    BasicOcspResponse, CertId, OcspRequest, OcspResponse, OcspResponseStatus,
    Request as RasnOcspRequest, TbsRequest,
};
use rasn_pkix::AlgorithmIdentifier;
use rustls_pki_types::CertificateDer;

use crate::crypto::CertIdHash;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) type OcspHttpClient = Client<
    hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
    Full<Bytes>,
>;

/// Build an `HttpsConnector` with native certificate store and webpki-roots fallback.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn build_https_connector() -> Result<
    hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
    std::io::Error,
> {
    let mut root_store = rustls::RootCertStore::empty();

    // FIXME: when loading reports any error, the native certificates that did
    // load are discarded too, leaving only webpki-roots.
    let native_added = match rustls_native_certs::load_native_certs() {
        cert_result if !cert_result.errors.is_empty() => {
            ferron_core::log_warn!(
                "native root CA certificate loading errors: {:?}",
                cert_result.errors
            );
            0
        }
        cert_result if cert_result.certs.is_empty() => {
            ferron_core::log_warn!("no native root CA certificates found");
            0
        }
        cert_result => cert_result
            .certs
            .into_iter()
            .filter_map(|cert| {
                root_store
                    .add(cert)
                    .inspect_err(|err| {
                        ferron_core::log_warn!("native certificate parsing failed: {:?}", err);
                    })
                    .ok()
            })
            .count(),
    };

    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    if native_added == 0 {
        ferron_core::log_warn!("using webpki-roots as fallback (no native root CAs available)");
    }

    if root_store.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no root certificates available",
        ));
    }

    let tls_config = ferron_tls::builder::client_config_builder()
        .map_err(std::io::Error::other)?
        .with_root_certificates(root_store)
        .with_no_client_auth();

    Ok(hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls_config)
        .https_or_http()
        .enable_http1()
        .enable_http2()
        .build())
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum FetchOutcome {
    Stapled(StapledResponse),
    /// The chain has no issuer certificate or the leaf names no OCSP
    /// responder.
    NotApplicable,
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct StapledResponse {
    pub(crate) response_der: Vec<u8>,
    /// When to fetch a fresh response: ahead of the earliest `nextUpdate`, or
    /// 300 seconds from now when no single response carries one.
    pub(crate) refresh_at: SystemTime,
    pub(crate) cert_status: Option<rasn_ocsp::CertStatus>,
}

#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum FetchError {
    ParseLeaf(DecodeError),
    ParseIssuer(DecodeError),
    EncodeRequest(EncodeError),
    BuildRequest {
        url: String,
        source: hyper::http::Error,
    },
    Transport(hyper_util::client::legacy::Error),
    HttpStatus {
        status: hyper::StatusCode,
        url: String,
    },
    ReadBody(hyper::Error),
    DecodeResponse(DecodeError),
    ResponderStatus(OcspResponseStatus),
    NoResponseBytes,
    UnsupportedResponseType,
    DecodeBasicResponse(DecodeError),
    Verify(anyhow::Error),
}

impl FetchError {
    /// Whether the responder may have refused the SHA-1 `CertID`, so the fetch
    /// is worth repeating with a SHA-256 `CertID`.
    #[cfg(not(feature = "fips"))]
    const fn retry_with_sha256(&self) -> bool {
        match self {
            Self::HttpStatus { .. } | Self::DecodeResponse(_) | Self::ResponderStatus(_) => true,
            Self::ParseLeaf(_)
            | Self::ParseIssuer(_)
            | Self::EncodeRequest(_)
            | Self::BuildRequest { .. }
            | Self::Transport(_)
            | Self::ReadBody(_)
            | Self::NoResponseBytes
            | Self::UnsupportedResponseType
            | Self::DecodeBasicResponse(_)
            | Self::Verify(_) => false,
        }
    }
}

impl std::fmt::Display for FetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ParseLeaf(error) => write!(f, "Failed to parse leaf cert: {error}"),
            Self::ParseIssuer(error) => write!(f, "Failed to parse issuer cert: {error}"),
            Self::EncodeRequest(error) => write!(f, "{error}"),
            Self::BuildRequest { url, .. } => write!(f, "Failed to build OCSP request for {url}"),
            Self::Transport(error) => write!(f, "{error}"),
            Self::HttpStatus { status, url } => {
                write!(f, "OCSP request failed with status {status} for URL: {url}")
            }
            Self::ReadBody(error) => write!(f, "{error}"),
            Self::DecodeResponse(error) => write!(f, "Failed to decode OCSP response: {error}"),
            Self::ResponderStatus(status) => write!(
                f,
                "OCSP response status unsuccessful: {}",
                status.identifier()
            ),
            Self::NoResponseBytes => write!(f, "No response bytes in OCSP response"),
            Self::UnsupportedResponseType => write!(f, "Unsupported OCSP response type"),
            Self::DecodeBasicResponse(error) => {
                write!(f, "Failed to decode BasicOcspResponse: {error}")
            }
            Self::Verify(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for FetchError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ParseLeaf(error)
            | Self::ParseIssuer(error)
            | Self::DecodeResponse(error)
            | Self::DecodeBasicResponse(error) => error.source(),
            Self::EncodeRequest(error) => error.source(),
            Self::BuildRequest { source, .. } => Some(source),
            Self::Transport(error) => error.source(),
            Self::ReadBody(error) => error.source(),
            Self::Verify(error) => error.source(),
            Self::HttpStatus { .. }
            | Self::ResponderStatus(_)
            | Self::NoResponseBytes
            | Self::UnsupportedResponseType => None,
        }
    }
}

const ID_PKIX_OCSP_BASIC: &Oid = rasn::oid!("1.3.6.1.5.5.7.48.1.1");

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) async fn fetch_ocsp_response(
    client: &OcspHttpClient,
    chain: &[CertificateDer<'_>],
) -> Result<FetchOutcome, FetchError> {
    #[cfg(not(feature = "fips"))]
    {
        // RFC 5019 section 2.1.1 requires lightweight OCSP clients to use SHA-1
        // for the CertID hashes, so SHA-1 is tried first.
        match fetch_ocsp_response_inner(client, chain, CertIdHash::Sha1).await {
            Err(error) if error.retry_with_sha256() => {}
            response => return response,
        }
    }

    fetch_ocsp_response_inner(client, chain, CertIdHash::Sha256).await
}

async fn fetch_ocsp_response_inner(
    client: &OcspHttpClient,
    chain: &[CertificateDer<'_>],
    hash: CertIdHash,
) -> Result<FetchOutcome, FetchError> {
    let [leaf, issuer, ..] = chain else {
        return Ok(FetchOutcome::NotApplicable);
    };

    let leaf_cert =
        rasn::der::decode::<rasn_pkix::Certificate>(leaf).map_err(FetchError::ParseLeaf)?;
    let issuer_cert =
        rasn::der::decode::<rasn_pkix::Certificate>(issuer).map_err(FetchError::ParseIssuer)?;

    let Some(ocsp_url) = extract_ocsp_url(&leaf_cert) else {
        return Ok(FetchOutcome::NotApplicable);
    };

    let req_der =
        create_ocsp_request(&leaf_cert, &issuer_cert, hash).map_err(FetchError::EncodeRequest)?;

    let req = Request::builder()
        .method("POST")
        .uri(&ocsp_url)
        .header("Content-Type", "application/ocsp-request")
        .body(Full::new(Bytes::from(req_der)));
    let req = match req {
        Ok(req) => req,
        Err(source) => {
            return Err(FetchError::BuildRequest {
                url: ocsp_url,
                source,
            });
        }
    };

    let res = client.request(req).await.map_err(FetchError::Transport)?;
    if !res.status().is_success() {
        return Err(FetchError::HttpStatus {
            status: res.status(),
            url: ocsp_url,
        });
    }

    let body_bytes = res
        .collect()
        .await
        .map_err(FetchError::ReadBody)?
        .to_bytes();
    let response_der = body_bytes.to_vec();

    let response: OcspResponse =
        rasn::der::decode(&response_der).map_err(FetchError::DecodeResponse)?;

    if response.status != OcspResponseStatus::Successful {
        return Err(FetchError::ResponderStatus(response.status));
    }

    let response_bytes = response.bytes.ok_or(FetchError::NoResponseBytes)?;

    if response_bytes.r#type != ID_PKIX_OCSP_BASIC {
        return Err(FetchError::UnsupportedResponseType);
    }

    let basic_response: BasicOcspResponse =
        rasn::der::decode(&response_bytes.response).map_err(FetchError::DecodeBasicResponse)?;

    crate::verify::verify_ocsp_signature_with_certs_field(
        &response_bytes.response,
        &basic_response,
        &issuer_cert,
    )
    .map_err(FetchError::Verify)?;

    // Compute next_update across all single responses.
    let mut min_next_update: Option<SystemTime> = None;
    let mut cert_status = None;
    let now = SystemTime::now();
    for single_res in basic_response.tbs_response_data.responses {
        crate::verify::verify_single_res(&single_res, &leaf_cert, &issuer_cert, now)
            .map_err(FetchError::Verify)?;

        let Some(mut nu) = single_res.next_update.map(SystemTime::from) else {
            continue;
        };
        let this_update = SystemTime::from(single_res.this_update);
        let validity = nu.duration_since(this_update).unwrap_or_default();
        let margin = validity / 4 + Duration::from_secs(random_range(0..=300));
        // Refresh a bit before expiry to avoid serving a stale response.
        nu = nu.checked_sub(margin).unwrap_or(nu);
        min_next_update = Some(min_next_update.map_or(nu, |min| nu.min(min)));
        cert_status = Some(single_res.cert_status);
    }

    let refresh_at =
        min_next_update.unwrap_or_else(|| SystemTime::now() + Duration::from_secs(300));
    Ok(FetchOutcome::Stapled(StapledResponse {
        response_der,
        refresh_at,
        cert_status,
    }))
}

fn extract_ocsp_url(cert: &rasn_pkix::Certificate) -> Option<String> {
    let extensions = cert.tbs_certificate.extensions.as_ref()?;

    extensions.iter().find_map(|e| {
        if e.extn_id == rasn::oid!("1.3.6.1.5.5.7.1.1") {
            let Ok(aia_parsed) = rasn::der::decode::<rasn_pkix::AuthorityInfoAccessSyntax>(&e.extn_value) else {
                return None;
            };
            aia_parsed.iter().find(|aia| aia.access_method == rasn::types::Oid::ISO_IDENTIFIED_ORGANISATION_DOD_INTERNET_SECURITY_MECHANISMS_PKIX_AD_OCSP).and_then(|aia| {
                match &aia.access_location {
                    rasn_pkix::GeneralName::Uri(uri) => {
                        Some(uri.to_string())
                    },
                    rasn_pkix::GeneralName::OtherName(_)
                    | rasn_pkix::GeneralName::Rfc822Name(_)
                    | rasn_pkix::GeneralName::DnsName(_)
                    | rasn_pkix::GeneralName::X400Address(_)
                    | rasn_pkix::GeneralName::DirectoryName(_)
                    | rasn_pkix::GeneralName::EdiPartyName(_)
                    | rasn_pkix::GeneralName::IpAddress(_)
                    | rasn_pkix::GeneralName::RegisteredId(_) => None
                }
            })
        } else {
            None
        }
    })
}

fn create_ocsp_request(
    leaf: &rasn_pkix::Certificate,
    issuer: &rasn_pkix::Certificate,
    hash: CertIdHash,
) -> Result<Vec<u8>, EncodeError> {
    let issuer_name_hash = hash.digest(&rasn::der::encode(&issuer.tbs_certificate.subject)?);

    // Hash issuer public key value (excluding tag/length per RFC 6960)
    let pub_key_bytes = &issuer
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .as_raw_slice();
    let issuer_key_hash = hash.digest(pub_key_bytes);

    let serial_int = leaf.tbs_certificate.serial_number.clone();

    let cert_id = CertId {
        hash_algorithm: AlgorithmIdentifier {
            algorithm: hash.oid().to_owned(),
            parameters: None,
        },
        issuer_name_hash: OctetString::from(issuer_name_hash),
        issuer_key_hash: OctetString::from(issuer_key_hash),
        serial_number: serial_int,
    };

    let req = OcspRequest {
        tbs_request: TbsRequest {
            version: Integer::from(0), // v1
            requestor_name: None,
            request_list: vec![RasnOcspRequest {
                req_cert: cert_id,
                single_request_extensions: None,
            }],
            request_extensions: None,
        },
        optional_signature: None,
    };

    rasn::der::encode(&req)
}

#[cfg(test)]
#[cfg(not(feature = "fips"))]
mod tests {
    use rasn_ocsp::OcspResponseStatus;

    use super::FetchError;

    fn decode_error() -> rasn::error::DecodeError {
        rasn::der::decode::<rasn_ocsp::OcspResponse>(&[0xFF])
            .expect_err("a single 0xFF byte is not an OcspResponse")
    }

    // Requirement: a responder answering a SHA-1 CertID with an HTTP error,
    // an undecodable body or an unsuccessful OCSP status is asked again with
    // a SHA-256 CertID.
    #[test]
    fn responder_refusals_retry_with_sha256() {
        let refusals = [
            FetchError::HttpStatus {
                status: hyper::StatusCode::BAD_REQUEST,
                url: "http://ocsp.example".to_string(),
            },
            FetchError::DecodeResponse(decode_error()),
            FetchError::ResponderStatus(OcspResponseStatus::MalformedRequest),
        ];
        for error in refusals {
            assert!(error.retry_with_sha256(), "{error}");
        }
    }

    // Requirement: failures that do not depend on the CertID hash are not
    // retried with SHA-256.
    #[test]
    fn hash_independent_failures_do_not_retry() {
        let failures = [
            FetchError::ParseLeaf(decode_error()),
            FetchError::ParseIssuer(decode_error()),
            FetchError::NoResponseBytes,
            FetchError::UnsupportedResponseType,
            FetchError::DecodeBasicResponse(decode_error()),
            FetchError::Verify(anyhow::anyhow!("Signature verification failed")),
        ];
        for error in failures {
            assert!(!error.retry_with_sha256(), "{error}");
        }
    }
}
