use std::error::Error;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::Response;
use http_body_util::Full;
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};

/// Build a `RootCertStore` with native system certificates, falling back to
/// embedded `webpki-roots` if native certs cannot be loaded.
#[inline]
fn build_root_cert_store() -> Result<rustls::RootCertStore, Box<dyn Error + Send + Sync>> {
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

/// Certificate verifier for `no_verify`: accepts every server certificate
/// and handshake signature.
#[derive(Debug)]
struct NoServerVerifier;

impl ServerCertVerifier for NoServerVerifier {
    #[inline]
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    #[inline]
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    #[inline]
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    #[inline]
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ED25519,
            rustls::SignatureScheme::RSA_PSS_SHA512,
            rustls::SignatureScheme::RSA_PSS_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA512,
            rustls::SignatureScheme::RSA_PKCS1_SHA384,
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
        ]
    }
}

/// HTTPS-or-HTTP connector (HTTP/1.1 and HTTP/2) shared by the HTTP and gRPC
/// transports. `no_verify` skips server certificate verification; otherwise
/// the native root store with `webpki-roots` fallback is used.
///
/// # Errors
///
/// Returns an error when the TLS protocol versions cannot be set up for the
/// crypto provider, or when no root certificates can be loaded.
#[inline]
fn build_https_connector(
    no_verify: bool,
) -> Result<HttpsConnector<HttpConnector>, Box<dyn Error + Send + Sync>> {
    let tls_config = if no_verify {
        ferron_tls::builder::client_config_builder()
            .map_err(|e| format!("Failed to build TLS config: {e}"))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoServerVerifier))
            .with_no_client_auth()
    } else {
        let root_store = build_root_cert_store()?;
        ferron_tls::builder::client_config_builder()
            .map_err(|e| format!("Failed to build TLS config: {e}"))?
            .with_root_certificates(root_store)
            .with_no_client_auth()
    };
    Ok(HttpsConnectorBuilder::new()
        .with_tls_config(tls_config)
        .https_or_http()
        .enable_http1()
        .enable_http2()
        .build())
}

/// Error produced by [`HyperOtelClient::send`].
#[derive(Debug)]
pub(super) enum ClientError {
    /// The response body exceeded the configured size cap.
    TooLargeResponse,
    /// No response arrived within the client timeout.
    Timeout,
    /// The request failed before a response arrived (connect, TLS, protocol).
    Request(hyper_util::client::legacy::Error),
    /// The response body could not be read.
    Body(Box<dyn Error + Send + Sync>),
}

impl std::fmt::Display for ClientError {
    #[inline]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLargeResponse => write!(f, "OTLP response body exceeds the size cap"),
            Self::Timeout => write!(f, "OTLP request timed out"),
            Self::Request(err) => write!(f, "{err}"),
            Self::Body(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for ClientError {
    #[inline]
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::TooLargeResponse | Self::Timeout => None,
            Self::Request(err) => err.source(),
            Self::Body(err) => err.source(),
        }
    }
}

/// Hyper-based HTTP client shared by all OTLP HTTP signal transports.
///
/// Uses hyper-util + hyper-rustls with the appropriate TLS config for OTLP
/// HTTP exporters: native certificate store with webpki-roots fallback.
#[derive(Clone, Debug)]
pub(super) struct HyperOtelClient {
    inner: Client<HttpsConnector<HttpConnector>, http_body_util::Full<hyper::body::Bytes>>,
    timeout: Duration,
}

impl HyperOtelClient {
    /// Build an HTTP client using hyper-util + hyper-rustls with the
    /// appropriate TLS config for OTLP HTTP exporters.
    ///
    /// # Errors
    ///
    /// Returns an error when the TLS protocol versions cannot be set up for
    /// the crypto provider, or when no root certificates can be loaded.
    #[inline]
    pub(super) fn new(no_verify: bool) -> Result<Self, Box<dyn Error + Send + Sync>> {
        let client = Client::builder(hyper_util::rt::TokioExecutor::new())
            .build(build_https_connector(no_verify)?);

        Ok(Self {
            inner: client,
            timeout: Duration::from_secs(10),
        })
    }

    /// Send a request and collect the full response body, capping the body
    /// size at `max_response_size` bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::TooLargeResponse`] when the body exceeds
    /// `max_response_size`, [`ClientError::Timeout`] when no response
    /// arrives in time, [`ClientError::Request`] when the request fails, and
    /// [`ClientError::Body`] when the body cannot be read.
    #[inline]
    pub(super) async fn send(
        &self,
        request: hyper::Request<Full<Bytes>>,
        max_response_size: usize,
    ) -> Result<Response<Bytes>, ClientError> {
        use tokio::time::timeout;

        let fut = self.inner.request(request);
        let resp = timeout(self.timeout, fut)
            .await
            .map_err(|_| ClientError::Timeout)?
            .map_err(ClientError::Request)?;

        let (parts, body) = resp.into_parts();
        let limited = http_body_util::Limited::new(body, max_response_size);
        let body_bytes: Bytes = http_body_util::BodyExt::collect(limited)
            .await
            .map_err(|err| {
                if err
                    .downcast_ref::<http_body_util::LengthLimitError>()
                    .is_some()
                {
                    ClientError::TooLargeResponse
                } else {
                    ClientError::Body(err)
                }
            })?
            .to_bytes();

        Ok(Response::from_parts(parts, body_bytes))
    }
}

/// Build a tonic Channel with matching TLS config for use with OTLP gRPC
/// exporters. Uses native certificate store with webpki-roots fallback.
///
/// # Errors
///
/// Returns an error when the TLS configuration cannot be built, no root
/// certificates can be loaded, or `endpoint` is not a valid URI.
#[inline]
pub(super) fn build_tonic_channel(
    endpoint: &str,
    no_verify: bool,
) -> Result<tonic::transport::Channel, Box<dyn std::error::Error + Send + Sync>> {
    use hyper::Uri;
    use tonic::transport::Endpoint;

    let https = build_https_connector(no_verify)?;
    let uri: Uri = endpoint.parse()?;
    Ok(Endpoint::from(uri).connect_with_connector_lazy(https))
}
