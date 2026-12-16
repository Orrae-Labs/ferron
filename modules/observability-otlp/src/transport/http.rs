use std::error::Error;
use std::marker::PhantomData;
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderValue, StatusCode};
use http_body_util::Full;
use prost::Message;

use super::client::{
    ExportFailure, ExportResponse, ExportResult, FailureReason, MAX_RESPONSE_SIZE,
    RequestCompression, RetryConfig, TransportFailure, retry_with_backoff,
};
use super::http_client::{ClientError, HyperOtelClient};
use super::json::request_to_json;
use super::signal::Signal;

const CONTENT_TYPE_PROTOBUF: &str = "application/x-protobuf";
const CONTENT_TYPE_JSON: &str = "application/json";

/// Wire encoding of OTLP/HTTP request and response bodies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HttpEncoding {
    /// Binary protobuf (`http/protobuf`).
    Protobuf,
    /// OTLP JSON, with hex-encoded trace and span IDs (`http/json`).
    Json,
}

impl HttpEncoding {
    #[inline]
    const fn content_type(self) -> &'static str {
        match self {
            Self::Protobuf => CONTENT_TYPE_PROTOBUF,
            Self::Json => CONTENT_TYPE_JSON,
        }
    }

    #[inline]
    fn encode<T>(self, request: &T) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>>
    where
        T: Message + serde::Serialize,
    {
        match self {
            Self::Protobuf => Ok(request.encode_to_vec()),
            Self::Json => Ok(serde_json::to_vec(&request_to_json(request)?)?),
        }
    }

    #[inline]
    fn decode<T>(self, body: &[u8]) -> Result<T, String>
    where
        T: Message + Default + serde::de::DeserializeOwned,
    {
        match self {
            Self::Protobuf => T::decode(body).map_err(|err| err.to_string()),
            Self::Json => serde_json::from_slice(body).map_err(|err| err.to_string()),
        }
    }
}

const USER_AGENT: &str = concat!("Ferron/", env!("CARGO_PKG_VERSION"));

/// Gzip-compress a fully buffered request body.
#[inline]
fn gzip_compress(body: &[u8]) -> std::io::Result<Bytes> {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::GzEncoder;

    // There could be `async-compression`, but the body is fully buffered,
    // and `async-compression` would be useful for streams, but redundant for buffered data,
    // so use `flate2` directly.
    let mut encoder = GzEncoder::new(Vec::with_capacity(body.len() / 2), Compression::default());
    // Writing into a `Vec` does not fail, so neither call returns an error
    // in practice.
    encoder.write_all(body)?;
    Ok(encoder.finish()?.into())
}

/// HTTP statuses that are retryable per the OTLP specification.
const RETRYABLE_STATUSES: [StatusCode; 4] = [
    StatusCode::TOO_MANY_REQUESTS,
    StatusCode::BAD_GATEWAY,
    StatusCode::SERVICE_UNAVAILABLE,
    StatusCode::GATEWAY_TIMEOUT,
];

/// HTTP transport for one OTLP signal: POSTs the encoded request to the
/// configured endpoint (which includes the `/v1/<signal>` path) with
/// `Content-Type: application/x-protobuf` or `application/json`.
pub(super) struct HttpSignal<S: Signal> {
    client: HyperOtelClient,
    endpoint: String,
    encoding: HttpEncoding,
    compression: RequestCompression,
    authorization: Option<HeaderValue>,
    signal: PhantomData<fn() -> S>,
}

impl<S: Signal> HttpSignal<S> {
    /// Build an HTTP transport for one signal.
    ///
    /// # Errors
    ///
    /// Returns an error when the TLS client configuration cannot be built or
    /// `authorization` is not a valid header value.
    #[inline]
    pub(super) fn new(
        endpoint: String,
        encoding: HttpEncoding,
        no_verify: bool,
        authorization: Option<&str>,
        compression: RequestCompression,
    ) -> Result<Self, Box<dyn Error + Send + Sync>> {
        Ok(Self {
            client: HyperOtelClient::new(no_verify)?,
            endpoint,
            encoding,
            compression,
            authorization: authorization.map(HeaderValue::from_str).transpose()?,
            signal: PhantomData,
        })
    }

    /// Encode and export a request with retry/backoff, decoding the response
    /// and surfacing `partial_success`.
    #[inline]
    pub(super) async fn export(&self, request: &S::Request, retry: &RetryConfig) -> ExportResult {
        let body = match self.encode(request) {
            Ok(body) => body,
            Err(error) => {
                return ExportResult::Failure(ExportFailure::Permanent(FailureReason::Encode {
                    detail: error.to_string(),
                }));
            }
        };
        retry_with_backoff(retry, || self.single_attempt(&body)).await
    }

    /// Encode the request body: OTLP JSON (pbjson + hex-ID handling) or
    /// binary protobuf, optionally gzip-compressed.
    #[inline]
    fn encode(&self, request: &S::Request) -> Result<Bytes, Box<dyn Error + Send + Sync>> {
        let body = self.encoding.encode(request)?;
        match self.compression {
            RequestCompression::Identity => Ok(body.into()),
            RequestCompression::Gzip => Ok(gzip_compress(&body)?),
        }
    }

    /// One POST attempt: encode-free, sends the pre-built body, classifies
    /// the response, and decodes the response body on HTTP 200.
    #[inline]
    async fn single_attempt(&self, body: &Bytes) -> ExportResult {
        let mut request = match hyper::Request::builder()
            .method(http::Method::POST)
            .uri(&self.endpoint)
            .header(http::header::CONTENT_TYPE, self.encoding.content_type())
            .header(http::header::ACCEPT, self.encoding.content_type())
            .header(http::header::USER_AGENT, USER_AGENT)
            .body(Full::new(body.clone()))
        {
            Ok(request) => request,
            Err(err) => {
                return ExportResult::Failure(ExportFailure::Permanent(
                    FailureReason::InvalidRequest {
                        detail: err.to_string(),
                    },
                ));
            }
        };
        match self.compression {
            RequestCompression::Identity => {}
            RequestCompression::Gzip => {
                request.headers_mut().insert(
                    http::header::CONTENT_ENCODING,
                    HeaderValue::from_static("gzip"),
                );
            }
        }
        if let Some(authorization) = &self.authorization {
            request
                .headers_mut()
                .insert(http::header::AUTHORIZATION, authorization.clone());
        }

        let response = match self.client.send(request, MAX_RESPONSE_SIZE).await {
            Ok(response) => response,
            Err(err) => {
                let transport = match err {
                    ClientError::TooLargeResponse => {
                        return ExportResult::Failure(ExportFailure::Permanent(
                            FailureReason::ResponseTooLarge,
                        ));
                    }
                    ClientError::Timeout => TransportFailure::Timeout,
                    // FIXME: a TLS certificate verification failure is a
                    // `Request` error and is retried like a refused connection.
                    ClientError::Request(error) => TransportFailure::Request {
                        detail: error.to_string(),
                    },
                    ClientError::Body(error) => TransportFailure::ResponseBody {
                        detail: error.to_string(),
                    },
                };
                return ExportResult::Failure(ExportFailure::Retryable {
                    retry_after: None,
                    reason: FailureReason::Transport(transport),
                });
            }
        };

        let status = response.status();
        if status == StatusCode::OK {
            return self.parse_success_response(&response);
        }

        let reason = FailureReason::HttpStatus {
            status,
            body_excerpt: String::from_utf8_lossy(response.body())
                .chars()
                .take(200)
                .collect(),
        };
        let failure = if RETRYABLE_STATUSES.contains(&status) {
            ExportFailure::Retryable {
                retry_after: parse_retry_after(response.headers()),
                reason,
            }
        } else {
            ExportFailure::Permanent(reason)
        };
        ExportResult::Failure(failure)
    }

    /// Decode the response body (protobuf or JSON) and report partial success.
    #[inline]
    fn parse_success_response(&self, response: &http::Response<Bytes>) -> ExportResult {
        let decoded: Result<S::Response, String> = self.encoding.decode(response.body());
        match decoded {
            Ok(parsed) => parsed.into_export_result(),
            Err(detail) => {
                ExportResult::Failure(ExportFailure::Permanent(FailureReason::ResponseDecode {
                    detail,
                }))
            }
        }
    }
}

/// Parse the `Retry-After` header as delta-seconds (the form used by OTLP
/// receivers).
#[inline]
fn parse_retry_after(headers: &http::HeaderMap) -> Option<Duration> {
    headers
        .get(http::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()
        .map(Duration::from_secs)
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use bytes::Bytes;
    use prost::Message;

    use crate::proto::opentelemetry::proto::collector::trace::v1::{
        ExportTracePartialSuccess, ExportTraceServiceRequest, ExportTraceServiceResponse,
    };
    use crate::proto::opentelemetry::proto::resource::v1::Resource;
    use crate::proto::opentelemetry::proto::trace::v1::{ResourceSpans, ScopeSpans, Span};

    use super::super::signal::TracesSignal;
    use super::*;

    type Handler = Arc<dyn Fn(http::Request<Bytes>) -> http::Response<Full<Bytes>> + Send + Sync>;

    /// A captured request: body bytes plus the content-type, content-encoding
    /// and authorization headers the transport sent.
    #[derive(Default)]
    struct CapturedRequest {
        body: Bytes,
        content_type: Option<String>,
        content_encoding: Option<String>,
        authorization: Option<String>,
    }

    #[inline]
    async fn spawn_http_server(handler: Handler) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let handler = handler.clone();
                let service = hyper::service::service_fn(
                    move |req: hyper::Request<hyper::body::Incoming>| {
                        let handler = handler.clone();
                        async move {
                            let (parts, body) = req.into_parts();
                            let bytes = http_body_util::BodyExt::collect(body)
                                .await
                                .map_err(|err| std::io::Error::other(err.to_string()))?
                                .to_bytes();
                            Ok::<_, std::io::Error>(handler(http::Request::from_parts(
                                parts, bytes,
                            )))
                        }
                    },
                );
                tokio::spawn(async move {
                    let _connection_result = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        addr
    }

    /// A small but realistic trace request.
    #[inline]
    fn sample_trace_request() -> ExportTraceServiceRequest {
        ExportTraceServiceRequest {
            resource_spans: vec![ResourceSpans {
                resource: Some(Resource {
                    attributes: vec![crate::proto::opentelemetry::proto::common::v1::KeyValue {
                        key: "service.name".to_string(),
                        value: Some(crate::proto::opentelemetry::proto::common::v1::AnyValue {
                            value: Some(
                                crate::proto::opentelemetry::proto::common::v1::any_value::Value::StringValue("test".to_string()),
                            ),
                        }),
                        ..Default::default()
                    }],
                    ..Default::default()
                }),
                scope_spans: vec![ScopeSpans {
                    spans: vec![Span {
                        name: "http GET /".to_string(),
                        trace_id: vec![0x5B, 0x8E],
                        span_id: vec![0xEE, 0xE1],
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            }],
        }
    }

    /// Small backoffs so the retry tests run fast.
    #[inline]
    fn test_retry() -> RetryConfig {
        RetryConfig {
            max_attempts: 3,
            initial_backoff: Duration::from_millis(10),
            max_backoff: Duration::from_millis(200),
        }
    }

    #[tokio::test]
    async fn http_protobuf_traces_roundtrip_with_content_type() {
        let (captured_tx, captured_rx) = std::sync::mpsc::channel::<CapturedRequest>();
        let handler = {
            let captured_tx = captured_tx.clone();
            move |req: http::Request<Bytes>| {
                captured_tx
                    .send(CapturedRequest {
                        content_type: req
                            .headers()
                            .get(http::header::CONTENT_TYPE)
                            .map(|v| v.to_str().unwrap().to_string()),
                        content_encoding: req
                            .headers()
                            .get(http::header::CONTENT_ENCODING)
                            .map(|v| v.to_str().unwrap().to_string()),
                        authorization: req
                            .headers()
                            .get(http::header::AUTHORIZATION)
                            .map(|v| v.to_str().unwrap().to_string()),
                        body: req.into_body(),
                    })
                    .unwrap();
                http::Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::new()))
                    .unwrap()
            }
        };
        let addr = spawn_http_server(Arc::new(handler)).await;
        let signal = HttpSignal::<TracesSignal>::new(
            format!("http://{addr}/v1/traces"),
            HttpEncoding::Protobuf,
            false,
            Some("Bearer token"),
            RequestCompression::Identity,
        )
        .unwrap();

        let request = sample_trace_request();
        let result = signal.export(&request, &test_retry()).await;

        assert_eq!(result, ExportResult::Success);
        let captured = captured_rx.try_recv().unwrap();
        assert_eq!(
            captured.content_type.as_deref(),
            Some(CONTENT_TYPE_PROTOBUF)
        );
        assert_eq!(captured.authorization.as_deref(), Some("Bearer token"));
        assert_eq!(captured.content_encoding, None, "no compression configured");
        let decoded = ExportTraceServiceRequest::decode(captured.body.as_ref()).unwrap();
        assert_eq!(decoded, request);
    }

    #[tokio::test]
    async fn http_gzip_compresses_body_and_sets_content_encoding() {
        use std::io::Read;

        let (captured_tx, captured_rx) = std::sync::mpsc::channel::<CapturedRequest>();
        let handler = {
            let captured_tx = captured_tx.clone();
            move |req: http::Request<Bytes>| {
                captured_tx
                    .send(CapturedRequest {
                        content_type: req
                            .headers()
                            .get(http::header::CONTENT_TYPE)
                            .map(|v| v.to_str().unwrap().to_string()),
                        content_encoding: req
                            .headers()
                            .get(http::header::CONTENT_ENCODING)
                            .map(|v| v.to_str().unwrap().to_string()),
                        authorization: None,
                        body: req.into_body(),
                    })
                    .unwrap();
                http::Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::new()))
                    .unwrap()
            }
        };
        let addr = spawn_http_server(Arc::new(handler)).await;
        let signal = HttpSignal::<TracesSignal>::new(
            format!("http://{addr}/v1/traces"),
            HttpEncoding::Protobuf,
            false,
            None,
            RequestCompression::Gzip,
        )
        .unwrap();

        let request = sample_trace_request();
        let result = signal.export(&request, &test_retry()).await;

        assert_eq!(result, ExportResult::Success);
        let captured = captured_rx.try_recv().unwrap();
        assert_eq!(captured.content_encoding.as_deref(), Some("gzip"));
        assert_eq!(&captured.body[..2], &[0x1F, 0x8B], "gzip magic bytes");
        let mut gzip_reader = flate2::read::GzDecoder::new(captured.body.as_ref());
        let mut decompressed = Vec::new();
        gzip_reader.read_to_end(&mut decompressed).unwrap();
        let decoded = ExportTraceServiceRequest::decode(decompressed.as_ref()).unwrap();
        assert_eq!(decoded, request);
    }

    #[tokio::test]
    async fn http_json_roundtrip_with_hex_ids_and_partial_success() {
        let (captured_tx, captured_rx) = std::sync::mpsc::channel::<CapturedRequest>();
        let handler = {
            let captured_tx = captured_tx.clone();
            move |req: http::Request<Bytes>| {
                captured_tx
                    .send(CapturedRequest {
                        content_type: req
                            .headers()
                            .get(http::header::CONTENT_TYPE)
                            .map(|v| v.to_str().unwrap().to_string()),
                        content_encoding: None,
                        authorization: None,
                        body: req.into_body(),
                    })
                    .unwrap();
                http::Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from_static(
                        br#"{"partialSuccess":{"rejectedSpans":2,"errorMessage":"nope"}}"#,
                    )))
                    .unwrap()
            }
        };
        let addr = spawn_http_server(Arc::new(handler)).await;
        let signal = HttpSignal::<TracesSignal>::new(
            format!("http://{addr}/v1/traces"),
            HttpEncoding::Json,
            false,
            None,
            RequestCompression::Identity,
        )
        .unwrap();

        let result = signal.export(&sample_trace_request(), &test_retry()).await;

        assert_eq!(
            result,
            ExportResult::PartialSuccess {
                rejected: 2,
                message: "nope".to_string()
            }
        );
        let captured = captured_rx.try_recv().unwrap();
        assert_eq!(captured.content_type.as_deref(), Some(CONTENT_TYPE_JSON));
        let json: serde_json::Value = serde_json::from_slice(&captured.body).unwrap();
        // OTLP JSON deviations: hex IDs and integer enums.
        assert_eq!(
            json["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["traceId"],
            "5B8E"
        );
        assert_eq!(
            json["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["spanId"],
            "EEE1"
        );
        assert_eq!(
            json["resourceSpans"][0]["resource"]["attributes"][0]["key"],
            "service.name"
        );
    }

    #[tokio::test]
    async fn http_json_invalid_enum_returns_encoding_failure() {
        let signal = HttpSignal::<TracesSignal>::new(
            "http://127.0.0.1:1/v1/traces".to_string(),
            HttpEncoding::Json,
            false,
            None,
            RequestCompression::Identity,
        )
        .unwrap();
        let mut request = sample_trace_request();
        request.resource_spans[0].scope_spans[0].spans[0].kind = 80;

        let result = signal.export(&request, &test_retry()).await;

        assert!(matches!(
            result,
            ExportResult::Failure(ExportFailure::Permanent(FailureReason::Encode { .. }))
        ));
    }

    #[tokio::test]
    async fn http_retries_retryable_status_then_succeeds() {
        let requests = Arc::new(AtomicUsize::new(0));
        let handler = {
            let requests = requests.clone();
            move |_req: http::Request<Bytes>| {
                let count = requests.fetch_add(1, Ordering::SeqCst);
                let status = if count < 2 {
                    StatusCode::SERVICE_UNAVAILABLE
                } else {
                    StatusCode::OK
                };
                http::Response::builder()
                    .status(status)
                    .body(Full::new(Bytes::new()))
                    .unwrap()
            }
        };
        let addr = spawn_http_server(Arc::new(handler)).await;
        let signal = HttpSignal::<TracesSignal>::new(
            format!("http://{addr}/v1/traces"),
            HttpEncoding::Protobuf,
            false,
            None,
            RequestCompression::Identity,
        )
        .unwrap();

        let result = signal.export(&sample_trace_request(), &test_retry()).await;

        assert_eq!(result, ExportResult::Success);
        assert_eq!(requests.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn http_retry_after_zero_retries_immediately() {
        let requests = Arc::new(AtomicUsize::new(0));
        let handler = {
            let requests = requests.clone();
            move |_req: http::Request<Bytes>| {
                let count = requests.fetch_add(1, Ordering::SeqCst);
                if count == 0 {
                    http::Response::builder()
                        .status(StatusCode::SERVICE_UNAVAILABLE)
                        .header(http::header::RETRY_AFTER, "0")
                        .body(Full::new(Bytes::new()))
                        .unwrap()
                } else {
                    http::Response::builder()
                        .status(StatusCode::OK)
                        .body(Full::new(Bytes::new()))
                        .unwrap()
                }
            }
        };
        let addr = spawn_http_server(Arc::new(handler)).await;
        let signal = HttpSignal::<TracesSignal>::new(
            format!("http://{addr}/v1/traces"),
            HttpEncoding::Protobuf,
            false,
            None,
            RequestCompression::Identity,
        )
        .unwrap();

        // The backoff alone would wait at least 15 s (30 s with jitter in
        // [0.5, 1.5)), so finishing within 5 s shows the zero hint replaced it.
        let slow_backoff = RetryConfig {
            max_attempts: 2,
            initial_backoff: Duration::from_secs(30),
            max_backoff: Duration::from_secs(30),
        };
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            signal.export(&sample_trace_request(), &slow_backoff),
        )
        .await
        .expect("a zero Retry-After must not delay the retry");

        assert_eq!(result, ExportResult::Success);
        assert_eq!(requests.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn parse_retry_after_reads_delta_seconds() {
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::RETRY_AFTER,
            http::HeaderValue::from_static("120"),
        );
        assert_eq!(parse_retry_after(&headers), Some(Duration::from_secs(120)));

        headers.insert(
            http::header::RETRY_AFTER,
            http::HeaderValue::from_static("not-a-number"),
        );
        assert_eq!(parse_retry_after(&headers), None);

        headers.remove(http::header::RETRY_AFTER);
        assert_eq!(parse_retry_after(&headers), None);
    }

    #[tokio::test]
    async fn http_non_retryable_status_is_not_retried() {
        let requests = Arc::new(AtomicUsize::new(0));
        let handler = {
            let requests = requests.clone();
            move |_req: http::Request<Bytes>| {
                requests.fetch_add(1, Ordering::SeqCst);
                http::Response::builder()
                    .status(StatusCode::BAD_REQUEST)
                    .body(Full::new(Bytes::from_static(b"bad request")))
                    .unwrap()
            }
        };
        let addr = spawn_http_server(Arc::new(handler)).await;
        let signal = HttpSignal::<TracesSignal>::new(
            format!("http://{addr}/v1/traces"),
            HttpEncoding::Protobuf,
            false,
            None,
            RequestCompression::Identity,
        )
        .unwrap();

        let result = signal.export(&sample_trace_request(), &test_retry()).await;

        assert!(
            matches!(
                &result,
                ExportResult::Failure(ExportFailure::Permanent(FailureReason::HttpStatus {
                    status: StatusCode::BAD_REQUEST,
                    ..
                }))
            ),
            "unexpected result: {result:?}"
        );
        assert_eq!(requests.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn http_response_larger_than_cap_is_dropped() {
        let handler = {
            move |_req: http::Request<Bytes>| {
                http::Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from(vec![0u8; MAX_RESPONSE_SIZE + 1])))
                    .unwrap()
            }
        };
        let addr = spawn_http_server(Arc::new(handler)).await;
        let signal = HttpSignal::<TracesSignal>::new(
            format!("http://{addr}/v1/traces"),
            HttpEncoding::Protobuf,
            false,
            None,
            RequestCompression::Identity,
        )
        .unwrap();

        let result = signal.export(&sample_trace_request(), &test_retry()).await;

        assert!(
            matches!(
                &result,
                ExportResult::Failure(ExportFailure::Permanent(FailureReason::ResponseTooLarge))
            ),
            "unexpected result: {result:?}"
        );
    }

    #[tokio::test]
    async fn http_protobuf_partial_success_is_reported_not_retried() {
        let requests = Arc::new(AtomicUsize::new(0));
        let handler = {
            let requests = requests.clone();
            move |_req: http::Request<Bytes>| {
                requests.fetch_add(1, Ordering::SeqCst);
                let response = ExportTraceServiceResponse {
                    partial_success: Some(ExportTracePartialSuccess {
                        rejected_spans: 3,
                        error_message: "too many spans".to_string(),
                    }),
                };
                http::Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from(response.encode_to_vec())))
                    .unwrap()
            }
        };
        let addr = spawn_http_server(Arc::new(handler)).await;
        let signal = HttpSignal::<TracesSignal>::new(
            format!("http://{addr}/v1/traces"),
            HttpEncoding::Protobuf,
            false,
            None,
            RequestCompression::Identity,
        )
        .unwrap();

        let result = signal.export(&sample_trace_request(), &test_retry()).await;

        assert_eq!(
            result,
            ExportResult::PartialSuccess {
                rejected: 3,
                message: "too many spans".to_string()
            }
        );
        assert_eq!(requests.load(Ordering::SeqCst), 1);
    }
}
