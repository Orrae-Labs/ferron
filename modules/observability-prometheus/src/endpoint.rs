use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper::{Request, Response};
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::histogram::Histogram;
use subtle::ConstantTimeEq;
use tokio_util::sync::CancellationToken;

use crate::mutex::ListenerMutexGuard;

/// First wait after a failed `accept`; doubles on each further failure.
const ACCEPT_BACKOFF_MIN: Duration = Duration::from_millis(10);
/// Longest wait between `accept` attempts while they keep failing.
const ACCEPT_BACKOFF_MAX: Duration = Duration::from_secs(1);

#[derive(Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct EndpointState {
    pub(crate) registry: Arc<tokio::sync::RwLock<prometheus_client::registry::Registry>>,
    pub(crate) format: String,
    pub(crate) scrape_duration: Histogram,
    pub(crate) scrape_total: Counter,
    pub(crate) scrape_errors: Counter,
}

/// Build a response with a static plain body and no extra headers.
fn plain_response(status: http::StatusCode, body: &'static [u8]) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from_static(body)));
    *response.status_mut() = status;
    response
}

/// A middleware that enforces Bearer token authentication for the metrics endpoint.
fn reject_unauthorized(
    request: &Request<Incoming>,
    auth_token: Option<&str>,
) -> Option<Response<Full<Bytes>>> {
    let required_token = auth_token?;

    let auth_header = request
        .headers()
        .get(http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok());

    let token_matches = auth_header
        .and_then(|value| value.strip_prefix("Bearer "))
        .is_some_and(|token| token.as_bytes().ct_eq(required_token.as_bytes()).into());
    if token_matches {
        return None;
    }

    let mut response = plain_response(http::StatusCode::UNAUTHORIZED, b"Unauthorized");
    response.headers_mut().insert(
        http::header::WWW_AUTHENTICATE,
        http::HeaderValue::from_static("Bearer"),
    );
    Some(response)
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) async fn endpoint_listener_fn(
    listen: SocketAddr,
    auth_token: Option<Arc<str>>,
    module_cancel_token: CancellationToken,
    endpoint_state: EndpointState,
    listener_mutex: ListenerMutexGuard,
) -> Result<(), Box<dyn std::error::Error>> {
    let listener = tokio::net::TcpListener::bind(listen).await?;
    ferron_core::log_info!("Prometheus endpoint listening on {}", listen);
    let server = async {
        let mut accept_backoff = ACCEPT_BACKOFF_MIN;
        loop {
            let sock = match listener.accept().await {
                Ok((sock, _)) => {
                    accept_backoff = ACCEPT_BACKOFF_MIN;
                    sock
                }
                Err(err) => {
                    ferron_core::log_warn!(
                        "Prometheus endpoint failed to accept a connection: {err}"
                    );
                    // Errors such as EMFILE repeat until descriptors are freed,
                    // so wait instead of spinning on them.
                    tokio::time::sleep(accept_backoff).await;
                    accept_backoff = accept_backoff.saturating_mul(2).min(ACCEPT_BACKOFF_MAX);
                    continue;
                }
            };

            // Nagle only adds latency here; the connection works either way.
            let _nodelay_is_best_effort = sock.set_nodelay(true);

            let auth_token = auth_token.clone();
            let endpoint_state = endpoint_state.clone();

            tokio::spawn(async move {
                // A failed connection affects only that scraper, and the
                // endpoint's own counters already track scrape errors.
                let _connection_result = hyper::server::conn::http1::Builder::new()
                    .timer(hyper_util::rt::TokioTimer::default())
                    .serve_connection(
                        hyper_util::rt::TokioIo::new(sock),
                        service_fn(|request| {
                            request_fn(request, auth_token.clone(), endpoint_state.clone())
                        }),
                    )
                    .await;
            });
        }
    };

    tokio::select! {
        () = module_cancel_token.cancelled() => {
            ferron_core::log_info!("Prometheus endpoint shutting down (reload)");
        }
        _ = server => {}
    }

    drop(listener_mutex);

    Ok(())
}

async fn request_fn(
    request: Request<Incoming>,
    auth_token: Option<Arc<str>>,
    endpoint_state: EndpointState,
) -> Result<hyper::Response<Full<Bytes>>, Infallible> {
    if let Some(rejection) = reject_unauthorized(&request, auth_token.as_deref()) {
        return Ok(rejection);
    }

    if request.uri().path() == "/metrics" {
        return Ok(endpoint_fn(endpoint_state).await.unwrap_or_else(|_| {
            plain_response(
                http::StatusCode::INTERNAL_SERVER_ERROR,
                b"Internal server error",
            )
        }));
    }

    Ok(plain_response(http::StatusCode::NOT_FOUND, b"Not found"))
}

async fn endpoint_fn(
    EndpointState {
        registry,
        format,
        scrape_duration,
        scrape_total,
        scrape_errors,
    }: EndpointState,
) -> anyhow::Result<hyper::Response<Full<Bytes>>> {
    let start = std::time::Instant::now();
    scrape_total.inc();

    let result = endpoint_inner_fn(registry, format).await;

    let duration = start.elapsed().as_secs_f64();
    scrape_duration.observe(duration);

    if result.is_err() {
        scrape_errors.inc();
    }

    result
}

#[inline]
async fn endpoint_inner_fn(
    registry: Arc<tokio::sync::RwLock<prometheus_client::registry::Registry>>,
    format: String,
) -> anyhow::Result<hyper::Response<Full<Bytes>>> {
    if format.as_str() == "protobuf" {
        let buffer = prometheus_client::encoding::prometheus_protobuf::encode_to_vec(
            &*registry.read().await,
        )?;

        Ok(http::Response::builder()
                .status(http::StatusCode::OK)
                .header(
                    http::header::CONTENT_TYPE,
                    "application/vnd.google.protobuf; proto=io.prometheus.client.MetricFamily; encode=delimited",
                )
                .body(Full::new(Bytes::from_owner(buffer)))?)
    } else {
        let mut buffer = String::new();
        prometheus_client::encoding::text::encode(&mut buffer, &*registry.read().await)?;

        Ok(http::Response::builder()
            .status(http::StatusCode::OK)
            .header(
                http::header::CONTENT_TYPE,
                "application/openmetrics-text; version=1.0.0; charset=utf-8",
            )
            .body(Full::new(Bytes::from_owner(buffer)))?)
    }
}
