//! Connection pool management logic.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use ferron_http::HttpContext;
use ferron_http::trace_context::current_event_trace_context;
use http_body_util::BodyExt;
use hyper::body::Body;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio_rustls::TlsConnector;
use zincio_hyper::ZincioIo;

use crate::ProxyMetrics;
use crate::config::ProxyConfig;
use crate::connections::{ConnectionManager, PooledConnection};
use crate::proxy::cached_tls_config;
use crate::proxy::connect::build_proxy_protocol_header;
use crate::send_net_io::SendTcpStreamPoll;
#[cfg(unix)]
use crate::send_net_io::SendUnixStreamPoll;
use crate::send_request::{
    BodyTrackingState, ContentLengthTrackingBody, SendRequestWrapper, TrackedBody,
    TruncatedTracker, http1_handshake, http2_handshake,
};
use crate::types::error::ProxyError;
use crate::types::upstream::ResolvedUpstream;

use super::ext_connect::{ExtendedConnectRequestBody, handle_extended_connect};

/// The backend a pooled send targets, and how to reach it.
pub(super) struct PoolTarget<'a> {
    /// Reverse proxy configuration of the request.
    pub config: &'a ProxyConfig,
    /// Connection pool manager.
    pub cm: &'a ConnectionManager,
    /// The selected backend.
    pub upstream: Arc<ResolvedUpstream>,
    /// URL of the request on the backend.
    pub proxy_url: &'a http::Uri,
    /// Client IP for the PROXY protocol header, if one is sent.
    pub client_ip: Option<IpAddr>,
    /// Per-upstream connection limit, if any.
    pub local_limit: Option<usize>,
    /// Idle timeout of pooled connections to this backend.
    pub idle_timeout: Duration,
    /// Whether the backend is reached over TLS.
    pub is_https: bool,
}

impl PoolTarget<'_> {
    /// Whether the backend is reached over a Unix socket.
    fn is_unix(&self) -> bool {
        self.upstream.proxy_unix.is_some()
    }
}

/// Pulls a pool item for the target, recording pool wait metrics.
async fn pull_item(target: &PoolTarget<'_>, metrics: &mut ProxyMetrics) -> PooledConnection {
    let mut pull_start = None;
    let item_fut = async {
        if let Some(limit) = target.local_limit {
            target
                .cm
                .pull_with_local_limit(
                    target.upstream.clone(),
                    target.client_ip,
                    Some(limit),
                    target.idle_timeout,
                )
                .await
        } else {
            target
                .cm
                .pull(
                    target.upstream.clone(),
                    target.client_ip,
                    target.idle_timeout,
                )
                .await
        }
    };
    let pull_start_set_fut = async {
        if pull_start.is_none() {
            pull_start = Some(std::time::Instant::now());
        }
        std::future::pending().await
    };
    let item = tokio::select! {
        biased;
        item = item_fut => item,
        item_mock = pull_start_set_fut => item_mock,
    };

    // Track pool wait metrics
    if let Some(pull_duration) = pull_start.map(|d| d.elapsed().as_secs_f64()) {
        metrics.pool_waits += 1;
        metrics.pool_wait_time_secs += pull_duration;
    }
    item
}

/// Try to send a request using the connection pool.
///
/// Steps:
/// 1. Obtains an item from the connection pool.
/// 2. Waits either for the connection from the item to be ready,
///    or for a new connection to be established (raced).
///    If the item doesn't contain a connection, step 2 also involves
///    waiting until an item with an existing connection is returned.
/// 3. Uses that connection to send the request.
///
/// # Errors
///
/// Returns an error when a new connection cannot be established (connect,
/// PROXY header, TLS or HTTP handshake failure, or connection timeout), or
/// when sending the request or handling an upgrade fails.
#[inline]
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
pub(super) async fn try_send_with_pool(
    ctx: &mut HttpContext,
    target: &PoolTarget<'_>,
    tracked_connection: Option<Arc<()>>,
    metrics: &mut ProxyMetrics,
) -> Result<ferron_http::HttpResponse, ProxyError> {
    let mut item = pull_item(target, metrics).await;

    let (is_ready, should_keep) = item.inner_mut().as_mut().map_or((false, false), |wrapper| {
        wrapper.check_ready(Some(target.idle_timeout))
    });

    // A pending (alive but not ready) connection is waited for instead of
    // establishing a new one in the meantime, to prevent handle exhaustion.
    let reuse = is_ready
        || (item.inner().is_some()
            && should_keep
            && wait_for_ready(&mut item, target.idle_timeout).await);
    if reuse && let Some(wrapper) = item.inner_mut().take() {
        metrics.connection_reused = true;
        metrics.pool_hit = true;
        return send_via_wrapper(
            ctx,
            target,
            wrapper,
            item,
            tracked_connection,
            true,
            metrics,
        )
        .await;
    }
    // Pooled connection became dead / idle-expired, or the item has no
    // connection (empty slot): fall back to a new connection.

    // Clear dead wrapper if any and race waiting for a returned pooled connection
    // against establishing a new connection.
    if item.inner().is_some() {
        *item.inner_mut() = None;
    }

    tokio::select! {
        biased;

        (pooled_item, wrapper) = wait_for_returned(target) => {
            // Use the returned pooled connection
            drop(item);
            metrics.connection_reused = true;
            metrics.pool_hit = true;
            send_via_wrapper(ctx, target, wrapper, pooled_item, tracked_connection, true, metrics)
                .await
        },
        res = establish_wrapper(ctx, target, metrics) => {
            // If the new connection failed, don't wait for a returned pooled
            // connection, so as not to time out.
            let wrapper = res?;
            metrics.pool_miss = true;
            send_via_wrapper(
                ctx,
                target,
                wrapper,
                item,
                tracked_connection,
                target.config.keepalive,
                metrics,
            )
            .await
        }
    }
}

/// Wait for the pending connection to become ready.
///
/// Bounded by `idle_timeout`: a connection whose previous body never drains
/// must not hold its pool slot (and the downstream active-request slot)
/// until pipeline timeout. On timeout the caller falls back to establishing
/// a fresh connection. Dropping the surrounding stage future (pipeline
/// timeout) drops the owned `PooledConnection`, releasing the slot via its
/// `Drop` impl, so no slot leaks on cancellation either.
#[inline]
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn wait_for_ready(pending_item: &mut PooledConnection, idle_timeout: Duration) -> bool {
    if let Some(wrapper) = pending_item.inner_mut() {
        // `wait_ready` only enforces idle expiry after readiness, so bound
        // the pend itself.
        return zincio::time::timeout(idle_timeout, wrapper.wait_ready(Some(idle_timeout)))
            .await
            .unwrap_or_default();
    }

    false
}

/// Wait until a pooled item with an existing connection is returned.
///
/// This is used when the initially pulled item contained no connection.
/// The function loops, pulling from the pool and waiting for a returned
/// connection to appear. It is raced against establishing a new connection,
/// so it is cancelled as soon as the new connection wins.
#[inline]
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn wait_for_returned(target: &PoolTarget<'_>) -> (PooledConnection, SendRequestWrapper) {
    let idle_timeout = target.idle_timeout;
    loop {
        // Pull from the pool (waits if at capacity, otherwise returns immediately)
        let mut next_item = if let Some(limit) = target.local_limit {
            target
                .cm
                .pull_existing_with_local_limit(
                    target.upstream.clone(),
                    target.client_ip,
                    Some(limit),
                    idle_timeout,
                )
                .await
        } else {
            target
                .cm
                .pull_existing(target.upstream.clone(), target.client_ip, idle_timeout)
                .await
        };

        let Some(wrapper) = next_item.inner_mut() else {
            // No idle connection available; drop the empty slot
            // The wait happens in .pull_existing*()
            drop(next_item);
            continue;
        };
        let (is_ready, should_keep) = wrapper.check_ready(Some(idle_timeout));
        // Bound like `wait_for_ready`: never hold the pull loop past
        // `idle_timeout` for one busy connection. This loop is additionally
        // raced against establishing a new connection by the caller, so a
        // timeout here just moves to the next candidate instead of stalling
        // the request.
        let ready = is_ready
            || (should_keep
                && zincio::time::timeout(idle_timeout, wrapper.wait_ready(Some(idle_timeout)))
                    .await
                    .unwrap_or_default());
        if ready && let Some(wrapper) = next_item.inner_mut().take() {
            return (next_item, wrapper);
        }
        // Dead or not ready after wait, discard and continue
        drop(next_item.take());
    }
}

/// Classify a connect failure into a proxy error. `scheme` is used only in
/// the error message prefix.
#[inline]
fn classify_connect_error(kind: std::io::ErrorKind, scheme: &str, error: &str) -> ProxyError {
    match kind {
        std::io::ErrorKind::TimedOut => {
            ProxyError::Timeout(format!("{scheme} connect failed: {error}"))
        }
        std::io::ErrorKind::ConnectionAborted
        | std::io::ErrorKind::NotFound
        | std::io::ErrorKind::HostUnreachable => {
            ProxyError::ConnectFailedUnavailable(format!("{scheme} connect failed: {error}"))
        }
        std::io::ErrorKind::PermissionDenied
        | std::io::ErrorKind::ConnectionRefused
        | std::io::ErrorKind::ConnectionReset
        | std::io::ErrorKind::AddrInUse
        | std::io::ErrorKind::AddrNotAvailable
        | std::io::ErrorKind::BrokenPipe
        | std::io::ErrorKind::WouldBlock
        | std::io::ErrorKind::InvalidInput
        | std::io::ErrorKind::InvalidData
        | std::io::ErrorKind::WriteZero
        | std::io::ErrorKind::Interrupted
        | std::io::ErrorKind::Unsupported
        | std::io::ErrorKind::UnexpectedEof
        | std::io::ErrorKind::OutOfMemory
        | std::io::ErrorKind::Other
        | _ => ProxyError::ConnectFailed(format!("{scheme} connect failed: {error}")),
    }
}

/// TCP connect adapter: establish a TCP stream to the upstream address and
/// classify the failure.
#[inline]
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn connect_tcp(
    addr: &str,
    ctx: &HttpContext,
) -> Result<zincio::net::PollTcpStream, ProxyError> {
    let tcp = match zincio::net::PollTcpStream::connect(addr)
        .await
        .map_err(|e| {
            ctx.events.emit(ferron_observability::Event::Log(
                ferron_observability::LogEvent {
                    level: ferron_observability::LogLevel::Warn,
                    message: format!("Reverse proxy: TCP connect to {addr} failed: {e}"),
                    summary: "Reverse proxy: TCP connect to backend failed".into(),
                    target: "ferron-http-proxy",
                    attributes: vec![(
                        "upstream.address",
                        ferron_observability::LogAttributeValue::String(addr.to_string()),
                    )],
                    trace_context: current_event_trace_context(ctx),
                },
            ));
            e
        }) {
        Ok(s) => s,
        Err(e) => return Err(classify_connect_error(e.kind(), "TCP", &e.to_string())),
    };
    Ok(tcp)
}

/// Unix connect adapter: establish a Unix stream and classify the failure.
#[cfg(unix)]
#[inline]
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn connect_unix(path: &str) -> Result<zincio::net::PollUnixStream, ProxyError> {
    zincio::net::PollUnixStream::connect(path)
        .await
        .map_err(|e| classify_connect_error(e.kind(), "Unix", &e.to_string()))
}

/// Shared PROXY-header / TLS / HTTP dispatch sequence for both TCP and Unix
/// upstream connections. The stream and drop-guard types are erased into the
/// generic parameters `S` and `G`.
#[inline]
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn dispatch_handshake<S, G>(
    ctx: &HttpContext,
    target: &PoolTarget<'_>,
    label: &str,
    metrics: &mut ProxyMetrics,
    mut stream: S,
    drop_guard: G,
) -> Result<SendRequestWrapper, ProxyError>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    G: 'static,
{
    let config = target.config;
    if let Some(proxy_header_version) = config.proxy_header {
        // The PROXY protocol header requires both local and remote
        // addresses; skip it when either is unknown (Unix socket listeners).
        if let (Some(cip), Some(local_addr), Some(remote_addr)) =
            (target.client_ip, ctx.local_address, ctx.remote_address)
        {
            let header_bytes = build_proxy_protocol_header(
                proxy_header_version,
                cip,
                local_addr.ip(),
                remote_addr.port(),
                local_addr.port(),
            )?;
            stream.write_all(&header_bytes).await.map_err(|e| {
                ProxyError::ProxyProtocolWriteFailed(format!("PROXY header write failed: {e}"))
            })?;
        }
    }

    if target.is_https {
        let connector = TlsConnector::from(cached_tls_config(
            config.http2,
            config.http2_only,
            config.no_verification,
            target.upstream.mtls.clone(),
            config.ca_bundle.clone(),
        ));
        // Always use the original hostname for TLS SNI, not a pre-resolved IP.
        let host = target.proxy_url.host().ok_or("upstream URL has no host")?;
        let domain = ServerName::try_from(host.to_string())
            .map_err(|e| format!("Invalid server name: {e}"))?;
        let tls_start = std::time::Instant::now();
        let tls_stream = match connector.connect(domain, stream).await {
            Ok(s) => {
                metrics.tls_handshake_time_secs += tls_start.elapsed().as_secs_f64();
                s
            }
            Err(e) => {
                metrics.tls_handshake_failures += 1;
                ctx.events.emit(ferron_observability::Event::Log(
                    ferron_observability::LogEvent {
                        level: ferron_observability::LogLevel::Warn,
                        message: format!("Reverse proxy: TLS handshake with {label} failed: {e}"),
                        summary: "Reverse proxy: TLS handshake with backend failed".into(),
                        target: "ferron-http-proxy",
                        attributes: vec![
                            (
                                "upstream.address",
                                ferron_observability::LogAttributeValue::String(label.to_string()),
                            ),
                            (
                                "error.message",
                                ferron_observability::LogAttributeValue::String(e.to_string()),
                            ),
                        ],
                        trace_context: current_event_trace_context(ctx),
                    },
                ));
                return Err(ProxyError::TlsHandshakeFailed(format!(
                    "TLS handshake failed: {e}"
                )));
            }
        };

        let negotiated_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2");
        let use_http2 = (config.http2 && negotiated_h2) || config.http2_only;

        if use_http2 {
            http2_handshake(tls_stream, drop_guard).await
        } else {
            http1_handshake(tls_stream, drop_guard).await
        }
    } else if config.http2_only || config.http2 {
        http2_handshake(stream, drop_guard).await
    } else {
        http1_handshake(stream, drop_guard).await
    }
}

/// Establish a new upstream connection (TCP or Unix) and perform TLS/HTTP handshakes.
///
/// This helper contains the connection establishment part of the former
/// without the final `send_via_wrapper` call so that the caller can race it
/// against waiting for a pooled connection.
#[inline]
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn establish_wrapper(
    ctx: &HttpContext,
    target: &PoolTarget<'_>,
    metrics: &mut ProxyMetrics,
) -> Result<SendRequestWrapper, ProxyError> {
    let connect_start = std::time::Instant::now();
    let upstream = &target.upstream;

    let wrapper_fut = async {
        #[cfg(unix)]
        if let Some(unix_path) = upstream.proxy_unix.as_ref() {
            let unix = connect_unix(unix_path).await?;
            let mut stream = SendUnixStreamPoll::new(unix);
            #[expect(
                unsafe_code,
                reason = "the drop guard API is unsafe; this is its one call for this fresh stream"
            )]
            // SAFETY: `stream` is new, so this is its only drop guard. The
            // guard moves into the connection task, which zincio runs on
            // this thread, and the guard type is `!Send`.
            let drop_guard = unsafe { stream.get_drop_guard() };
            return dispatch_handshake(ctx, target, unix_path, metrics, stream, drop_guard).await;
        }

        let addr = if let Some(ct) = &upstream.connect_to {
            ct.to_string()
        } else {
            let host = target.proxy_url.host().ok_or("upstream URL has no host")?;
            let port =
                target
                    .proxy_url
                    .port_u16()
                    .unwrap_or(if target.is_https { 443 } else { 80 });
            format!("{host}:{port}")
        };

        let tcp = connect_tcp(&addr, ctx).await?;
        let mut stream = SendTcpStreamPoll::new(tcp);
        #[expect(
            unsafe_code,
            reason = "the drop guard API is unsafe; this is its one call for this fresh stream"
        )]
        // SAFETY: `stream` is new, so this is its only drop guard. The guard
        // moves into the connection task, which zincio runs on this thread,
        // and the guard type is `!Send`.
        let drop_guard = unsafe { stream.get_drop_guard() };
        dispatch_handshake(ctx, target, &addr, metrics, stream, drop_guard).await
    };
    let wrapper_result = if let Some(t) = upstream.connection_timeout {
        zincio::time::timeout(t, wrapper_fut).await
    } else {
        Ok(wrapper_fut.await)
    };

    metrics.connect_time_secs += connect_start.elapsed().as_secs_f64();

    match wrapper_result {
        Ok(Ok(w)) => Ok(w),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(ProxyError::Timeout(
            "configured connection timeout elapsed".into(),
        )),
    }
}

/// Clones the request head when the method is idempotent, so a failed send
/// can put the request back for a retry. Returns `None` otherwise.
fn clone_idempotent_parts(ctx: &mut HttpContext) -> Option<http::request::Parts> {
    let req = ctx.req.take()?;
    if req.method().is_idempotent() {
        let (oparts, body) = req.into_parts();
        let parts = oparts.clone();
        ctx.req.replace(http::Request::from_parts(oparts, body));
        Some(parts)
    } else {
        ctx.req.replace(req);
        None
    }
}

/// Builds the client response for an ordinary (not upgraded) backend
/// response: hands the connection back to the pool when the body ends,
/// tracks truncation, and applies `intercept_errors`.
fn build_tracked_response(
    ctx: &HttpContext,
    target: &PoolTarget<'_>,
    wrapper: SendRequestWrapper,
    item: PooledConnection,
    response: (http::response::Parts, hyper::body::Incoming),
    tracked_connection: Option<Arc<()>>,
    enable_keepalive: bool,
) -> ferron_http::HttpResponse {
    let (mut parts, body) = response;
    let status = parts.status;
    let is_unix = target.is_unix();

    // For keepalive, we extract the wrapper and create a PoolReturnInfo.
    // This prevents the PoolItem's Drop from running, and instead we manually
    // return the connection via PoolReturnInfo when TrackedBody is dropped.

    let backend_url = item.key().map_or_default(|k| k.0.proxy_to.clone());

    let (pool_return_info, return_later) = if enable_keepalive && !wrapper.is_closed() {
        // If HTTP/1.x is returned early, this might cause stall in the connection pool...
        let return_later = !wrapper.multiplexable();
        (
            Some(crate::send_request::PoolReturnInfo::from_item(
                item, wrapper, is_unix,
            )),
            return_later,
        )
    } else {
        // Item will be dropped here, returning connection to pool via its Drop impl
        // (wrapper is consumed by the response and not returned to pool)
        drop(item);
        (None, false)
    };

    if target.config.intercept_errors && status.as_u16() >= 400 {
        if return_later && pool_return_info.is_some() && !body.is_end_stream() {
            // If there's a body and an HTTP/1.x connection would be returned,
            // drain the response body.
            //
            // This is needed because HTTP/1.x does not support multiplexing.
            zincio::spawn(async move {
                let _pool_return_info = pool_return_info;
                let mut body = body;
                while body.frame().await.is_some_and(|f| f.is_ok()) {
                    // Just discard the body...
                }
            });
        }
        return ferron_http::HttpResponse::BuiltinError(status.as_u16(), None);
    }

    let expected_length = parts
        .headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok());

    let tracking_state = BodyTrackingState::new(expected_length);

    // Wrap body in ContentLengthTrackingBody for byte-level tracking
    let tracking_body = ContentLengthTrackingBody::new(body, tracking_state.clone());

    let truncated_tracker = TruncatedTracker::new(
        tracking_state,
        backend_url,
        ctx.events.clone(),
        ferron_http::trace_context::current_event_trace_context(ctx),
    );

    let tracked_body = TrackedBody::new(
        tracking_body.map_err(std::io::Error::other),
        tracked_connection,
        Some(truncated_tracker),
        if return_later {
            pool_return_info
        } else {
            drop(pool_return_info);
            None
        },
    );

    crate::proxy::response::remove_headers_rfc7230(&mut parts);

    let mut response = http::Response::from_parts(parts, tracked_body.boxed_unsync());
    *response.version_mut() = http::Version::default();

    ferron_http::HttpResponse::Custom(response)
}

/// Send request via a `SendRequestWrapper` and handle the response.
#[inline]
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn send_via_wrapper(
    ctx: &mut HttpContext,
    target: &PoolTarget<'_>,
    mut wrapper: SendRequestWrapper,
    item: PooledConnection,
    tracked_connection: Option<Arc<()>>,
    enable_keepalive: bool,
    metrics: &mut ProxyMetrics,
) -> Result<ferron_http::HttpResponse, ProxyError> {
    let config = target.config;
    let is_unix = target.is_unix();
    let extended_connect = wrapper.extended_connect();
    let parts_cloned = clone_idempotent_parts(ctx);
    let mut request = crate::proxy::request::construct_proxy_request(
        ctx,
        config,
        target.proxy_url,
        extended_connect,
    )?;
    let extended_connect_request = extended_connect
        && request.method() == http::Method::CONNECT
        && request.extensions().get::<hyper::ext::Protocol>().is_some();
    let (body_cloned, ext_req_data) = if extended_connect_request {
        let (tx, body) = ExtendedConnectRequestBody::new();
        let mut proxy_body = crate::send_request::ProxyBody::new(body.boxed_unsync());
        std::mem::swap(&mut proxy_body, request.body_mut());
        (proxy_body, Some(tx))
    } else {
        (request.body().clone(), None)
    };
    let extensions = request.extensions().clone();

    let start = std::time::Instant::now();
    let response = match wrapper.send_request(request).await {
        Ok(resp) => {
            let elapsed = start.elapsed().as_secs_f64();
            metrics.upstream_time_secs = elapsed;
            metrics.ttfb_secs = elapsed;
            resp
        }
        Err(e) => {
            if let Some(parts) = parts_cloned {
                // parts_cloned = None if request method is not idempotent
                // (meaning there could be different effects for same request)
                if let Some(inner_body) = body_cloned.recycle() {
                    // Recycle request body so to allow retries later on
                    ctx.req
                        .replace(http::Request::from_parts(parts, inner_body));
                }
            }
            return Err(ProxyError::SendRequestError(format!("Bad gateway: {e}")));
        }
    };

    let status = response.status();
    metrics.status_code = Some(status.as_u16());

    let (mut parts, body) = response.into_parts();

    match (extended_connect_request && status == http::StatusCode::OK)
        .then_some(ext_req_data)
        .flatten()
    {
        Some(ext_req_data) => {
            handle_extended_connect(body, ext_req_data, extensions, ctx, item, is_unix);

            crate::proxy::response::remove_headers_rfc7230(&mut parts);

            Ok(ferron_http::HttpResponse::Custom(
                http::Response::from_parts(
                    parts,
                    http_body_util::Empty::new()
                        .map_err(std::io::Error::other)
                        .boxed_unsync(),
                ),
            ))
        }
        _ => {
            if status == http::StatusCode::SWITCHING_PROTOCOLS {
                let response_upgrade = http::Response::from_parts(parts.clone(), ());
                handle_upgrade(response_upgrade, extensions, ctx, item);

                crate::proxy::response::remove_headers_rfc7230(&mut parts);

                Ok(ferron_http::HttpResponse::Custom(
                    http::Response::from_parts(
                        parts,
                        body.map_err(std::io::Error::other).boxed_unsync(),
                    ),
                ))
            } else {
                Ok(build_tracked_response(
                    ctx,
                    target,
                    wrapper,
                    item,
                    (parts, body),
                    tracked_connection,
                    enable_keepalive,
                ))
            }
        }
    }
}

/// Handle HTTP 101 Switching Protocols (WebSocket upgrades).
#[inline]
fn handle_upgrade(
    resp_for_upgrade: http::Response<()>,
    req_extensions: http::Extensions,
    ctx: &HttpContext,
    mut item: PooledConnection,
) {
    let mut upgrade_request = http::Request::new(http_body_util::Empty::<bytes::Bytes>::new());
    *upgrade_request.extensions_mut() = req_extensions;

    let events = ctx.events.clone();
    let upstream = item.key().map(|k| &*k.0);
    let trace_context = current_event_trace_context(ctx);
    let mut upstream_attrs = Vec::with_capacity(2);
    if let Some(backend) = upstream {
        upstream_attrs.push((
            "ferron.proxy.backend_url",
            ferron_observability::LogAttributeValue::String(backend.proxy_to.clone()),
        ));
        if let Some(ref unix_path) = backend.proxy_unix {
            upstream_attrs.push((
                "ferron.proxy.backend_unix_path",
                ferron_observability::LogAttributeValue::String(unix_path.clone()),
            ));
        }
    }

    // Take the inner value to prevent Drop from returning the connection to pool.
    // For upgrade connections, we don't return them to the pool
    // (upgrade connections are long-lived, not pooled).
    // Letting item drop naturally decrements the outstanding counter.
    let _wrapper = item.inner_mut().take();

    let upgrade_future = zincio_http::prepare_upgrade(&mut upgrade_request);
    zincio::spawn_detached(async move {
        match hyper::upgrade::on(resp_for_upgrade).await {
            Ok(upgraded_backend) => {
                if let Some(upgraded_future) = upgrade_future {
                    match upgraded_future.await {
                        Some(upgraded_client) => {
                            let mut backend = ZincioIo::new(upgraded_backend);
                            let mut client = upgraded_client;

                            if let Err(e) =
                                tokio::io::copy_bidirectional(&mut backend, &mut client).await
                            {
                                let mut upstream_attrs = upstream_attrs;
                                upstream_attrs.push((
                                    "error.message",
                                    ferron_observability::LogAttributeValue::String(e.to_string()),
                                ));
                                events.emit(ferron_observability::Event::Log(
                                    ferron_observability::LogEvent {
                                        level: ferron_observability::LogLevel::Warn,
                                        message: format!(
                                            "Reverse proxy: HTTP upgrade tunneling failed: {e}"
                                        ),
                                        summary: "Reverse proxy: HTTP upgrade tunneling failed"
                                            .into(),
                                        target: "ferron-http-proxy",
                                        attributes: upstream_attrs,
                                        trace_context,
                                    },
                                ));
                            }
                            // Connection not returned to pool for upgrades
                            // (upgrade connections are long-lived, not pooled)
                        }
                        None => {
                            events.emit(ferron_observability::Event::Log(
                                ferron_observability::LogEvent {
                                    level: ferron_observability::LogLevel::Warn,
                                    message: "Reverse proxy: backend HTTP upgrade failed"
                                        .to_string(),
                                    summary: "Reverse proxy: backend HTTP upgrade failed".into(),
                                    target: "ferron-http-proxy",
                                    attributes: upstream_attrs,
                                    trace_context,
                                },
                            ));
                        }
                    }
                }
            }
            Err(e) => {
                let mut upstream_attrs = upstream_attrs;
                upstream_attrs.push((
                    "error.message",
                    ferron_observability::LogAttributeValue::String(e.to_string()),
                ));
                events.emit(ferron_observability::Event::Log(
                    ferron_observability::LogEvent {
                        level: ferron_observability::LogLevel::Warn,
                        message: format!("Reverse proxy: frontend HTTP upgrade failed: {e}"),
                        summary: "Reverse proxy: frontend HTTP upgrade failed".into(),
                        target: "ferron-http-proxy",
                        attributes: upstream_attrs,
                        trace_context,
                    },
                ));
            }
        }
    });
}
