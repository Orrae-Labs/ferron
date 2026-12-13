//! Core forward proxy logic: CONNECT tunneling, HTTP forwarding, and ACL enforcement.

use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

use bytes::Bytes;
use ferron_http::HttpContext;
use ferron_observability::{
    CompositeEventSink, Event, LogAttributeValue, LogEvent, LogLevel, MetricAttributeValue,
    MetricEvent, MetricType, MetricValue,
};
use http::{header, Request, Response, StatusCode, Uri};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Empty};
use tokio::io::{AsyncRead, AsyncWrite};
use zincio::net::TcpStream;
use zincio_hyper::ZincioIo;

use crate::config::{domain_matches, ip_denied, port_allowed, ForwardProxyConfig};
use crate::error::{ConnectErrorKind, ForwardErrorKind, ForwardProxyError};

const LOG_TARGET: &str = "ferron-http-fproxy";

/// Type alias for the HTTP request body used by Ferron's HTTP pipeline.
type HttpBody = UnsyncBoxBody<Bytes, std::io::Error>;

/// Result of a forward proxy operation.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum ForwardProxyResult {
    /// Request was handled (response is set, pipeline should stop).
    Handled,
    /// Request is not a forward proxy request (pipeline should continue).
    PassThrough,
}

/// Execute forward proxy logic for an incoming request.
///
/// This function:
/// 1. Determines if the request is a forward proxy request (absolute URI or CONNECT)
/// 2. Evaluates ACLs (domain, port, IP)
/// 3. Executes the proxy (CONNECT tunneling or HTTP forwarding)
///
/// # Errors
///
/// Returns an error when the CONNECT target cannot be parsed. ACL, DNS and backend failures are
/// answered with an error response and `Ok(ForwardProxyResult::Handled)`.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime and never move between threads"
)]
pub(crate) async fn execute_forward_proxy(
    ctx: &mut HttpContext,
    config: &ForwardProxyConfig,
) -> Result<ForwardProxyResult, ForwardProxyError> {
    let Some(req) = ctx.req.take() else {
        return Ok(ForwardProxyResult::PassThrough);
    };

    let is_connect = req.method() == hyper::Method::CONNECT;
    let is_proxy_request = is_connect || uri_has_host(req.uri());

    if !is_proxy_request {
        ctx.req = Some(req);
        return Ok(ForwardProxyResult::PassThrough);
    }

    // CONNECT handling
    if is_connect {
        if !config.connect_method {
            respond_error(
                ctx,
                "connect",
                &ForwardProxyError::ConnectDisabled,
                403,
                "connect_disabled",
            );
            return Ok(ForwardProxyResult::Handled);
        }
        return handle_connect(ctx, req, config).await;
    }

    // HTTP forwarding (absolute URI)
    handle_http_forward(ctx, req, config).await
}

/// Check if a URI has a host component (i.e., is an absolute URI for forward proxy).
fn uri_has_host(uri: &Uri) -> bool {
    uri.host().is_some()
}

/// Logs `err`, answers with a built-in error page for `status` and counts the outcome.
fn respond_error(
    ctx: &mut HttpContext,
    mode: &'static str,
    err: &ForwardProxyError,
    status: u16,
    result: &'static str,
) {
    emit_error_log(ctx, err);
    ctx.res = Some(ferron_http::HttpResponse::BuiltinError(status, None));
    emit_forward_proxy_metric(ctx, mode, result, status, None);
}

/// Applies the port and domain ACLs, then resolves `host` and applies the IP deny list.
///
/// Returns the addresses to connect to, or `None` after answering with an error response.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime and never move between threads"
)]
async fn check_acl_and_resolve(
    ctx: &mut HttpContext,
    mode: &'static str,
    host: &str,
    port: u16,
    config: &ForwardProxyConfig,
) -> Option<Vec<SocketAddr>> {
    // ACL: check port
    if !port_allowed(&config.allow_ports, port) {
        respond_error(
            ctx,
            mode,
            &ForwardProxyError::PortDenied { port },
            403,
            "acl_denied",
        );
        return None;
    }

    // ACL: check domain
    if !domain_matches(&config.allow_domains, host) {
        let err = ForwardProxyError::DomainDenied {
            domain: host.to_string(),
        };
        respond_error(ctx, mode, &err, 403, "acl_denied");
        return None;
    }

    // Resolve DNS and validate IP (fail if IP is denied).
    // NOTE: resolution errors must be answered with 403 here instead of
    // propagating with `?`: the stage treats a bare `Err` without a response
    // as pass-through, which would bypass the IP deny list (DNS rebinding).
    let resolved_ips = match resolve_and_validate_ip(ctx, host, &config.deny_ips).await {
        Ok(Some(ips)) => ips,
        Ok(None) => {
            let err = ForwardProxyError::DnsUnresolved(host.to_string());
            respond_error(ctx, mode, &err, 403, "dns_unresolved");
            return None;
        }
        Err(err) => {
            let status = err.http_status_hint().unwrap_or(403);
            let result = match &err {
                ForwardProxyError::DnsUnresolved(_) => "dns_unresolved",
                ForwardProxyError::DnsUnavailable(_) => "dns_unavailable",
                ForwardProxyError::DnsDeniedIp { .. }
                | ForwardProxyError::ConnectDisabled
                | ForwardProxyError::BadConnectRequest
                | ForwardProxyError::PortDenied { .. }
                | ForwardProxyError::DomainDenied { .. }
                | ForwardProxyError::UnsupportedScheme(_)
                | ForwardProxyError::MissingHost
                | ForwardProxyError::ConnectError { .. }
                | ForwardProxyError::ForwardError { .. } => "acl_denied",
            };
            respond_error(ctx, mode, &err, status, result);
            return None;
        }
    };
    Some(
        resolved_ips
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect(),
    )
}

/// Handle an HTTP CONNECT request by establishing a TCP tunnel.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime and never move between threads"
)]
async fn handle_connect(
    ctx: &mut HttpContext,
    request: Request<HttpBody>,
    config: &ForwardProxyConfig,
) -> Result<ForwardProxyResult, ForwardProxyError> {
    let Some(connect_address) = request.uri().authority().map(ToString::to_string) else {
        respond_error(
            ctx,
            "connect",
            &ForwardProxyError::BadConnectRequest,
            400,
            "bad_request",
        );
        return Ok(ForwardProxyResult::Handled);
    };

    let (host, port) = parse_host_port(&connect_address, 443)?;

    let Some(socket_addrs) = check_acl_and_resolve(ctx, "connect", &host, port, config).await
    else {
        return Ok(ForwardProxyResult::Handled);
    };

    let events = ctx.events.clone();
    let trace_context = ferron_http::trace_context::current_event_trace_context(ctx);

    // Prepare HTTP upgrade for the request
    let (request, upgrade_future) = {
        let mut req = request;
        let upgrade = zincio_http::prepare_upgrade(&mut req);
        (req, upgrade)
    };

    // Spawn the tunnel
    zincio::spawn_detached(run_tunnel(Tunnel {
        request,
        upgrade_future,
        socket_addrs,
        connect_address,
        events,
        trace_context,
    }));

    // Respond with 200 Connection Established
    let response = Response::builder()
        .status(StatusCode::OK)
        .body(Empty::new().map_err(|e| match e {}).boxed_unsync())
        .unwrap_or_default();

    ctx.res = Some(ferron_http::HttpResponse::Custom(response));
    emit_forward_proxy_metric(ctx, "connect", "tunnel_established", 200, None);
    Ok(ForwardProxyResult::Handled)
}

/// Everything the CONNECT tunnel task needs.
struct Tunnel<U> {
    /// The CONNECT request, kept alive until the tunnel ends.
    request: Request<HttpBody>,
    /// Resolves to the upgraded client connection.
    upgrade_future: Option<U>,
    /// Addresses of the CONNECT target.
    socket_addrs: Vec<SocketAddr>,
    /// The CONNECT target as the client sent it.
    connect_address: String,
    /// Event sink for logs and metrics.
    events: CompositeEventSink,
    /// Trace context of the request.
    trace_context: Option<ferron_observability::EventTraceContext>,
}

/// Records a failed tunnel setup or copy as a log and a metric.
fn report_tunnel_error(
    events: &CompositeEventSink,
    trace_context: Option<ferron_observability::EventTraceContext>,
    connect_address: &str,
    kind: ConnectErrorKind,
    result: &'static str,
) {
    let err = ForwardProxyError::ConnectError {
        target: connect_address.to_string(),
        kind,
    };
    emit_error_log_to_events(events, &err, trace_context.clone());
    emit_forward_proxy_metric_to_events(
        events,
        "connect",
        result,
        502,
        Some(result.to_string()),
        trace_context,
    );
}

/// Waits for the client upgrade, connects to the target and copies bytes both ways.
#[expect(
    clippy::future_not_send,
    reason = "zincio sockets belong to one thread-per-core runtime and never move between threads"
)]
async fn run_tunnel<U, I>(tunnel: Tunnel<U>)
where
    U: std::future::Future<Output = Option<I>>,
    I: AsyncRead + AsyncWrite + Unpin,
{
    let Tunnel {
        request,
        upgrade_future,
        socket_addrs,
        connect_address,
        events,
        trace_context,
    } = tunnel;

    // Wait for the upgrade
    let upgraded = match upgrade_future {
        Some(future) => future.await,
        None => None,
    };
    let Some(mut upgraded) = upgraded else {
        report_tunnel_error(
            &events,
            trace_context,
            &connect_address,
            ConnectErrorKind::UpgradeFailed { detail: None },
            "upgrade_failed",
        );
        return;
    };

    // Connect to the remote server
    let backend_stream = match TcpStream::connect(&*socket_addrs).await {
        Ok(stream) => stream,
        Err(err) => {
            report_tunnel_error(
                &events,
                trace_context,
                &connect_address,
                ConnectErrorKind::ConnectFailed {
                    error: err.to_string(),
                },
                "backend_connect_error",
            );
            return;
        }
    };

    if let Err(err) = backend_stream.set_nodelay(true) {
        emit_log_to_events(
            &events,
            LogLevel::Warn,
            "Forward proxy: cannot set TCP_NODELAY",
            "Forward proxy: cannot set TCP_NODELAY",
            vec![
                (
                    "forward_proxy.target",
                    LogAttributeValue::String(connect_address.clone()),
                ),
                ("error.message", LogAttributeValue::String(err.to_string())),
            ],
            trace_context.clone(),
        );
    }

    let mut backend_stream = match backend_stream.into_poll() {
        Ok(stream) => stream,
        Err(err) => {
            report_tunnel_error(
                &events,
                trace_context,
                &connect_address,
                ConnectErrorKind::ConnectFailed {
                    error: err.to_string(),
                },
                "backend_connect_error",
            );
            return;
        }
    };

    // Bidirectional copy between client and backend
    match tokio::io::copy_bidirectional(&mut upgraded, &mut backend_stream).await {
        Ok(_) => {
            emit_forward_proxy_metric_to_events(
                &events,
                "connect",
                "tunnel_closed",
                200,
                None,
                trace_context,
            );
        }
        Err(err) => {
            report_tunnel_error(
                &events,
                trace_context,
                &connect_address,
                ConnectErrorKind::CopyFailed {
                    error: err.to_string(),
                },
                "tunnel_error",
            );
        }
    }

    drop(request);
}

/// Returns `Some(error)` when the scheme of an absolute-form request is not `http`.
fn unsupported_scheme(uri: &Uri) -> Option<ForwardProxyError> {
    match uri.scheme_str() {
        Some("http") | None => None, // none means relative URI with host, still valid
        Some(other) => Some(ForwardProxyError::UnsupportedScheme(other.to_string())),
    }
}

/// Status for a failed backend connect: 503 when the backend is down, 504 on timeout, else 502.
fn connect_error_status(err: &std::io::Error) -> StatusCode {
    let kind = err.kind();
    if matches!(
        kind,
        std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::NotFound
            | std::io::ErrorKind::HostUnreachable
    ) {
        StatusCode::SERVICE_UNAVAILABLE
    } else if kind == std::io::ErrorKind::TimedOut {
        StatusCode::GATEWAY_TIMEOUT
    } else {
        StatusCode::BAD_GATEWAY
    }
}

/// Connects to the backend for a forwarded HTTP request.
///
/// Returns `None` after answering with an error response.
#[expect(
    clippy::future_not_send,
    reason = "zincio sockets belong to one thread-per-core runtime and never move between threads"
)]
async fn connect_backend(
    ctx: &mut HttpContext,
    addr: &str,
    socket_addrs: &[SocketAddr],
) -> Option<zincio::net::PollTcpStream> {
    let stream = match TcpStream::connect(socket_addrs).await {
        Ok(stream) => stream,
        Err(err) => {
            let status = connect_error_status(&err);
            let err = ForwardProxyError::ForwardError {
                address: addr.to_string(),
                kind: ForwardErrorKind::ConnectFailed {
                    error: err.to_string(),
                },
            };
            emit_error_log(ctx, &err);
            ctx.res = Some(ferron_http::HttpResponse::BuiltinError(
                status.as_u16(),
                None,
            ));
            emit_forward_proxy_metric(
                ctx,
                "request",
                "backend_connect_error",
                status.as_u16(),
                Some("backend_connect_error".to_string()),
            );
            return None;
        }
    };

    if let Err(err) = stream.set_nodelay(true) {
        emit_log_with_attrs(
            ctx,
            LogLevel::Warn,
            "Forward proxy: cannot set TCP_NODELAY",
            &format!("Forward proxy: cannot set TCP_NODELAY for {addr}: {err}"),
            vec![
                (
                    "upstream.address",
                    LogAttributeValue::String(addr.to_string()),
                ),
                ("error.message", LogAttributeValue::String(err.to_string())),
            ],
        );
    }

    match stream.into_poll() {
        Ok(stream) => Some(stream),
        Err(err) => {
            let err = ForwardProxyError::ForwardError {
                address: addr.to_string(),
                kind: ForwardErrorKind::ConnectFailed {
                    error: err.to_string(),
                },
            };
            emit_error_log(ctx, &err);
            ctx.res = Some(ferron_http::HttpResponse::BuiltinError(502, None));
            emit_forward_proxy_metric(
                ctx,
                "request",
                "backend_connect_error",
                502,
                Some("backend_connect_error".to_string()),
            );
            None
        }
    }
}

/// Rewrites an absolute-form request into origin form for the backend and strips hop-by-hop
/// headers.
///
/// # Errors
///
/// Returns an error when the path and query do not form a valid URI.
fn rewrite_for_backend(
    parts: &mut http::request::Parts,
    config: &ForwardProxyConfig,
) -> Result<(), http::uri::InvalidUri> {
    let request_path = parts.uri.path();
    let query = parts.uri.query().map_or_default(|q| format!("?{q}"));

    parts.version = if config.http_version == 10 {
        http::Version::HTTP_10
    } else {
        http::Version::HTTP_11
    };
    parts.uri = Uri::from_str(&format!("{request_path}{query}"))?;

    // Strip hop-by-hop headers per RFC 7230 section 6.1
    // These must not be forwarded by a proxy.
    if let Some(c) = parts.headers.remove(http::header::CONNECTION) {
        // If the connection header contains "upgrade",
        // preserve it to avoid breaking the upgrade connection.
        if str::from_utf8(c.as_bytes()).is_ok_and(|s| {
            s.split(',')
                .map(str::trim)
                .any(|s| s.eq_ignore_ascii_case("upgrade"))
        }) {
            parts.headers.insert(
                http::header::CONNECTION,
                http::HeaderValue::from_static("upgrade"),
            );
        }
    }
    parts
        .headers
        .remove(http::HeaderName::from_static("keep-alive"));
    parts.headers.remove(http::header::TRANSFER_ENCODING);
    parts.headers.remove(http::header::TE);
    parts.headers.remove(http::header::TRAILER);
    parts.headers.remove("proxy-authorization");
    parts.headers.remove("proxy-authenticate");

    // Connection: close for HTTP/1.1
    parts
        .headers
        .insert(header::CONNECTION, http::HeaderValue::from_static("close"));
    Ok(())
}

/// Handle an HTTP forwarding request (absolute URI in HTTP/1.x).
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime and never move between threads"
)]
async fn handle_http_forward(
    ctx: &mut HttpContext,
    request: Request<HttpBody>,
    config: &ForwardProxyConfig,
) -> Result<ForwardProxyResult, ForwardProxyError> {
    let (mut parts, body) = request.into_parts();

    if let Some(err) = unsupported_scheme(&parts.uri) {
        respond_error(ctx, "request", &err, 400, "unsupported_scheme");
        return Ok(ForwardProxyResult::Handled);
    }

    let Some(host) = parts.uri.host().map(ToString::to_string) else {
        respond_error(
            ctx,
            "request",
            &ForwardProxyError::MissingHost,
            400,
            "bad_request",
        );
        return Ok(ForwardProxyResult::Handled);
    };

    let port = parts.uri.port_u16().unwrap_or(80);

    let Some(socket_addrs) = check_acl_and_resolve(ctx, "request", &host, port, config).await
    else {
        return Ok(ForwardProxyResult::Handled);
    };
    let addr = format!("{host}:{port}");

    // Connect to the backend
    let Some(stream) = connect_backend(ctx, &addr, &socket_addrs).await else {
        return Ok(ForwardProxyResult::Handled);
    };

    if let Err(err) = rewrite_for_backend(&mut parts, config) {
        let err = ForwardProxyError::from(err);
        emit_error_log(ctx, &err);
        ctx.res = Some(ferron_http::HttpResponse::BuiltinError(502, None));
        emit_forward_proxy_metric(
            ctx,
            "request",
            "backend_connect_error",
            502,
            Some("handshake_failed".to_string()),
        );
        return Ok(ForwardProxyResult::Handled);
    }

    let proxy_request = Request::from_parts(parts, body);

    // Forward the request
    let result = http_proxy_forward(stream, proxy_request, ctx).await;
    let status_code = result.status().as_u16();
    emit_forward_proxy_metric(
        ctx,
        "request",
        if status_code >= 400 {
            "backend_error"
        } else {
            "proxied"
        },
        status_code,
        (status_code >= 400).then(|| "backend_error".to_string()),
    );
    ctx.res = Some(ferron_http::HttpResponse::Custom(result));
    Ok(ForwardProxyResult::Handled)
}

/// Forward an HTTP request to a backend over an established TCP stream.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime and never move between threads"
)]
async fn http_proxy_forward(
    stream: impl AsyncRead + AsyncWrite + Unpin + 'static,
    proxy_request: Request<HttpBody>,
    ctx: &HttpContext,
) -> Response<HttpBody> {
    let io = ZincioIo::new(stream);

    let (mut sender, conn) = match hyper::client::conn::http1::handshake(io).await {
        Ok(data) => data,
        Err(err) => {
            let err = ForwardProxyError::ForwardError {
                address: String::new(),
                kind: ForwardErrorKind::HandshakeFailed {
                    error: err.to_string(),
                },
            };
            emit_error_log(ctx, &err);
            return error_response(StatusCode::BAD_GATEWAY);
        }
    };

    zincio::spawn_detached(async move {
        // A connection error ends the connection; `send_request` reports it to the caller.
        let _connection_result = conn.await;
    });

    match sender.send_request(proxy_request).await {
        Ok(response) => response.map(|b| {
            b.map_err(|e| std::io::Error::other(e.to_string()))
                .boxed_unsync()
        }),
        Err(err) => {
            let err = ForwardProxyError::ForwardError {
                address: String::new(),
                kind: ForwardErrorKind::SendRequestFailed {
                    error: err.to_string(),
                },
            };
            emit_error_log(ctx, &err);
            error_response(StatusCode::BAD_GATEWAY)
        }
    }
}

/// Build an error response.
fn error_response(status: StatusCode) -> Response<HttpBody> {
    Response::builder()
        .status(status)
        .body(Empty::new().map_err(|e| match e {}).boxed_unsync())
        .unwrap_or_default()
}

/// Parse a host:port string, returning (host, port).
/// Uses `default_port` if no port is specified.
fn parse_host_port(addr: &str, default_port: u16) -> Result<(String, u16), ForwardProxyError> {
    // Handle IPv6: [::1]:8080 or [::1]
    if addr.starts_with('[') {
        if let Some(close_bracket) = addr.find(']') {
            let host = &addr[1..close_bracket];
            let rest = &addr[close_bracket + 1..];
            let port = rest.strip_prefix(':').map_or(default_port, |rest| {
                rest.parse::<u16>().unwrap_or(default_port)
            });
            return Ok((host.to_string(), port));
        }
    }

    // IPv4 or hostname: host:port or host
    addr.rfind(':').map_or_else(
        || Ok((addr.to_string(), default_port)),
        |colon_pos| {
            let host = &addr[..colon_pos];
            let port = addr[colon_pos + 1..].parse::<u16>().unwrap_or(default_port);
            Ok((host.to_string(), port))
        },
    )
}

/// Resolve a hostname to an IP and check against the deny list.
/// Returns `Ok(Some(ip))` if resolved, `Ok(None)` if resolution failed,
/// or `Err` if the resolved IP is denied.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime and never move between threads"
)]
async fn resolve_and_validate_ip(
    ctx: &HttpContext,
    host: &str,
    deny_ips: &[ipnet::IpNet],
) -> Result<Option<Vec<IpAddr>>, ForwardProxyError> {
    // First check if the host is already an IP address
    if let Some(ip) = crate::inet_aton::convert(host) {
        if ip_denied(deny_ips, ip) {
            return Err(ForwardProxyError::DnsDeniedIp {
                host: host.to_string(),
                ip,
            });
        }
        return Ok(Some(vec![ip]));
    }

    // Resolve via DNS on the secondary tokio runtime
    let Some(handle) = crate::try_get_secondary_runtime_handle() else {
        let err = ForwardProxyError::DnsUnavailable(host.to_string());
        emit_error_log(ctx, &err);
        return Ok(None);
    };

    let host_str = host.to_string();
    let deny_ips = deny_ips.to_vec();

    // Spawn on secondary runtime to use tokio::net::lookup_host
    let result = handle
        .spawn({
            let host_str = host_str.clone();
            async move {
                match tokio::net::lookup_host(format!("{host_str}:0")).await {
                    Ok(addrs) => {
                        let ips = addrs.map(|a| a.ip()).collect::<Vec<_>>();
                        if ips.is_empty() {
                            Ok(None)
                        } else {
                            for ip in &ips {
                                if ip_denied(&deny_ips, *ip) {
                                    return Err(ForwardProxyError::DnsDeniedIp {
                                        host: host_str,
                                        ip: *ip,
                                    });
                                }
                            }
                            Ok(Some(ips))
                        }
                    }
                    Err(e) => Err(ForwardProxyError::DnsUnresolved(format!(
                        "DNS lookup failed: {e}"
                    ))),
                }
            }
        })
        .await
        .map_err(|_| {
            ForwardProxyError::DnsUnresolved(format!("DNS resolution task panicked for {host_str}"))
        })??;

    if result.is_none() {
        let err = ForwardProxyError::DnsUnresolved(host_str.clone());
        emit_error_log(ctx, &err);
    }

    Ok(result)
}

/// Emit a structured log event for a `ForwardProxyError`, using its `summary()`
/// and including the error type as an attribute.
fn emit_error_log(ctx: &HttpContext, err: &ForwardProxyError) {
    let mut attributes = vec![
        ("error.type", LogAttributeValue::StaticStr(err.error_type())),
        ("error.message", LogAttributeValue::String(err.to_string())),
    ];
    match err {
        ForwardProxyError::PortDenied { port } => {
            attributes.push((
                "network.destination.port",
                LogAttributeValue::I64(i64::from(*port)),
            ));
        }
        ForwardProxyError::DomainDenied { domain } => {
            attributes.push((
                "network.destination.name",
                LogAttributeValue::String(domain.clone()),
            ));
        }
        ForwardProxyError::UnsupportedScheme(scheme) => {
            attributes.push(("url.scheme", LogAttributeValue::String(scheme.clone())));
        }
        ForwardProxyError::DnsUnresolved(host)
        | ForwardProxyError::DnsUnavailable(host)
        | ForwardProxyError::DnsDeniedIp { host, .. } => {
            attributes.push(("dns.name", LogAttributeValue::String(host.clone())));
        }
        ForwardProxyError::ConnectError { target, .. } => {
            attributes.push((
                "forward_proxy.target",
                LogAttributeValue::String(target.clone()),
            ));
        }
        ForwardProxyError::ForwardError { address, .. } => {
            attributes.push((
                "upstream.address",
                LogAttributeValue::String(address.clone()),
            ));
        }
        ForwardProxyError::ConnectDisabled
        | ForwardProxyError::BadConnectRequest
        | ForwardProxyError::MissingHost => {}
    }

    let level = match err {
        ForwardProxyError::ConnectDisabled
        | ForwardProxyError::BadConnectRequest
        | ForwardProxyError::PortDenied { .. }
        | ForwardProxyError::DomainDenied { .. }
        | ForwardProxyError::UnsupportedScheme(_)
        | ForwardProxyError::MissingHost
        | ForwardProxyError::DnsUnresolved(_)
        | ForwardProxyError::DnsUnavailable(_)
        | ForwardProxyError::DnsDeniedIp { .. } => LogLevel::Warn,
        ForwardProxyError::ConnectError { kind, .. } => match kind {
            ConnectErrorKind::UpgradeFailed { .. } | ConnectErrorKind::ConnectFailed { .. } => {
                LogLevel::Error
            }
            ConnectErrorKind::CopyFailed { .. } => LogLevel::Warn,
        },
        ForwardProxyError::ForwardError { .. } => LogLevel::Error,
    };

    ctx.events.emit(Event::Log(LogEvent {
        level,
        message: err.to_string(),
        summary: err.summary().into(),
        target: LOG_TARGET,
        attributes,
        trace_context: ferron_http::trace_context::current_event_trace_context(ctx),
    }));
}

/// Emit a structured log event for a `ForwardProxyError` to a standalone event sink
/// (used inside spawned tasks where `HttpContext` is not available).
fn emit_error_log_to_events(
    events: &CompositeEventSink,
    err: &ForwardProxyError,
    trace_context: Option<ferron_observability::EventTraceContext>,
) {
    let mut attributes = vec![
        ("error.type", LogAttributeValue::StaticStr(err.error_type())),
        ("error.message", LogAttributeValue::String(err.to_string())),
    ];
    match err {
        ForwardProxyError::ConnectError { target, .. } => {
            attributes.push((
                "forward_proxy.target",
                LogAttributeValue::String(target.clone()),
            ));
        }
        ForwardProxyError::ForwardError { address, .. } => {
            attributes.push((
                "upstream.address",
                LogAttributeValue::String(address.clone()),
            ));
        }
        ForwardProxyError::DnsUnresolved(host)
        | ForwardProxyError::DnsUnavailable(host)
        | ForwardProxyError::DnsDeniedIp { host, .. } => {
            attributes.push(("dns.name", LogAttributeValue::String(host.clone())));
        }
        ForwardProxyError::ConnectDisabled
        | ForwardProxyError::BadConnectRequest
        | ForwardProxyError::PortDenied { .. }
        | ForwardProxyError::DomainDenied { .. }
        | ForwardProxyError::UnsupportedScheme(_)
        | ForwardProxyError::MissingHost => {}
    }

    let level = match err {
        ForwardProxyError::ConnectError { kind, .. } => match kind {
            ConnectErrorKind::UpgradeFailed { .. } | ConnectErrorKind::ConnectFailed { .. } => {
                LogLevel::Error
            }
            ConnectErrorKind::CopyFailed { .. } => LogLevel::Warn,
        },
        ForwardProxyError::ForwardError { .. } => LogLevel::Error,
        ForwardProxyError::ConnectDisabled
        | ForwardProxyError::BadConnectRequest
        | ForwardProxyError::PortDenied { .. }
        | ForwardProxyError::DomainDenied { .. }
        | ForwardProxyError::UnsupportedScheme(_)
        | ForwardProxyError::MissingHost
        | ForwardProxyError::DnsUnresolved(_)
        | ForwardProxyError::DnsUnavailable(_)
        | ForwardProxyError::DnsDeniedIp { .. } => LogLevel::Warn,
    };

    events.emit(Event::Log(LogEvent {
        level,
        message: err.to_string(),
        summary: err.summary().into(),
        target: LOG_TARGET,
        attributes,
        trace_context,
    }));
}

/// Emit a log event with explicit summary and attributes.
fn emit_log_with_attrs(
    ctx: &HttpContext,
    level: LogLevel,
    summary: &'static str,
    message: &str,
    attributes: Vec<(&'static str, LogAttributeValue)>,
) {
    ctx.events.emit(Event::Log(LogEvent {
        level,
        message: message.to_string(),
        summary: summary.into(),
        target: LOG_TARGET,
        attributes,
        trace_context: ferron_http::trace_context::current_event_trace_context(ctx),
    }));
}

/// Emit a log event with explicit summary and attributes to a standalone event sink.
fn emit_log_to_events(
    events: &CompositeEventSink,
    level: LogLevel,
    summary: &'static str,
    message: &str,
    attributes: Vec<(&'static str, LogAttributeValue)>,
    trace_context: Option<ferron_observability::EventTraceContext>,
) {
    events.emit(Event::Log(LogEvent {
        level,
        message: message.to_string(),
        summary: summary.into(),
        target: LOG_TARGET,
        attributes,
        trace_context,
    }));
}

fn emit_forward_proxy_metric(
    ctx: &HttpContext,
    mode: &'static str,
    result: &'static str,
    status_code: u16,
    error_type: Option<String>,
) {
    emit_forward_proxy_metric_to_events(
        &ctx.events,
        mode,
        result,
        status_code,
        error_type,
        ferron_http::trace_context::current_event_trace_context(ctx),
    );
}

fn emit_forward_proxy_metric_to_events(
    events: &CompositeEventSink,
    mode: &'static str,
    result: &'static str,
    status_code: u16,
    error_type: Option<String>,
    trace_context: Option<ferron_observability::EventTraceContext>,
) {
    let mut attributes = vec![
        (
            "ferron.forward_proxy.mode",
            MetricAttributeValue::StaticStr(mode),
        ),
        (
            "ferron.forward_proxy.result",
            MetricAttributeValue::StaticStr(result),
        ),
        (
            "http.response.status_code",
            MetricAttributeValue::I64(i64::from(status_code)),
        ),
    ];
    if let Some(error_type) = error_type {
        attributes.push(("error.type", MetricAttributeValue::String(error_type)));
    }

    events.emit(Event::Metric(MetricEvent {
        name: "ferron.forward_proxy.requests",
        attributes,
        ty: MetricType::Counter,
        value: MetricValue::U64(1),
        unit: Some("{request}"),
        description: Some("Number of forward proxy requests by mode and outcome."),
        trace_context,
    }));
}
