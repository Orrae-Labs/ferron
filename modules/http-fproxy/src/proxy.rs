//! Core forward proxy logic: CONNECT tunneling, HTTP forwarding, and ACL enforcement.

use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

use bytes::Bytes;
use ferron_http::HttpContext;
use ferron_observability::{
    CompositeEventSink, Event, LogAttributeValue, LogEvent, LogLevel, MetricAttributeValue,
    MetricEvent, MetricType, MetricValue,
};
use http::{Request, Response, StatusCode, Uri, header};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Empty};
use tokio::io::{AsyncRead, AsyncWrite};
use zincio::net::TcpStream;
use zincio_hyper::ZincioIo;

use crate::config::{ForwardProxyConfig, domain_matches, ip_denied, port_allowed};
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
    Handled(ForwardProxyMode),
    /// Request is not a forward proxy request (pipeline should continue).
    PassThrough,
}

/// How a forward proxy request is served.
#[derive(Clone, Copy)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum ForwardProxyMode {
    /// A CONNECT request answered with a TCP tunnel.
    Tunnel,
    /// An absolute-form request forwarded to the origin.
    Forward,
}

impl ForwardProxyMode {
    /// The `ferron.fproxy.mode` value on spans and access logs.
    pub(crate) const fn span_name(self) -> &'static str {
        match self {
            Self::Tunnel => "tunnel",
            Self::Forward => "proxy",
        }
    }

    /// The `ferron.forward_proxy.mode` value on metrics.
    const fn metric_name(self) -> &'static str {
        match self {
            Self::Tunnel => "connect",
            Self::Forward => "request",
        }
    }
}

/// Execute forward proxy logic for an incoming request.
///
/// This function:
/// 1. Determines if the request is a forward proxy request (absolute URI or CONNECT)
/// 2. Evaluates ACLs (domain, port, IP)
/// 3. Executes the proxy (CONNECT tunneling or HTTP forwarding)
///
/// ACL, DNS and backend failures are answered with an error response and
/// `ForwardProxyResult::Handled`.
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
) -> ForwardProxyResult {
    let Some(req) = ctx.req.take() else {
        return ForwardProxyResult::PassThrough;
    };

    let is_connect = req.method() == hyper::Method::CONNECT;
    let is_proxy_request = is_connect || uri_has_host(req.uri());

    if !is_proxy_request {
        ctx.req = Some(req);
        return ForwardProxyResult::PassThrough;
    }

    if is_connect {
        if !config.connect_method {
            respond_error(
                ctx,
                ForwardProxyMode::Tunnel,
                &ForwardProxyError::ConnectDisabled,
                403,
                "connect_disabled",
            );
            return ForwardProxyResult::Handled(ForwardProxyMode::Tunnel);
        }
        return handle_connect(ctx, req, config).await;
    }

    handle_http_forward(ctx, req, config).await
}

fn uri_has_host(uri: &Uri) -> bool {
    uri.host().is_some()
}

/// Logs `err`, answers with a built-in error page for `status` and counts the outcome.
fn respond_error(
    ctx: &mut HttpContext,
    mode: ForwardProxyMode,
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
    mode: ForwardProxyMode,
    host: &str,
    port: u16,
    config: &ForwardProxyConfig,
) -> Option<Vec<SocketAddr>> {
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

    if !domain_matches(&config.allow_domains, host) {
        let err = ForwardProxyError::DomainDenied {
            domain: host.to_string(),
        };
        respond_error(ctx, mode, &err, 403, "acl_denied");
        return None;
    }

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

#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime and never move between threads"
)]
async fn handle_connect(
    ctx: &mut HttpContext,
    request: Request<HttpBody>,
    config: &ForwardProxyConfig,
) -> ForwardProxyResult {
    let Some(connect_address) = request.uri().authority().map(ToString::to_string) else {
        respond_error(
            ctx,
            ForwardProxyMode::Tunnel,
            &ForwardProxyError::BadConnectRequest,
            400,
            "bad_request",
        );
        return ForwardProxyResult::Handled(ForwardProxyMode::Tunnel);
    };

    let (host, port) = parse_host_port(&connect_address, 443);

    let Some(socket_addrs) =
        check_acl_and_resolve(ctx, ForwardProxyMode::Tunnel, &host, port, config).await
    else {
        return ForwardProxyResult::Handled(ForwardProxyMode::Tunnel);
    };

    let events = ctx.events.clone();
    let trace_context = ferron_http::trace_context::current_event_trace_context(ctx);

    let (request, upgrade_future) = {
        let mut req = request;
        let upgrade = zincio_http::prepare_upgrade(&mut req);
        (req, upgrade)
    };

    zincio::spawn_detached(run_tunnel(Tunnel {
        request,
        upgrade_future,
        socket_addrs,
        connect_address,
        events,
        trace_context,
    }));

    ctx.res = Some(ferron_http::HttpResponse::Custom(empty_response(
        StatusCode::OK,
    )));
    emit_forward_proxy_metric(
        ctx,
        ForwardProxyMode::Tunnel,
        "tunnel_established",
        200,
        None,
    );
    ForwardProxyResult::Handled(ForwardProxyMode::Tunnel)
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
        ForwardProxyMode::Tunnel,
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

    let upgraded = match upgrade_future {
        Some(future) => future.await,
        None => None,
    };
    let Some(mut upgraded) = upgraded else {
        report_tunnel_error(
            &events,
            trace_context,
            &connect_address,
            ConnectErrorKind::Upgrade,
            "upgrade_failed",
        );
        return;
    };

    let backend_stream = match TcpStream::connect(&*socket_addrs).await {
        Ok(stream) => stream,
        Err(err) => {
            report_tunnel_error(
                &events,
                trace_context,
                &connect_address,
                ConnectErrorKind::Connect {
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
                ConnectErrorKind::Connect {
                    error: err.to_string(),
                },
                "backend_connect_error",
            );
            return;
        }
    };

    match tokio::io::copy_bidirectional(&mut upgraded, &mut backend_stream).await {
        Ok(_) => {
            emit_forward_proxy_metric_to_events(
                &events,
                ForwardProxyMode::Tunnel,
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
                ConnectErrorKind::Copy {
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
                kind: ForwardErrorKind::Connect {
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
                ForwardProxyMode::Forward,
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
                kind: ForwardErrorKind::Connect {
                    error: err.to_string(),
                },
            };
            emit_error_log(ctx, &err);
            ctx.res = Some(ferron_http::HttpResponse::BuiltinError(502, None));
            emit_forward_proxy_metric(
                ctx,
                ForwardProxyMode::Forward,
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

    parts.version = config.http_version.into();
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

    // FIXME: this replaces the `Connection: upgrade` kept above, so an upgrade request is always
    // forwarded with `Connection: close`.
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
) -> ForwardProxyResult {
    let (mut parts, body) = request.into_parts();

    if let Some(err) = unsupported_scheme(&parts.uri) {
        respond_error(
            ctx,
            ForwardProxyMode::Forward,
            &err,
            400,
            "unsupported_scheme",
        );
        return ForwardProxyResult::Handled(ForwardProxyMode::Forward);
    }

    let Some(host) = parts.uri.host().map(ToString::to_string) else {
        respond_error(
            ctx,
            ForwardProxyMode::Forward,
            &ForwardProxyError::MissingHost,
            400,
            "bad_request",
        );
        return ForwardProxyResult::Handled(ForwardProxyMode::Forward);
    };

    let port = parts.uri.port_u16().unwrap_or(80);

    let Some(socket_addrs) =
        check_acl_and_resolve(ctx, ForwardProxyMode::Forward, &host, port, config).await
    else {
        return ForwardProxyResult::Handled(ForwardProxyMode::Forward);
    };
    let addr = format!("{host}:{port}");

    let Some(stream) = connect_backend(ctx, &addr, &socket_addrs).await else {
        return ForwardProxyResult::Handled(ForwardProxyMode::Forward);
    };

    if let Err(err) = rewrite_for_backend(&mut parts, config) {
        let err = ForwardProxyError::from(err);
        emit_error_log(ctx, &err);
        ctx.res = Some(ferron_http::HttpResponse::BuiltinError(502, None));
        emit_forward_proxy_metric(
            ctx,
            ForwardProxyMode::Forward,
            "backend_connect_error",
            502,
            Some("handshake_failed".to_string()),
        );
        return ForwardProxyResult::Handled(ForwardProxyMode::Forward);
    }

    let proxy_request = Request::from_parts(parts, body);

    let result = http_proxy_forward(stream, proxy_request, ctx).await;
    let status_code = result.status().as_u16();
    emit_forward_proxy_metric(
        ctx,
        ForwardProxyMode::Forward,
        if status_code >= 400 {
            "backend_error"
        } else {
            "proxied"
        },
        status_code,
        (status_code >= 400).then(|| "backend_error".to_string()),
    );
    ctx.res = Some(ferron_http::HttpResponse::Custom(result));
    ForwardProxyResult::Handled(ForwardProxyMode::Forward)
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
                kind: ForwardErrorKind::Handshake {
                    error: err.to_string(),
                },
            };
            emit_error_log(ctx, &err);
            return empty_response(StatusCode::BAD_GATEWAY);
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
                kind: ForwardErrorKind::SendRequest {
                    error: err.to_string(),
                },
            };
            emit_error_log(ctx, &err);
            empty_response(StatusCode::BAD_GATEWAY)
        }
    }
}

fn empty_response(status: StatusCode) -> Response<HttpBody> {
    let mut response = Response::new(Empty::new().map_err(|e| match e {}).boxed_unsync());
    *response.status_mut() = status;
    response
}

// FIXME: a port that does not parse as `u16` (for example `host:99999`) falls back to
// `default_port` instead of rejecting the CONNECT request with 400.
fn parse_host_port(addr: &str, default_port: u16) -> (String, u16) {
    // Handle IPv6: [::1]:8080 or [::1]
    if addr.starts_with('[')
        && let Some(close_bracket) = addr.find(']')
    {
        let host = &addr[1..close_bracket];
        let rest = &addr[close_bracket + 1..];
        let port = rest.strip_prefix(':').map_or(default_port, |rest| {
            rest.parse::<u16>().unwrap_or(default_port)
        });
        return (host.to_string(), port);
    }

    // IPv4 or hostname: host:port or host
    addr.rfind(':').map_or_else(
        || (addr.to_string(), default_port),
        |colon_pos| {
            let host = &addr[..colon_pos];
            let port = addr[colon_pos + 1..].parse::<u16>().unwrap_or(default_port);
            (host.to_string(), port)
        },
    )
}

/// Resolves `host` and checks every address against the deny list.
///
/// Returns `Ok(None)` when the DNS runtime is unavailable or the name has no addresses.
///
/// # Errors
///
/// Returns an error when the lookup fails or any resolved address is denied.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime and never move between threads"
)]
async fn resolve_and_validate_ip(
    ctx: &HttpContext,
    host: &str,
    deny_ips: &[ipnet::IpNet],
) -> Result<Option<Vec<IpAddr>>, ForwardProxyError> {
    if let Some(ip) = crate::inet_aton::convert(host) {
        if ip_denied(deny_ips, ip) {
            return Err(ForwardProxyError::DnsDeniedIp {
                host: host.to_string(),
                ip,
            });
        }
        return Ok(Some(vec![ip]));
    }

    let Some(handle) = crate::try_get_secondary_runtime_handle() else {
        let err = ForwardProxyError::DnsUnavailable(host.to_string());
        emit_error_log(ctx, &err);
        return Ok(None);
    };

    let lookup_target = format!("{host}:0");
    let lookup = handle
        .spawn(async move {
            tokio::net::lookup_host(lookup_target)
                .await
                .map(|addrs| addrs.map(|addr| addr.ip()).collect::<Vec<_>>())
        })
        .await
        .map_err(|_| {
            ForwardProxyError::DnsUnresolved(format!("DNS resolution task panicked for {host}"))
        })?;
    let ips =
        lookup.map_err(|e| ForwardProxyError::DnsUnresolved(format!("DNS lookup failed: {e}")))?;

    if let Some(&ip) = ips.iter().find(|&&ip| ip_denied(deny_ips, ip)) {
        return Err(ForwardProxyError::DnsDeniedIp {
            host: host.to_string(),
            ip,
        });
    }

    if ips.is_empty() {
        let err = ForwardProxyError::DnsUnresolved(host.to_string());
        emit_error_log(ctx, &err);
        return Ok(None);
    }

    Ok(Some(ips))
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
            ConnectErrorKind::Upgrade | ConnectErrorKind::Connect { .. } => LogLevel::Error,
            ConnectErrorKind::Copy { .. } => LogLevel::Warn,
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
            ConnectErrorKind::Upgrade | ConnectErrorKind::Connect { .. } => LogLevel::Error,
            ConnectErrorKind::Copy { .. } => LogLevel::Warn,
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
    mode: ForwardProxyMode,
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
    mode: ForwardProxyMode,
    result: &'static str,
    status_code: u16,
    error_type: Option<String>,
    trace_context: Option<ferron_observability::EventTraceContext>,
) {
    let mut attributes = vec![
        (
            "ferron.forward_proxy.mode",
            MetricAttributeValue::StaticStr(mode.metric_name()),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::UpstreamHttpVersion;

    #[test]
    fn host_port_splits_names_and_ip_literals() {
        assert_eq!(
            parse_host_port("example.com:8443", 443),
            ("example.com".to_string(), 8443)
        );
        assert_eq!(
            parse_host_port("example.com", 443),
            ("example.com".to_string(), 443)
        );
        assert_eq!(
            parse_host_port("192.0.2.1:80", 443),
            ("192.0.2.1".to_string(), 80)
        );
        assert_eq!(
            parse_host_port("[::1]:8080", 443),
            ("::1".to_string(), 8080)
        );
        assert_eq!(parse_host_port("[::1]", 443), ("::1".to_string(), 443));
    }

    fn absolute_form_parts(headers: &[(&str, &str)]) -> http::request::Parts {
        let mut builder = Request::builder().uri("http://example.com:8080/path/a?query=1");
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        builder.body(()).unwrap().into_parts().0
    }

    #[test]
    fn backend_request_uses_origin_form_and_configured_version() {
        let config = ForwardProxyConfig {
            http_version: UpstreamHttpVersion::Http10,
            ..ForwardProxyConfig::default()
        };
        let mut parts = absolute_form_parts(&[("host", "example.com:8080")]);
        rewrite_for_backend(&mut parts, &config).unwrap();
        assert_eq!(parts.uri, "/path/a?query=1");
        assert_eq!(parts.version, http::Version::HTTP_10);
        assert_eq!(parts.headers[header::HOST], "example.com:8080");
    }

    #[test]
    fn backend_request_drops_hop_by_hop_headers() {
        // Requirement: RFC 7230 section 6.1 hop-by-hop headers and the proxy credentials are not
        // forwarded, and the backend connection is closed after one request.
        let mut parts = absolute_form_parts(&[
            ("connection", "keep-alive"),
            ("keep-alive", "timeout=5"),
            ("transfer-encoding", "chunked"),
            ("te", "trailers"),
            ("trailer", "x-checksum"),
            ("proxy-authorization", "Basic dXNlcjpwYXNz"),
            ("proxy-authenticate", "Basic"),
            ("accept", "text/html"),
        ]);
        rewrite_for_backend(&mut parts, &ForwardProxyConfig::default()).unwrap();
        assert_eq!(parts.version, http::Version::HTTP_11);
        let names: Vec<&str> = parts.headers.keys().map(http::HeaderName::as_str).collect();
        assert_eq!(names, ["accept", "connection"]);
        assert_eq!(parts.headers[header::CONNECTION], "close");
    }
}
