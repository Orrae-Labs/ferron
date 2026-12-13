//! TCP listener and connection handling

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use ferron_core::runtime::Runtime;
use ferron_core::{log_error, log_info, log_warn};
use ferron_observability::sampler::TraceSampler;
use ferron_observability::{CompositeEventSink, LogAttributeValue};
use ferron_tls::observability::emit_connections_active;
use rustls::server::Acceptor;
use tokio_util::sync::CancellationToken;

use crate::util::proxy_protocol::read_proxy_header;

use super::common::{
    emit_error, normalize_host_for_lookup, resolve_http_connection_options,
    resolve_observability_sink, resolve_root_observability_sink, ConfigArcSwap,
    ConnectionCountGuard, HttpConnectionOptions, HttpServerConfig, NoCertResolver,
};
use super::native_sockets::{
    emit_connection_error_metric, handle_http1_connection, handle_http1_connection_zerocopy,
    handle_http2_connection, record_handshake_success, report_handshake_failure, ConnectionAddr,
    HandshakeFailure, HttpConnection, NegotiatedTls, DEFAULT_SOCKET_BACKLOG,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct TcpListenerOptions {
    pub address: Vec<SocketAddr>,
    pub send_buffer_size: Option<usize>,
    pub recv_buffer_size: Option<usize>,
    pub backlog: Option<i32>,
    pub multipath: bool,
}

pub(super) struct TcpListenerHandle {
    cancel_token: Arc<CancellationToken>,
}

/// Socket buffer sizes applied to every accepted socket.
#[derive(Clone, Copy)]
struct SocketBufferSizes {
    send: Option<usize>,
    recv: Option<usize>,
}

impl TcpListenerHandle {
    /// Binds a listener on each address and starts an accept loop for it on
    /// every primary runtime thread.
    ///
    /// # Errors
    ///
    /// Returns the error of creating, configuring, binding or listening on a
    /// listener socket.
    pub(super) fn new(
        options: &TcpListenerOptions,
        http3_alt_svc: bool,
        config: &ConfigArcSwap,
        runtime: &mut Runtime,
    ) -> Result<Self, std::io::Error> {
        let cancel_token = Arc::new(CancellationToken::new());
        let buffer_sizes = SocketBufferSizes {
            send: options.send_buffer_size,
            recv: options.recv_buffer_size,
        };
        for address in &options.address {
            let listener = build_tcp_listener(
                *address,
                (options.send_buffer_size, options.recv_buffer_size),
                options.backlog,
                options.multipath,
            )?;

            if config.load().tls_resolver.is_some() {
                log_info!("HTTPS server listening on {}", address);
            } else {
                log_info!("HTTP server listening on {}", address);
            }

            let config = config.clone();
            let cancel_token = cancel_token.clone();
            runtime.spawn_primary_task(move || {
                Box::pin(accept_loop(
                    listener.try_clone(),
                    cancel_token.clone(),
                    config.clone(),
                    buffer_sizes,
                    http3_alt_svc,
                ))
            });
        }

        Ok(Self { cancel_token })
    }

    pub(super) fn cancel(&self) {
        self.cancel_token.cancel();
    }
}

/// The observability sink for errors that happen before a host is known.
fn root_observability(server_config: &HttpServerConfig) -> CompositeEventSink {
    resolve_root_observability_sink(
        &server_config.observability_resolver,
        Some(&TraceSampler::new(&server_config.trace_sampling)),
    )
}

/// Logs a listener-level error and counts it in the connection error metric
/// under `stage`.
fn report_listener_error(
    server_config: &HttpServerConfig,
    message: String,
    error_type: &'static str,
    detail: Option<String>,
    stage: &'static str,
) {
    let observability = root_observability(server_config);
    let mut attrs = vec![("error.type", LogAttributeValue::String(error_type.into()))];
    if let Some(detail) = detail {
        attrs.push(("error.message", LogAttributeValue::String(detail)));
    }
    emit_error(&observability, message, attrs);
    emit_connection_error_metric(&observability, "tcp", stage);
}

/// Accepts connections on one primary thread until the listener is cancelled,
/// and serves each on its own task.
#[expect(
    clippy::future_not_send,
    reason = "zincio sockets belong to one thread-per-core runtime and never move between threads"
)]
async fn accept_loop(
    listener: io::Result<std::net::TcpListener>,
    cancel_token: Arc<CancellationToken>,
    config: ConfigArcSwap,
    buffer_sizes: SocketBufferSizes,
    http3_alt_svc: bool,
) {
    let Ok(new_listener) = listener else {
        log_error!("Failed to clone listener");
        return;
    };

    // On Windows, `from_std` would fail with cloned sockets due to IOCP not
    // allowing multiple completion ports for the same socket, so `from_std_poll`
    // is used instead (it uses \Device\Afd, used in zincio async runtime)
    #[cfg(not(windows))]
    let Ok(listener) = zincio::net::TcpListener::from_std(new_listener) else {
        log_error!("Failed to convert listener to zincio");
        return;
    };
    #[cfg(windows)]
    let Ok(listener) = zincio::net::TcpListener::from_std_poll(new_listener) else {
        log_error!("Failed to convert listener to zincio");
        return;
    };

    #[cfg(unix)]
    let mut handle_exhaustion_backoff = std::time::Duration::from_millis(10);
    loop {
        let accept_result = tokio::select! {
            res = listener.accept() => res,
            () = cancel_token.cancelled() => {
                return;
            }
        };
        let socket = match accept_result {
            Ok((socket, _)) => {
                #[cfg(unix)]
                {
                    handle_exhaustion_backoff = std::time::Duration::from_millis(10);
                }
                socket
            }
            Err(err) => {
                report_listener_error(
                    &config.load(),
                    format!("Failed to accept connection: {err}"),
                    "tcp_accept_error",
                    Some(err.to_string()),
                    "accept",
                );
                // EMFILE: out of file descriptors. Back off so the loop does
                // not spin until descriptors are freed.
                #[cfg(unix)]
                if err.raw_os_error() == Some(24) {
                    zincio::time::sleep(handle_exhaustion_backoff).await;
                    handle_exhaustion_backoff = handle_exhaustion_backoff
                        .saturating_mul(2)
                        .min(std::time::Duration::from_secs(1));
                }
                continue;
            }
        };
        // Disabling Nagle is a latency tweak; the connection works without it.
        let _nodelay_result = socket.set_nodelay(true);

        // Set TCP buffer sizes on the accepted socket, not just the listener socket.
        // Like the listener's sizes, these are best effort.
        {
            let sock2 = socket2::SockRef::from(&socket);
            if let Some(send_buffer_size) = buffer_sizes.send {
                sock2
                    .set_send_buffer_size(send_buffer_size)
                    .unwrap_or_default();
            }
            if let Some(recv_buffer_size) = buffer_sizes.recv {
                sock2
                    .set_recv_buffer_size(recv_buffer_size)
                    .unwrap_or_default();
            }
        }

        let Ok(socket) = socket.into_poll() else {
            report_listener_error(
                &config.load(),
                "Failed to convert socket to poll-based I/O".to_string(),
                "tcp_socket_setup_error",
                None,
                "socket_setup",
            );
            continue;
        };

        let server_config = config.load_full();
        let connection_cancel_token = cancel_token.clone();
        zincio::spawn_detached(async move {
            let _conn_guard = ConnectionCountGuard::new();
            serve_tcp_connection(
                socket,
                server_config,
                (*connection_cancel_token).clone(),
                http3_alt_svc,
            )
            .await;
        });
    }
}

/// Client and server address log attributes of a TCP connection.
fn tcp_address_attrs(
    remote_addr: SocketAddr,
    local_addr: SocketAddr,
) -> [(&'static str, LogAttributeValue); 4] {
    [
        (
            "client.address",
            LogAttributeValue::String(remote_addr.ip().to_canonical().to_string()),
        ),
        (
            "client.port",
            LogAttributeValue::I64(i64::from(remote_addr.port())),
        ),
        (
            "server.address",
            LogAttributeValue::String(local_addr.ip().to_canonical().to_string()),
        ),
        (
            "server.port",
            LogAttributeValue::I64(i64::from(local_addr.port())),
        ),
    ]
}

/// Logs a connection error with an optional detail and the connection's
/// addresses.
fn report_connection_error(
    observability: &CompositeEventSink,
    message: String,
    error_type: &'static str,
    detail: Option<String>,
    addrs: (SocketAddr, SocketAddr),
) {
    let mut attrs = vec![("error.type", LogAttributeValue::String(error_type.into()))];
    if let Some(detail) = detail {
        attrs.push(("error.message", LogAttributeValue::String(detail)));
    }
    attrs.extend(tcp_address_attrs(addrs.0, addrs.1));
    emit_error(observability, message, attrs);
}

/// Reads the PROXY header when enabled, then the connection's remote and
/// local addresses: from the PROXY header when it carries both, else from
/// the socket. `None` when the connection cannot be served (logged).
#[expect(
    clippy::future_not_send,
    reason = "zincio sockets belong to one thread-per-core runtime and never move between threads"
)]
async fn connection_addresses(
    socket: zincio::net::PollTcpStream,
    server_config: &HttpServerConfig,
) -> Option<(zincio::net::PollTcpStream, SocketAddr, SocketAddr)> {
    // Read PROXY protocol header.
    // The PROXY header arrives before the request, so this
    // comes from the global `http` block or the host block
    // without a hostname for this port.
    let (socket, proxy_client_addr, proxy_server_addr) = if server_config.proxy_protocol_enabled {
        match read_proxy_header(socket).await {
            Ok(header) => header,
            Err(e) => {
                report_listener_error(
                    server_config,
                    format!("Failed to read PROXY protocol header: {e}"),
                    "tcp_proxy_protocol_error",
                    Some(e.to_string()),
                    "proxy_protocol",
                );
                return None;
            }
        }
    } else {
        (socket, None, None)
    };

    // Use PROXY protocol addresses if available, otherwise get from socket
    if let (Some(client), Some(server)) = (proxy_client_addr, proxy_server_addr) {
        return Some((socket, client, server));
    }
    let Ok(remote_addr) = socket.peer_addr() else {
        emit_error(
            &root_observability(server_config),
            "Failed to get remote address",
            vec![(
                "error.type",
                LogAttributeValue::String("tcp_remote_addr_error".into()),
            )],
        );
        return None;
    };
    let Ok(local_addr) = socket.local_addr() else {
        emit_error(
            &root_observability(server_config),
            "Failed to get local address",
            vec![(
                "error.type",
                LogAttributeValue::String("tcp_local_addr_error".into()),
            )],
        );
        return None;
    };
    Some((socket, remote_addr, local_addr))
}

/// Serves one accepted TCP connection: PROXY header, then TLS (when the
/// server has a TLS resolver) or cleartext HTTP.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; connections run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn serve_tcp_connection(
    socket: zincio::net::PollTcpStream,
    server_config: Arc<HttpServerConfig>,
    shutdown_token: CancellationToken,
    http3_alt_svc: bool,
) {
    let Some((socket, remote_addr, local_addr)) =
        connection_addresses(socket, &server_config).await
    else {
        return;
    };
    let ip_observability = resolve_observability_sink(
        &server_config.observability_resolver,
        Some(local_addr.ip()),
        None,
        &CompositeEventSink::with_sampler(
            vec![],
            Some(TraceSampler::new(&server_config.trace_sampling)),
        ),
    );
    let accepted = AcceptedTcp {
        server_config,
        remote_addr,
        local_addr,
        ip_observability,
        shutdown_token,
        http3_alt_svc,
    };
    if accepted.server_config.tls_resolver.is_some() {
        serve_tls(socket, accepted).await;
    } else {
        serve_cleartext(socket, accepted).await;
    }
}

/// An accepted TCP connection with known addresses.
struct AcceptedTcp {
    server_config: Arc<HttpServerConfig>,
    remote_addr: SocketAddr,
    local_addr: SocketAddr,
    /// Observability for the local IP, before a hostname is known.
    ip_observability: CompositeEventSink,
    shutdown_token: CancellationToken,
    http3_alt_svc: bool,
}

impl AcceptedTcp {
    const fn addrs(&self) -> (SocketAddr, SocketAddr) {
        (self.remote_addr, self.local_addr)
    }

    /// A label for log messages, such as `client: 192.0.2.1:1234`.
    fn client_label(&self) -> String {
        format!(
            "client: {}:{}",
            self.remote_addr.ip().to_canonical(),
            self.remote_addr.port()
        )
    }

    /// Observability for the connection's IP and SNI hostname.
    fn host_observability(&self, hinted_hostname: Option<&str>) -> CompositeEventSink {
        resolve_observability_sink(
            &self.server_config.observability_resolver,
            Some(self.local_addr.ip()),
            hinted_hostname,
            &self.ip_observability,
        )
    }

    fn into_connection(
        self,
        hinted_hostname: Option<String>,
        connection_options: HttpConnectionOptions,
        connection_observability: CompositeEventSink,
        tls: Option<NegotiatedTls>,
    ) -> HttpConnection {
        let encrypted = tls.is_some();
        let (peer_identity, tls_params) =
            tls.map_or((None, None), |tls| (tls.peer_identity, Some(tls.params)));
        HttpConnection {
            conn_addr: ConnectionAddr::Tcp {
                remote_address: self.remote_addr,
                local_address: self.local_addr,
            },
            server_config: self.server_config,
            hinted_hostname,
            encrypted,
            connection_options,
            connection_observability,
            shutdown_token: self.shutdown_token,
            http3_alt_svc: self.http3_alt_svc,
            peer_identity,
            tls_params,
        }
    }
}

/// Serves a cleartext connection as h2c or HTTP/1.x, as the connection
/// options allow.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; connections run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn serve_cleartext(socket: zincio::net::PollTcpStream, accepted: AcceptedTcp) {
    let connection_options = resolve_http_connection_options(
        &accepted.server_config.http_connection_options_resolver,
        accepted.local_addr.ip(),
        None,
    );
    let protocols = connection_options.protocols;
    if protocols.http2_cleartext {
        let observability = accepted.ip_observability.clone();
        let connection = accepted.into_connection(None, connection_options, observability, None);
        Box::pin(handle_http2_connection(socket, connection)).await;
    } else if protocols.http1 {
        let observability = accepted.ip_observability.clone();
        let connection = accepted.into_connection(None, connection_options, observability, None);
        Box::pin(handle_http1_connection_zerocopy(socket, connection)).await;
    } else {
        report_connection_error(
            &accepted.ip_observability,
            format!(
                "Plain TCP listener requires HTTP/1.x or h2c support ({})",
                accepted.client_label()
            ),
            "tcp_http1_required",
            None,
            accepted.addrs(),
        );
    }
}

/// Runs the TLS handshake with the certificate resolver chosen by local IP
/// and SNI, then serves HTTP/2 or HTTP/1.x as ALPN negotiated. Without a
/// resolver the handshake is completed with no certificate, so it fails.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; connections run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn serve_tls(socket: zincio::net::PollTcpStream, accepted: AcceptedTcp) {
    let Some(tls_resolver) = accepted.server_config.tls_resolver.clone() else {
        return;
    };
    let start_handshake =
        match tokio_rustls::LazyConfigAcceptor::new(Acceptor::default(), socket.into()).await {
            Ok(start_handshake) => start_handshake,
            Err(e) => {
                report_connection_error(
                    &accepted.ip_observability,
                    format!(
                        "Failed to start TLS handshake ({}) {e}",
                        accepted.client_label()
                    ),
                    "tcp_tls_handshake_error",
                    Some(e.to_string()),
                    accepted.addrs(),
                );
                emit_connection_error_metric(&accepted.ip_observability, "tcp", "tls_handshake");
                return;
            }
        };
    let sni = start_handshake
        .client_hello()
        .server_name()
        .map(std::borrow::ToOwned::to_owned);
    let hinted_hostname = sni.as_deref().and_then(normalize_host_for_lookup);
    let local_ip = accepted.local_addr.ip();
    let resolver = sni.as_deref().map_or_else(
        || tls_resolver.lookup_ip(local_ip),
        |sni| tls_resolver.lookup_ip_and_hostname(local_ip, sni),
    );
    let Some(resolver) = resolver else {
        reject_without_certificate(start_handshake, &accepted, hinted_hostname.as_deref()).await;
        return;
    };

    let handshake_start = Instant::now();
    let handshake_result = resolver.handshake(start_handshake).await;
    let handshake_duration = handshake_start.elapsed();
    let host = hinted_hostname
        .clone()
        .unwrap_or_else(|| "_global".to_string());
    let tls_observability = accepted.host_observability(hinted_hostname.as_deref());
    let tls_stream = match handshake_result {
        Ok(Some(tls_stream)) => tls_stream,
        Ok(None) => return,
        Err(e) => {
            let mut attrs = vec![
                (
                    "error.type",
                    LogAttributeValue::String("tcp_tls_handshake_error".into()),
                ),
                ("error.message", LogAttributeValue::String(e.to_string())),
            ];
            attrs.extend(tcp_address_attrs(accepted.remote_addr, accepted.local_addr));
            let failure = HandshakeFailure {
                observability: &tls_observability,
                transport: "tcp",
                message: format!(
                    "Failed to start TLS handshake ({}): {e}",
                    accepted.client_label()
                ),
                attrs,
                host: &host,
                duration: handshake_duration,
            };
            report_handshake_failure(failure, &e, resolver.as_ref());
            return;
        }
    };

    let negotiated = NegotiatedTls::from_connection(tls_stream.get_ref().1);
    record_handshake_success(&tls_observability, &host, handshake_duration, &negotiated);
    serve_tls_stream(
        tls_stream,
        accepted,
        hinted_hostname,
        negotiated,
        &tls_observability,
    )
    .await;
    emit_connections_active(&tls_observability, &host, -1);
}

/// Serves an established TLS connection as HTTP/2 or HTTP/1.x, as ALPN
/// negotiated and the connection options allow.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; connections run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn serve_tls_stream(
    tls_stream: tokio_rustls::server::TlsStream<ferron_tls::TlsInnerSocket>,
    accepted: AcceptedTcp,
    hinted_hostname: Option<String>,
    negotiated: NegotiatedTls,
    tls_observability: &CompositeEventSink,
) {
    let connection_options = resolve_http_connection_options(
        &accepted.server_config.http_connection_options_resolver,
        accepted.local_addr.ip(),
        hinted_hostname.as_deref(),
    );
    let http2 = negotiated.http2;
    if http2 {
        let connection = accepted.into_connection(
            hinted_hostname,
            connection_options,
            tls_observability.clone(),
            Some(negotiated),
        );
        Box::pin(handle_http2_connection(tls_stream, connection)).await;
    } else if connection_options.protocols.http1 {
        let connection = accepted.into_connection(
            hinted_hostname,
            connection_options,
            tls_observability.clone(),
            Some(negotiated),
        );
        Box::pin(handle_http1_connection(tls_stream, connection)).await;
    } else {
        report_connection_error(
            tls_observability,
            format!(
                "TLS connection did not negotiate a supported HTTP protocol ({})",
                accepted.client_label()
            ),
            "tcp_tls_protocol_error",
            None,
            accepted.addrs(),
        );
    }
}

/// Completes the handshake with a configuration that has no certificate, so
/// the client gets a TLS alert, and logs the failure.
#[expect(
    clippy::future_not_send,
    reason = "zincio sockets belong to one thread-per-core runtime and never move between threads"
)]
async fn reject_without_certificate(
    start_handshake: tokio_rustls::StartHandshake<ferron_tls::TlsInnerSocket>,
    accepted: &AcceptedTcp,
    hinted_hostname: Option<&str>,
) {
    // Construct empty rustls `ServerConfig`
    let Ok(builder) = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions() else {
        return;
    };
    let tls_config = builder
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(NoCertResolver));
    if let Err(e) = start_handshake.into_stream(Arc::new(tls_config)).await {
        report_connection_error(
            &accepted.host_observability(hinted_hostname),
            format!(
                "Failed to start TLS handshake ({}): {e}",
                accepted.client_label()
            ),
            "tcp_tls_handshake_error",
            Some(e.to_string()),
            accepted.addrs(),
        );
    }
}

fn build_tcp_listener(
    address: SocketAddr,
    tcp_buffer_sizes: (Option<usize>, Option<usize>),
    backlog: Option<i32>,
    multipath: bool,
) -> Result<std::net::TcpListener, io::Error> {
    let domain = if address.is_ipv6() {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };

    #[cfg(target_os = "linux")]
    let listener_socket = if multipath {
        match socket2::Socket::new(
            domain,
            socket2::Type::STREAM,
            Some(socket2::Protocol::MPTCP),
        ) {
            Ok(s) => {
                log_info!("MPTCP listener enabled on {}", address);
                s
            }
            Err(e) => {
                log_warn!(
                    "MPTCP requested but unavailable ({}), falling back to standard TCP on {}",
                    e,
                    address
                );
                socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?
            }
        }
    } else {
        socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?
    };

    // STUB: Intentional platform stub. MPTCP is Linux-only, so on other platforms
    // fall back to standard TCP; the full MPTCP implementation is the Linux branch above.
    #[cfg(not(target_os = "linux"))]
    let listener_socket = {
        if multipath {
            log_warn!(
                "MPTCP is not supported on this platform, falling back to standard TCP on {}",
                address
            );
        }
        socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?
    };

    listener_socket
        .set_reuse_address(!cfg!(windows))
        .unwrap_or_default();
    if let Some(send_buffer_size) = tcp_buffer_sizes.0 {
        listener_socket
            .set_send_buffer_size(send_buffer_size)
            .unwrap_or_default();
    }
    if let Some(recv_buffer_size) = tcp_buffer_sizes.1 {
        listener_socket
            .set_recv_buffer_size(recv_buffer_size)
            .unwrap_or_default();
    }
    if address.is_ipv6() {
        listener_socket.set_only_v6(false).unwrap_or_default();
    }

    listener_socket.bind(&address.into())?;
    listener_socket.listen(backlog.unwrap_or(DEFAULT_SOCKET_BACKLOG))?;

    Ok(listener_socket.into())
}
