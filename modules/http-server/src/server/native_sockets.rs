use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use ferron_observability::{
    CompositeEventSink, Event, LogAttributeValue, MetricAttributeValue, MetricEvent, MetricType,
    MetricValue,
};
use ferron_tls::TlsConnectionParams;
use tokio_util::sync::CancellationToken;
use zincio_http::{Http1, Http1Options, Http2, Http2Options, HttpProtocol};

use super::common::{
    build_request_handler, emit_error, resolve_host_control_plane_metadata,
    resolve_host_control_plane_span_links, HttpConnectionOptions, HttpServerConfig,
    RequestHandlerFuture, RequestHandlerState,
};

// Backlog size of -1 is supported on macOS, *BSD and Windows (Winsock)
#[cfg(any(
    windows,
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
))]
pub(super) const DEFAULT_SOCKET_BACKLOG: i32 = -1;
// Otherwise, use the default backlog size of 4096
#[cfg(not(any(
    windows,
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
)))]
pub(super) const DEFAULT_SOCKET_BACKLOG: i32 = 4096;

/// Distinguishes TCP connections (with peer/listen addresses) from Unix domain
/// socket connections (with a filesystem path).
#[derive(Clone, Debug)]
pub(super) enum ConnectionAddr {
    Tcp {
        remote_address: SocketAddr,
        local_address: SocketAddr,
    },
    #[cfg_attr(
        not(unix),
        expect(
            dead_code,
            reason = "only the Unix listener creates Unix socket connections"
        )
    )]
    Unix { unix_socket_path: PathBuf },
}

impl ConnectionAddr {
    const fn local_ip(&self) -> Option<std::net::IpAddr> {
        match self {
            Self::Tcp { local_address, .. } => Some(local_address.ip()),
            Self::Unix { .. } => None,
        }
    }
}

#[inline]
pub(super) fn emit_connection_error_metric(
    observability: &CompositeEventSink,
    transport: &'static str,
    stage: &'static str,
) {
    observability.emit(Event::Metric(MetricEvent {
        name: "ferron.http.server.connection_errors",
        attributes: vec![
            (
                "network.transport",
                MetricAttributeValue::StaticStr(transport),
            ),
            (
                "ferron.connection.stage",
                MetricAttributeValue::StaticStr(stage),
            ),
        ],
        ty: MetricType::Counter,
        value: MetricValue::U64(1),
        unit: Some("{error}"),
        description: Some("Number of connection lifecycle errors by transport and stage."),
        trace_context: None,
    }));
}

#[inline]
fn build_http1_options(connection_options: &HttpConnectionOptions) -> Http1Options {
    Http1Options::default().enable_early_hints(connection_options.h1_enable_early_hints)
}

#[inline]
fn build_http2_options(connection_options: &HttpConnectionOptions) -> Http2Options {
    let mut options = Http2Options::default();
    if let Some(initial_window_size) = connection_options.h2.initial_window_size {
        options = options.initial_connection_window_size(initial_window_size);
        options = options.initial_stream_window_size(initial_window_size);
    }
    if let Some(max_frame_size) = connection_options.h2.max_frame_size {
        options = options.max_frame_size(max_frame_size);
    }
    if let Some(max_concurrent_streams) = connection_options.h2.max_concurrent_streams {
        options = options.max_concurrent_streams(max_concurrent_streams);
    }
    if let Some(max_header_list_size) = connection_options.h2.max_header_list_size {
        options = options.max_header_list_size(max_header_list_size);
    }
    options = options.enable_connect_protocol(connection_options.h2.enable_connect_protocol);
    options
}

#[inline]
fn build_bad_request_handler(
    state: std::rc::Rc<RequestHandlerState>,
) -> impl Fn(bool) -> RequestHandlerFuture {
    move |is_timeout: bool| {
        let state = std::rc::Rc::clone(&state);
        Box::pin(async move {
            let request_observability = state.connection_observability.clone();
            Ok(crate::handler::bad_request_handler(
                is_timeout,
                crate::handler::RejectedConnection {
                    local_address: state.local_address,
                    remote_address: state.remote_address,
                    unix_socket_path: state.unix_socket_path.clone(),
                    error_pipeline: &state.error_pipeline,
                    events: request_observability,
                    control_plane_metadata: state.host_control_plane_metadata.clone(),
                    control_plane_span_links: state.host_control_plane_span_links.clone(),
                },
            )
            .await)
        })
    }
}

/// What a completed TLS handshake negotiated.
pub(super) struct NegotiatedTls {
    /// The client certificate chain, when the client sent one.
    pub(super) peer_identity: Option<Vec<rustls::pki_types::CertificateDer<'static>>>,
    /// Whether ALPN selected HTTP/2.
    pub(super) http2: bool,
    pub(super) params: TlsConnectionParams,
}

/// A failed TLS handshake, to log and count.
pub(super) struct HandshakeFailure<'a> {
    pub(super) observability: &'a CompositeEventSink,
    /// `tcp` or `unix`, for the connection error metric.
    pub(super) transport: &'static str,
    pub(super) message: String,
    pub(super) attrs: Vec<(&'static str, LogAttributeValue)>,
    /// The SNI hostname, or `_global`.
    pub(super) host: &'a str,
    pub(super) duration: std::time::Duration,
}

/// Logs a failed TLS handshake and records the error and handshake metrics.
/// When the error mentions resolution, the resolver's background error (for
/// example a failed certificate fetch) is added as the possible cause.
pub(super) fn report_handshake_failure(
    mut failure: HandshakeFailure<'_>,
    error: &std::io::Error,
    resolver: &dyn ferron_tls::TlsResolver,
) {
    let lowercase_error = error.to_string().to_lowercase();
    if lowercase_error.contains("resolve") || lowercase_error.contains("resolution") {
        if let Some(possible_cause) = resolver.get_tls_background_error() {
            failure.message.push_str("\nPossible cause: ");
            failure.message.push_str(&possible_cause);
            failure.attrs.push((
                "ferron.error.possible_cause",
                LogAttributeValue::String(possible_cause),
            ));
        }
    }
    let observability = failure.observability;
    emit_error(observability, failure.message, failure.attrs);
    emit_connection_error_metric(observability, failure.transport, "tls_handshake");
    ferron_tls::observability::emit_handshake_duration(
        observability,
        failure.host,
        failure.duration,
        "unknown",
        "unknown",
        "error",
    );
    ferron_tls::observability::emit_handshake_total(observability, failure.host, "error");
}

/// Records a completed handshake and counts the connection as active. The
/// caller counts it down when the connection ends.
pub(super) fn record_handshake_success(
    observability: &CompositeEventSink,
    host: &str,
    duration: std::time::Duration,
    negotiated: &NegotiatedTls,
) {
    ferron_tls::observability::emit_handshake_duration(
        observability,
        host,
        duration,
        &negotiated.params.protocol_version,
        &negotiated.params.cipher_suite,
        "success",
    );
    ferron_tls::observability::emit_handshake_total(observability, host, "success");
    ferron_tls::observability::emit_connections_active(observability, host, 1);
}

impl NegotiatedTls {
    pub(super) fn from_connection(connection: &rustls::ServerConnection) -> Self {
        Self {
            peer_identity: connection
                .peer_certificates()
                .filter(|c| !c.is_empty())
                .map(<[rustls::pki_types::CertificateDer<'_>]>::to_vec),
            http2: connection.alpn_protocol() == Some(b"h2".as_slice()),
            params: TlsConnectionParams {
                protocol_version: connection
                    .protocol_version()
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown")
                    .replace('_', "."),
                cipher_suite: connection
                    .negotiated_cipher_suite()
                    .map(|cs| cs.suite())
                    .and_then(|cs| cs.as_str())
                    .unwrap_or("unknown")
                    .to_string(),
            },
        }
    }
}

/// An accepted connection, after any PROXY header and TLS handshake, and
/// everything it is served with.
pub(super) struct HttpConnection {
    pub conn_addr: ConnectionAddr,
    /// The server configuration current when the connection was accepted.
    pub server_config: Arc<HttpServerConfig>,
    /// Hostname from TLS SNI, normalized for lookups.
    pub hinted_hostname: Option<String>,
    pub encrypted: bool,
    pub connection_options: HttpConnectionOptions,
    pub connection_observability: CompositeEventSink,
    /// Cancelled when the listener shuts down.
    pub shutdown_token: CancellationToken,
    pub http3_alt_svc: bool,
    pub peer_identity: Option<Vec<rustls::pki_types::CertificateDer<'static>>>,
    pub tls_params: Option<TlsConnectionParams>,
}

/// The transport a connection arrived on, for error types in logs.
#[derive(Clone, Copy)]
pub(super) enum Transport {
    Tcp,
    Unix,
    Quic,
}

impl Transport {
    /// The `error.type` log attribute for a connection or stream (`kind`)
    /// error.
    const fn error_type(self, kind: TransportErrorKind) -> &'static str {
        match (self, kind) {
            (Self::Tcp, TransportErrorKind::Stream) => "tcp_stream_error",
            (Self::Unix, TransportErrorKind::Stream) => "unix_stream_error",
            (Self::Quic, TransportErrorKind::Stream) => "quic_stream_error",
            (Self::Tcp, TransportErrorKind::Connection) => "tcp_connection_error",
            (Self::Unix, TransportErrorKind::Connection) => "unix_connection_error",
            (Self::Quic, TransportErrorKind::Connection) => "quic_connection_error",
        }
    }
}

/// Whether an error ended the whole connection or one stream of it.
#[derive(Clone, Copy)]
pub(super) enum TransportErrorKind {
    Connection,
    Stream,
}

impl TransportErrorKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Connection => "connection",
            Self::Stream => "stream",
        }
    }
}

/// What drives a connection once its request handler state is built.
pub(super) struct ConnectionDriver {
    pub(super) conn_addr: ConnectionAddr,
    pub(super) connection_options: HttpConnectionOptions,
    shutdown_token: CancellationToken,
    reload_token: CancellationToken,
    pub(super) transport: Transport,
}

impl HttpConnection {
    /// Splits the connection into the shared request handler state and what
    /// drives the connection.
    pub(super) fn into_parts(self) -> (std::rc::Rc<RequestHandlerState>, ConnectionDriver) {
        let Self {
            conn_addr,
            server_config,
            hinted_hostname,
            encrypted,
            connection_options,
            connection_observability,
            shutdown_token,
            http3_alt_svc,
            peer_identity,
            tls_params,
        } = self;
        let (local_address, remote_address, unix_socket_path) = match &conn_addr {
            ConnectionAddr::Tcp {
                remote_address,
                local_address,
            } => (Some(*local_address), Some(*remote_address), None),
            ConnectionAddr::Unix { unix_socket_path } => {
                (None, None, Some(unix_socket_path.clone()))
            }
        };
        let observability_resolver = Arc::clone(&server_config.observability_resolver);
        let host_control_plane_metadata = resolve_host_control_plane_metadata(
            &observability_resolver,
            conn_addr.local_ip(),
            hinted_hostname.as_deref(),
        );
        let host_control_plane_span_links = resolve_host_control_plane_span_links(
            &observability_resolver,
            conn_addr.local_ip(),
            hinted_hostname.as_deref(),
        );
        let connection_trace_sampler = connection_observability.trace_sampler().cloned();
        let state = std::rc::Rc::new(RequestHandlerState {
            pipeline: Arc::clone(&server_config.pipeline),
            file_pipeline: Arc::clone(&server_config.file_pipeline),
            error_pipeline: Arc::clone(&server_config.error_pipeline),
            config_resolver: Arc::clone(&server_config.config_resolver),
            connection_observability,
            observability_resolver,
            trace_settings_resolver: Arc::clone(&server_config.trace_settings_resolver),
            connection_trace_sampler,
            local_address,
            remote_address,
            unix_socket_path,
            hinted_hostname,
            encrypted,
            https_port: server_config.https_port,
            http3_alt_svc,
            timeout_duration: connection_options.timeout,
            peer_identity,
            tls_params,
            host_control_plane_metadata,
            host_control_plane_span_links,
        });
        let transport = match &conn_addr {
            ConnectionAddr::Tcp { .. } => Transport::Tcp,
            ConnectionAddr::Unix { .. } => Transport::Unix,
        };
        let driver = ConnectionDriver {
            transport,
            conn_addr,
            connection_options,
            shutdown_token,
            reload_token: server_config.reload_token.clone(),
        };
        (state, driver)
    }
}

impl ConnectionDriver {
    /// Runs the connection until it ends. When the listener shuts down or the
    /// configuration reloads, the connection is shut down gracefully and
    /// still awaited. A connection error is logged with `protocol` (such as
    /// `"HTTP/1"`) in the message.
    pub(super) async fn run<F, E>(
        &self,
        connection_future: F,
        graceful_shutdown: &CancellationToken,
        observability: &CompositeEventSink,
        protocol: &str,
    ) where
        F: std::future::Future<Output = Result<(), E>>,
        E: std::fmt::Display,
    {
        let mut connection_future = std::pin::pin!(connection_future);
        let connection_result = tokio::select! {
            result = &mut connection_future => result,
            () = self.shutdown_token.cancelled() => {
                graceful_shutdown.cancel();
                connection_future.await
            }
            () = self.reload_token.cancelled() => {
                graceful_shutdown.cancel();
                connection_future.await
            }
        };

        if let Err(error) = connection_result {
            report_transport_error(
                observability,
                (&self.conn_addr, self.transport),
                &error,
                protocol,
                TransportErrorKind::Connection,
            );
        }
    }
}

/// Logs an error of a connection or stream (`kind`) with the client or the
/// Unix socket path.
pub(super) fn report_transport_error(
    observability: &CompositeEventSink,
    (conn_addr, transport): (&ConnectionAddr, Transport),
    error: &impl std::fmt::Display,
    protocol: &str,
    kind: TransportErrorKind,
) {
    let error_type = transport.error_type(kind);
    let kind = kind.as_str();
    let error_msg = match conn_addr {
        ConnectionAddr::Tcp { remote_address, .. } => {
            let client_ip = remote_address.ip().to_canonical();
            let client_port = remote_address.port();
            format!("{protocol} {kind} error (client: {client_ip}:{client_port}): {error}")
        }
        ConnectionAddr::Unix { unix_socket_path } => {
            format!(
                "{protocol} {kind} error on unix:{}: {error}",
                unix_socket_path.display()
            )
        }
    };
    emit_error(
        observability,
        error_msg,
        connection_error_attrs(conn_addr, error, error_type),
    );
}

/// Format connection-error log attributes based on the transport type.
fn connection_error_attrs(
    conn_addr: &ConnectionAddr,
    error: &impl std::fmt::Display,
    error_type: &'static str,
) -> Vec<(&'static str, LogAttributeValue)> {
    let mut attrs = vec![
        ("error.type", LogAttributeValue::String(error_type.into())),
        (
            "error.message",
            LogAttributeValue::String(error.to_string()),
        ),
    ];
    match conn_addr {
        ConnectionAddr::Tcp {
            remote_address,
            local_address,
        } => {
            attrs.push((
                "client.address",
                LogAttributeValue::String(remote_address.ip().to_canonical().to_string()),
            ));
            attrs.push((
                "client.port",
                LogAttributeValue::I64(i64::from(remote_address.port())),
            ));
            attrs.push((
                "server.address",
                LogAttributeValue::String(local_address.ip().to_canonical().to_string()),
            ));
            attrs.push((
                "server.port",
                LogAttributeValue::I64(i64::from(local_address.port())),
            ));
        }
        ConnectionAddr::Unix { unix_socket_path } => {
            attrs.push((
                "server.address",
                LogAttributeValue::String(unix_socket_path.display().to_string()),
            ));
        }
    }
    attrs
}

/// Serves an HTTP/1.x connection.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; connections run on the thread-per-core runtime, so the future never crosses threads"
)]
#[inline]
pub(super) async fn handle_http1_connection<S>(socket: S, connection: HttpConnection)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + 'static,
{
    let graceful_shutdown = CancellationToken::new();
    let (handler_state, driver) = connection.into_parts();
    let connection_future = Http1::new(socket, build_http1_options(&driver.connection_options))
        .graceful_shutdown_token(graceful_shutdown.clone())
        .handle_with_error_fn(
            build_request_handler(handler_state.clone()),
            build_bad_request_handler(handler_state.clone()),
        );
    driver
        .run(
            connection_future,
            &graceful_shutdown,
            &handler_state.connection_observability,
            "HTTP/1",
        )
        .await;
}

/// Serves an HTTP/1.x connection. Zero-copy sending is not available on
/// this platform, so this is [`handle_http1_connection`].
#[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; connections run on the thread-per-core runtime, so the future never crosses threads"
)]
#[inline]
pub(super) async fn handle_http1_connection_zerocopy<S>(socket: S, connection: HttpConnection)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + 'static,
{
    handle_http1_connection(socket, connection).await;
}

/// Serves an HTTP/1.x connection with zero-copy sending of file bodies.
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; connections run on the thread-per-core runtime, so the future never crosses threads"
)]
#[inline]
pub(super) async fn handle_http1_connection_zerocopy<S>(socket: S, connection: HttpConnection)
where
    for<'a> S: tokio::io::AsyncRead
        + tokio::io::AsyncWrite
        + zincio::io::AsInnerRawHandle<'a>
        + Unpin
        + 'static,
{
    let graceful_shutdown = CancellationToken::new();
    let (handler_state, driver) = connection.into_parts();
    let connection_future = Http1::new(socket, build_http1_options(&driver.connection_options))
        .graceful_shutdown_token(graceful_shutdown.clone())
        .zerocopy()
        .handle_with_error_fn(
            build_request_handler(handler_state.clone()),
            build_bad_request_handler(handler_state.clone()),
        );
    driver
        .run(
            connection_future,
            &graceful_shutdown,
            &handler_state.connection_observability,
            "HTTP/1",
        )
        .await;
}

/// Serves an HTTP/2 connection (over TLS or cleartext).
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; connections run on the thread-per-core runtime, so the future never crosses threads"
)]
#[inline]
pub(super) async fn handle_http2_connection<S>(socket: S, connection: HttpConnection)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + 'static,
{
    let graceful_shutdown = CancellationToken::new();
    let (handler_state, driver) = connection.into_parts();
    let stream_error_observability = handler_state.connection_observability.clone();
    let stream_error_addr = driver.conn_addr.clone();
    let transport = driver.transport;
    let connection_future = Http2::new(socket, build_http2_options(&driver.connection_options))
        .graceful_shutdown_token(graceful_shutdown.clone())
        .stream_error_callback(move |error: std::io::Error| {
            report_transport_error(
                &stream_error_observability,
                (&stream_error_addr, transport),
                &error,
                "HTTP/2",
                TransportErrorKind::Stream,
            );
        })
        .handle_with_error_fn(
            build_request_handler(handler_state.clone()),
            build_bad_request_handler(handler_state.clone()),
        );
    driver
        .run(
            connection_future,
            &graceful_shutdown,
            &handler_state.connection_observability,
            "HTTP/2",
        )
        .await;
}
