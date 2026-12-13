use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use ferron_observability::sampler::TraceSampler;
use ferron_observability::{CompositeEventSink, LogAttributeValue};
use quinn::Incoming;
use tokio_util::sync::CancellationToken;
use zincio_http::{Http3, Http3Options, HttpProtocol};

use crate::server::common::{
    build_request_handler, emit_error, normalize_host_for_lookup, resolve_http_connection_options,
    resolve_observability_sink, ConfigArcSwap, ConnectionCountGuard, HttpConnectionOptions,
    NoCertResolver,
};
use crate::server::native_sockets::{
    emit_connection_error_metric, report_transport_error, ConnectionAddr, HttpConnection,
    Transport, TransportErrorKind,
};
use crate::server::sni::CustomSniResolver;
use crate::util::quinn_mt::{QuinnMTChannels, QuinnMTRuntime};

/// Server connection ID length; must match what the CID generator issues
/// and what the router expects when parsing short-header packets.
const SERVER_CID_LEN: usize = 8;

#[derive(Default)]
pub(super) struct QuicTlsSniResolvers {
    pub host: HashMap<IpAddr, CustomSniResolver>,
    pub fallback: Option<CustomSniResolver>,
}

#[derive(Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct QuicTlsResolver {
    host: HashMap<IpAddr, Arc<quinn::ServerConfig>>,
    fallback: Option<Arc<quinn::ServerConfig>>,
}

impl QuicTlsResolver {
    #[inline]
    fn resolve(&self, ip: &IpAddr) -> Option<Arc<quinn::ServerConfig>> {
        self.host.get(ip).cloned().or_else(|| self.fallback.clone())
    }
}

impl TryFrom<QuicTlsSniResolvers> for QuicTlsResolver {
    type Error = Box<dyn std::error::Error>;

    #[inline]
    fn try_from(value: QuicTlsSniResolvers) -> Result<Self, Self::Error> {
        let host = value
            .host
            .into_iter()
            .map(|(ip, resolver)| {
                let mut rustls_config = rustls::ServerConfig::builder_with_provider(Arc::new(
                    rustls::crypto::aws_lc_rs::default_provider(),
                ))
                .with_safe_default_protocol_versions()?
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(resolver));
                rustls_config.max_early_data_size = u32::MAX;
                rustls_config.alpn_protocols.insert(0, b"h3-29".to_vec());
                rustls_config.alpn_protocols.insert(0, b"h3".to_vec());

                let quinn_crypto_config: quinn::crypto::rustls::QuicServerConfig =
                    rustls_config.try_into()?;
                let server_config = quinn::ServerConfig::with_crypto(Arc::new(quinn_crypto_config));
                Ok((ip, Arc::new(server_config)))
            })
            .collect::<Result<HashMap<_, _>, Self::Error>>()?;

        let fallback = if let Some(resolver) = value.fallback {
            let mut rustls_config = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(resolver));
            rustls_config.max_early_data_size = u32::MAX;
            rustls_config.alpn_protocols.insert(0, b"h3-29".to_vec());
            rustls_config.alpn_protocols.insert(0, b"h3".to_vec());

            let quinn_crypto_config: quinn::crypto::rustls::QuicServerConfig =
                rustls_config.try_into()?;
            Some(Arc::new(quinn::ServerConfig::with_crypto(Arc::new(
                quinn_crypto_config,
            ))))
        } else {
            None
        };

        Ok(Self { host, fallback })
    }
}

pub(super) struct QuicListenerHandle {
    cancel_token: Arc<CancellationToken>,
}

impl QuicListenerHandle {
    /// Binds a UDP socket on each address and starts one quinn endpoint for
    /// it on every primary runtime thread.
    ///
    /// # Errors
    ///
    /// Returns the error of binding a UDP socket, or the first error of
    /// setting up an endpoint on a primary thread.
    pub(super) fn new(
        address: &[SocketAddr],
        config: &ConfigArcSwap,
        runtime: &mut ferron_core::runtime::Runtime,
    ) -> Result<Self, std::io::Error> {
        let cancel_token = Arc::new(CancellationToken::new());
        for address in address {
            let udp_socket = bind_udp_socket(*address)?;
            ferron_core::log_info!("HTTP/3 server listening on {address}");
            // Fan a single UDP socket out to one independent quinn endpoint per
            // primary (per-CPU) thread. QuinnMTRuntime routes each datagram to the
            // endpoint that owns the connection; the CID generator below makes sure
            // the server connection IDs it issues route back to the same endpoint.
            // `spawn_primary_task_on` pins exactly one endpoint to each primary
            // thread, so the number of endpoints must match the thread count.
            let endpoint_count = runtime.primary_thread_count();
            let channels = QuinnMTChannels::new(endpoint_count, SERVER_CID_LEN);

            let (listen_error_tx, mut listen_error_rx) =
                tokio::sync::mpsc::unbounded_channel::<Option<io::Error>>();

            for id in 0..endpoint_count {
                let udp_socket = match udp_socket.try_clone() {
                    Ok(udp_socket) => udp_socket,
                    Err(error) => {
                        listen_error_tx
                            .send(Some(io::Error::other(format!(
                                "Failed to clone UDP socket for HTTP/3 endpoint {id}: {error}"
                            ))))
                            .unwrap_or_default();
                        continue;
                    }
                };
                let quinn_runtime = Arc::new(QuinnMTRuntime::new(
                    zincio_quinn::ZincioRuntime,
                    channels.clone(),
                    id,
                ));
                let config = config.clone();
                let cancel_token = cancel_token.clone();
                let listen_error_tx = listen_error_tx.clone();
                let address = *address;

                runtime.spawn_primary_task_on(id, move || {
                    let config = config.clone();
                    let cancel_token = cancel_token.clone();
                    let listen_error_tx = listen_error_tx.clone();
                    let udp_socket = udp_socket.try_clone();
                    let quinn_runtime = quinn_runtime.clone();
                    Box::pin(async move {
                        // The endpoint registers its socket with the runtime of
                        // the thread that polls this future, so it is built here.
                        let endpoint = udp_socket
                            .map_err(|err| {
                                io::Error::other(format!("Cannot listen to HTTP/3 port: {err}"))
                            })
                            .and_then(|udp_socket| build_endpoint(udp_socket, quinn_runtime));
                        match endpoint {
                            Ok(endpoint) => {
                                run_endpoint(endpoint, config, cancel_token, address).await;
                            }
                            Err(error) => {
                                listen_error_tx.send(Some(error)).unwrap_or_default();
                            }
                        }
                    })
                });
            }

            listen_error_tx.send(None).unwrap_or_default();
            if let Some(error) = listen_error_rx.blocking_recv().unwrap_or(None) {
                return Err(error);
            }
        }

        Ok(Self { cancel_token })
    }

    #[inline]
    pub(super) fn cancel(&self) {
        self.cancel_token.cancel();
    }
}

/// Builds the quinn endpoint of one primary thread on `udp_socket`. Its
/// default server configuration has no certificate; connections are
/// accepted with the configuration chosen per local IP.
fn build_endpoint(
    udp_socket: std::net::UdpSocket,
    quinn_runtime: Arc<QuinnMTRuntime<zincio_quinn::ZincioRuntime>>,
) -> io::Result<quinn::Endpoint> {
    let rustls_server_config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|error| {
        io::Error::other(format!(
            "Failed to create Rustls ServerConfig builder: {error}"
        ))
    })?
    .with_no_client_auth()
    .with_cert_resolver(Arc::new(NoCertResolver));
    let quinn_crypto_config: quinn::crypto::rustls::QuicServerConfig =
        rustls_server_config.try_into().map_err(|error| {
            io::Error::other(format!("Failed to create Quinn crypto config: {error}"))
        })?;
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quinn_crypto_config));

    // Use BBR to optimize for high-latency network links
    let mut transport_config = quinn::TransportConfig::default();
    transport_config
        .congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
    // See https://blog.litespeedtech.com/2020/10/19/improve-performance-with-dplpmtud/
    // Quinn already supports DPLPMTUD, but we set an upper bound to avoid fragmentation,
    // and because LiteSpeed's benchmarks demonstrate faster timing with upper bound
    // of 4096 vs. the default of 1472.
    let mut mtu_config = quinn::MtuDiscoveryConfig::default();
    mtu_config.upper_bound(4096);
    transport_config.mtu_discovery_config(Some(mtu_config));

    server_config.transport_config(Arc::new(transport_config));

    let mut endpoint_config = quinn::EndpointConfig::default();
    let cid_runtime = Arc::clone(&quinn_runtime);
    endpoint_config.cid_generator(move || Box::new(cid_runtime.cid_generator()));

    quinn::Endpoint::new(
        endpoint_config,
        Some(server_config),
        udp_socket,
        quinn_runtime,
    )
    .map_err(|err| io::Error::other(format!("Cannot listen to HTTP/3 port: {err}")))
}

/// Accepts connections on one endpoint until the listener is cancelled,
/// then waits for the endpoint's connections to close.
#[inline]
async fn run_endpoint(
    endpoint: quinn::Endpoint,
    config: ConfigArcSwap,
    cancel_token: Arc<CancellationToken>,
    address: SocketAddr,
) {
    while let Some(incoming) = tokio::select! {
        incoming = endpoint.accept() => incoming,
        () = cancel_token.cancelled() => None,
    } {
        let server_config = config.load_full();
        let shutdown_token = (*cancel_token).clone();
        zincio::spawn_detached(async move {
            let _conn_guard = ConnectionCountGuard::new();
            serve_quic_connection(incoming, server_config, shutdown_token, address).await;
        });
    }

    endpoint.wait_idle().await;
}

/// Completes the QUIC handshake of one incoming connection and serves it
/// as HTTP/3.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; connections run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn serve_quic_connection(
    incoming: Incoming,
    server_config: Arc<super::common::HttpServerConfig>,
    shutdown_token: CancellationToken,
    address: SocketAddr,
) {
    let local_ip = incoming.local_ip().unwrap_or_else(|| address.ip());
    let local_addr = SocketAddr::new(local_ip, address.port());

    let quic_resolver = server_config.quic_tls_resolver.clone().unwrap_or_default();
    let tls_config = quic_resolver.resolve(&address.ip());
    let ip_observability = resolve_observability_sink(
        &server_config.observability_resolver,
        Some(local_addr.ip()),
        None,
        &CompositeEventSink::with_sampler(
            vec![],
            Some(TraceSampler::new(&server_config.trace_sampling)),
        ),
    );

    let encrypted = tls_config.is_some();
    let connection = match accept_quic(incoming, tls_config).await {
        Ok(conn) => conn,
        Err(error) => {
            emit_error(
                &ip_observability,
                format!("Failed to accept HTTP/3 connection: {error}"),
                vec![
                    (
                        "error.type",
                        LogAttributeValue::String("quic_accept_error".into()),
                    ),
                    (
                        "error.message",
                        LogAttributeValue::String(error.to_string()),
                    ),
                ],
            );
            emit_connection_error_metric(&ip_observability, "quic", "http3_accept");
            return;
        }
    };

    let sni = connection.handshake_data().and_then(|data| {
        data.downcast_ref::<quinn::crypto::rustls::HandshakeData>()
            .and_then(|data| data.server_name.clone())
    });
    let peer_identity = connection.peer_identity().and_then(|data| {
        data.downcast_ref::<Vec<rustls::pki_types::CertificateDer<'static>>>()
            .filter(|v| !v.is_empty())
            .cloned()
    });
    let hinted_hostname = sni.as_deref().and_then(normalize_host_for_lookup);

    let tls_observability = resolve_observability_sink(
        &server_config.observability_resolver,
        Some(local_addr.ip()),
        hinted_hostname.as_deref(),
        &ip_observability,
    );
    let connection_options = resolve_http_connection_options(
        &server_config.http_connection_options_resolver,
        local_addr.ip(),
        hinted_hostname.as_deref(),
    );
    let http_connection = HttpConnection {
        conn_addr: ConnectionAddr::Tcp {
            remote_address: connection.remote_address(),
            local_address: local_addr,
        },
        server_config,
        hinted_hostname,
        encrypted,
        connection_options,
        connection_observability: tls_observability,
        shutdown_token,
        http3_alt_svc: false,
        peer_identity,
        tls_params: None,
    };
    handle_http3_connection(connection, http_connection).await;
}

async fn accept_quic(
    incoming: Incoming,
    server_config: Option<Arc<quinn::ServerConfig>>,
) -> Result<quinn::Connection, Box<dyn std::error::Error>> {
    if let Some(server_config) = server_config {
        Ok(incoming.accept_with(server_config)?.await?)
    } else {
        Ok(incoming.accept()?.await?)
    }
}

#[inline]
fn bind_udp_socket(address: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let listener_socket2 = socket2::Socket::new(
        if address.is_ipv6() {
            socket2::Domain::IPV6
        } else {
            socket2::Domain::IPV4
        },
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;

    listener_socket2
        .set_reuse_address(!cfg!(windows))
        .unwrap_or_default();
    if address.is_ipv6() {
        listener_socket2.set_only_v6(false).unwrap_or_default();
    }

    // Bind the socket to the address
    listener_socket2.bind(&address.into())?;

    // Wrap the socket into a UdpSocket
    Ok(listener_socket2.into())
}

#[inline]
fn build_http3_options(connection_options: &HttpConnectionOptions) -> Http3Options {
    let mut options = Http3Options::default();
    if let Some(qpack_max_table_capacity) = connection_options.h3.qpack_max_table_capacity {
        options = options.qpack_max_table_capacity(qpack_max_table_capacity);
    }
    if let Some(qpack_blocked_streams) = connection_options.h3.qpack_blocked_streams {
        options = options.qpack_blocked_streams(qpack_blocked_streams);
    }
    if let Some(max_field_section_size) = connection_options.h3.max_field_section_size {
        options = options.max_field_section_size(Some(max_field_section_size));
    }
    options = options.enable_connect_protocol(connection_options.h3.enable_connect_protocol);
    options
}

/// Serves HTTP/3 on an established QUIC connection until it ends.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; connections run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn handle_http3_connection(conn: quinn::Connection, connection: HttpConnection) {
    let graceful_shutdown = CancellationToken::new();
    let (handler_state, mut driver) = connection.into_parts();
    driver.transport = Transport::Quic;
    let stream_error_observability = handler_state.connection_observability.clone();
    let stream_error_addr = driver.conn_addr.clone();
    let connection_future = Http3::new(
        zincio_http::quinn::Connection::new(conn),
        build_http3_options(&driver.connection_options),
    )
    .graceful_shutdown_token(graceful_shutdown.clone())
    .stream_error_callback(move |error: std::io::Error| {
        report_transport_error(
            &stream_error_observability,
            (&stream_error_addr, Transport::Quic),
            &error,
            "HTTP/3",
            TransportErrorKind::Stream,
        );
    })
    .handle(build_request_handler(handler_state.clone()));
    Box::pin(driver.run(
        connection_future,
        &graceful_shutdown,
        &handler_state.connection_observability,
        "HTTP/3",
    ))
    .await;
}
