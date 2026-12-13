//! Unix domain socket listener and connection handling (Unix only)

use std::collections::HashMap;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ferron_core::config::{ServerConfigurationInterpolatedStringPart, ServerConfigurationValue};
use ferron_core::runtime::Runtime;
use ferron_core::{log_error, log_info, log_warn};
use ferron_observability::sampler::TraceSampler;
use ferron_observability::{CompositeEventSink, LogAttributeValue};
use ferron_tls::observability::emit_connections_active;
use rustls::server::Acceptor;
use tokio_util::sync::CancellationToken;

use crate::server::tls_resolve::RadixTree;

use super::common::{
    emit_error, normalize_host_for_lookup, resolve_observability_sink,
    resolve_root_observability_sink, ConfigArcSwap, ConnectionCountGuard, HttpConnectionOptions,
    HttpServerConfig, NoCertResolver,
};
use super::native_sockets::{
    emit_connection_error_metric, handle_http1_connection, handle_http1_connection_zerocopy,
    handle_http2_connection, record_handshake_success, report_handshake_failure, ConnectionAddr,
    HandshakeFailure, HttpConnection, NegotiatedTls, DEFAULT_SOCKET_BACKLOG,
};

#[derive(Clone, Debug)]
pub struct UnixListenerOptions {
    pub path: PathBuf,
    pub backlog: Option<i32>,
    pub mode: Option<u32>,
    pub owner: Option<String>,
    pub group: Option<String>,
}

pub struct UnixListenerHandle {
    cancel_token: Arc<CancellationToken>,
    path: PathBuf,
}

impl UnixListenerHandle {
    /// Binds the Unix socket and starts an accept loop for it on every
    /// primary runtime thread.
    ///
    /// # Errors
    ///
    /// Returns an error when the path exists and is not a socket, or when
    /// creating, binding, listening on or setting the mode of the socket
    /// fails.
    pub fn new(
        options: &UnixListenerOptions,
        http3_alt_svc: bool,
        config: &ConfigArcSwap,
        runtime: &mut Runtime,
    ) -> Result<Self, io::Error> {
        let std_listener = build_unix_listener(options)?;

        if config.load().tls_resolver.is_some() {
            log_info!("HTTPS server listening on unix:{}", options.path.display());
        } else {
            log_info!("HTTP server listening on unix:{}", options.path.display());
        }

        let cancel_token = Arc::new(CancellationToken::new());
        let config = config.clone();
        let task_cancel_token = cancel_token.clone();
        let path = options.path.clone();

        runtime.spawn_primary_task(move || {
            Box::pin(accept_loop(
                std_listener.try_clone(),
                task_cancel_token.clone(),
                config.clone(),
                path.clone(),
                http3_alt_svc,
            ))
        });

        Ok(Self {
            cancel_token,
            path: options.path.clone(),
        })
    }

    pub fn cancel(&self) {
        self.cancel_token.cancel();
    }
}

impl Drop for UnixListenerHandle {
    fn drop(&mut self) {
        // Best-effort removal is done in the spawned task on cancel; also try here.
        // The file may already be gone, so a failure is expected and ignored.
        let _removed = std::fs::remove_file(&self.path);
    }
}

/// Logs a listener-level error for `unix_path` and counts it in the
/// connection error metric under `stage`.
fn report_listener_error(
    server_config: &HttpServerConfig,
    message: String,
    attrs: Vec<(&'static str, LogAttributeValue)>,
    stage: &'static str,
) {
    let observability = resolve_root_observability_sink(
        &server_config.observability_resolver,
        Some(&TraceSampler::new(&server_config.trace_sampling)),
    );
    emit_error(&observability, message, attrs);
    emit_connection_error_metric(&observability, "unix", stage);
}

/// Accepts connections on one primary thread until the listener is
/// cancelled, then removes the socket file.
#[expect(
    clippy::future_not_send,
    reason = "zincio sockets belong to one thread-per-core runtime and never move between threads"
)]
async fn accept_loop(
    listener: io::Result<std::os::unix::net::UnixListener>,
    cancel_token: Arc<CancellationToken>,
    config: ConfigArcSwap,
    unix_path: PathBuf,
    http3_alt_svc: bool,
) {
    let Ok(new_listener) = listener else {
        log_error!("Failed to clone Unix listener");
        return;
    };
    let Ok(listener) = zincio::net::UnixListener::from_std(new_listener) else {
        log_error!("Failed to convert Unix listener to zincio");
        return;
    };

    let mut handle_exhaustion_backoff = Duration::from_millis(10);
    loop {
        let accept_result = tokio::select! {
            res = listener.accept() => res,
            () = cancel_token.cancelled() => {
                // Another primary thread may have removed the file first.
                let _removed = std::fs::remove_file(&unix_path);
                return;
            }
        };
        let socket = match accept_result {
            Ok((socket, _addr)) => {
                handle_exhaustion_backoff = Duration::from_millis(10);
                socket
            }
            Err(err) => {
                report_listener_error(
                    &config.load(),
                    format!("Failed to accept Unix connection: {err}"),
                    vec![
                        (
                            "error.type",
                            LogAttributeValue::String("unix_accept_error".into()),
                        ),
                        ("error.message", LogAttributeValue::String(err.to_string())),
                        (
                            "server.address",
                            LogAttributeValue::String(unix_path.display().to_string()),
                        ),
                    ],
                    "accept",
                );
                // EMFILE: out of file descriptors. Back off so the loop does
                // not spin until descriptors are freed.
                if err.raw_os_error() == Some(24) {
                    zincio::time::sleep(handle_exhaustion_backoff).await;
                    handle_exhaustion_backoff = handle_exhaustion_backoff
                        .saturating_mul(2)
                        .min(Duration::from_secs(1));
                }
                continue;
            }
        };

        let Ok(socket) = socket.into_poll() else {
            report_listener_error(
                &config.load(),
                "Failed to convert Unix socket to poll-based I/O".to_string(),
                vec![(
                    "error.type",
                    LogAttributeValue::String("unix_socket_setup_error".into()),
                )],
                "socket_setup",
            );
            continue;
        };

        let accepted = AcceptedUnix {
            server_config: config.load_full(),
            unix_path: unix_path.clone(),
            shutdown_token: (*cancel_token).clone(),
            http3_alt_svc,
        };
        zincio::spawn_detached(async move {
            let _conn_guard = ConnectionCountGuard::new();
            serve_unix_connection(socket, accepted).await;
        });
    }
}

/// An accepted Unix socket connection.
struct AcceptedUnix {
    server_config: Arc<HttpServerConfig>,
    unix_path: PathBuf,
    shutdown_token: CancellationToken,
    http3_alt_svc: bool,
}

impl AcceptedUnix {
    fn server_address_attr(&self) -> (&'static str, LogAttributeValue) {
        (
            "server.address",
            LogAttributeValue::String(self.unix_path.display().to_string()),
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
            conn_addr: ConnectionAddr::Unix {
                unix_socket_path: self.unix_path,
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

/// Serves one accepted Unix connection with TLS (when the server has a TLS
/// resolver) or cleartext HTTP.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; connections run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn serve_unix_connection(socket: zincio::net::PollUnixStream, accepted: AcceptedUnix) {
    let ip_observability = resolve_observability_sink(
        &accepted.server_config.observability_resolver,
        None,
        None,
        &CompositeEventSink::with_sampler(
            vec![],
            Some(TraceSampler::new(&accepted.server_config.trace_sampling)),
        ),
    );
    if accepted.server_config.tls_resolver.is_some() {
        serve_tls(socket, accepted, ip_observability).await;
    } else {
        serve_cleartext(socket, accepted, ip_observability).await;
    }
}

/// Serves a cleartext connection as h2c or HTTP/1.x, as the connection
/// options allow.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; connections run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn serve_cleartext(
    socket: zincio::net::PollUnixStream,
    accepted: AcceptedUnix,
    ip_observability: CompositeEventSink,
) {
    let connection_options = resolve_http_connection_options_opt(
        &accepted.server_config.http_connection_options_resolver,
        None,
        None,
    );
    let protocols = connection_options.protocols;
    if protocols.http2_cleartext {
        let connection = accepted.into_connection(None, connection_options, ip_observability, None);
        Box::pin(handle_http2_connection(socket, connection)).await;
    } else if protocols.http1 {
        let connection = accepted.into_connection(None, connection_options, ip_observability, None);
        Box::pin(handle_http1_connection_zerocopy(socket, connection)).await;
    } else {
        emit_error(
            &ip_observability,
            "Unix listener requires HTTP/1.x or h2c support",
            vec![
                (
                    "error.type",
                    LogAttributeValue::String("unix_http1_required".into()),
                ),
                accepted.server_address_attr(),
            ],
        );
    }
}

/// Runs the TLS handshake with the certificate resolver chosen by SNI, then
/// serves HTTP/2 or HTTP/1.x as ALPN negotiated. Without a resolver the
/// handshake is completed with no certificate, so it fails.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; connections run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn serve_tls(
    socket: zincio::net::PollUnixStream,
    accepted: AcceptedUnix,
    ip_observability: CompositeEventSink,
) {
    let Some(tls_resolver) = accepted.server_config.tls_resolver.clone() else {
        return;
    };
    let start_handshake =
        match tokio_rustls::LazyConfigAcceptor::new(Acceptor::default(), socket.into()).await {
            Ok(start_handshake) => start_handshake,
            Err(e) => {
                emit_error(
                    &ip_observability,
                    format!(
                        "Failed to start TLS handshake on unix:{} {e}",
                        accepted.unix_path.display()
                    ),
                    vec![
                        (
                            "error.type",
                            LogAttributeValue::String("unix_tls_handshake_error".into()),
                        ),
                        ("error.message", LogAttributeValue::String(e.to_string())),
                        accepted.server_address_attr(),
                    ],
                );
                emit_connection_error_metric(&ip_observability, "unix", "tls_handshake");
                return;
            }
        };
    let sni = start_handshake
        .client_hello()
        .server_name()
        .map(ToOwned::to_owned);
    let hinted_hostname = sni.as_deref().and_then(normalize_host_for_lookup);
    // A Unix socket has no local IP, so only the hostname selects the resolver.
    let resolver = sni.as_deref().map_or_else(
        || tls_resolver.root_data(),
        |sni| tls_resolver.lookup_hostname(sni),
    );
    let tls_observability = resolve_observability_sink(
        &accepted.server_config.observability_resolver,
        None,
        hinted_hostname.as_deref(),
        &ip_observability,
    );
    let Some(resolver) = resolver else {
        reject_without_certificate(start_handshake, &accepted, &tls_observability).await;
        return;
    };

    let handshake_start = Instant::now();
    let handshake_result = resolver.handshake(start_handshake).await;
    let handshake_duration = handshake_start.elapsed();
    let host = hinted_hostname
        .clone()
        .unwrap_or_else(|| "_global".to_string());
    let tls_stream = match handshake_result {
        Ok(Some(tls_stream)) => tls_stream,
        Ok(None) => return,
        Err(e) => {
            let failure = HandshakeFailure {
                observability: &tls_observability,
                transport: "unix",
                message: format!("Failed to start TLS handshake: {e}"),
                attrs: vec![
                    (
                        "error.type",
                        LogAttributeValue::String("unix_tls_handshake_error".into()),
                    ),
                    ("error.message", LogAttributeValue::String(e.to_string())),
                    accepted.server_address_attr(),
                ],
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
    accepted: AcceptedUnix,
    hinted_hostname: Option<String>,
    negotiated: NegotiatedTls,
    tls_observability: &CompositeEventSink,
) {
    let connection_options = resolve_http_connection_options_opt(
        &accepted.server_config.http_connection_options_resolver,
        None,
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
        emit_error(
            tls_observability,
            "TLS connection did not negotiate a supported HTTP protocol",
            vec![(
                "error.type",
                LogAttributeValue::String("unix_tls_protocol_error".into()),
            )],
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
    accepted: &AcceptedUnix,
    tls_observability: &CompositeEventSink,
) {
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
        emit_error(
            tls_observability,
            format!("Failed to start TLS handshake: {e}"),
            vec![
                (
                    "error.type",
                    LogAttributeValue::String("unix_tls_handshake_error".into()),
                ),
                ("error.message", LogAttributeValue::String(e.to_string())),
                accepted.server_address_attr(),
            ],
        );
    }
}

/// Reads the `unix` directives of the global configuration.
///
/// # Errors
///
/// Returns an error when a `unix` directive has no string path, an empty
/// path, a path with a NUL byte or one of 108 bytes or more, an invalid
/// `mode`, or a path used by another `unix` directive.
pub fn resolve_unix_listener_options(
    global_config: &ferron_core::config::ServerConfigurationBlock,
) -> anyhow::Result<Vec<UnixListenerOptions>> {
    let Some(entries) = global_config.directives.get("unix") else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        let raw = entry
            .args
            .first()
            .and_then(|v| v.as_string_with_interpolations(&HashMap::<String, String>::new()))
            .ok_or_else(|| anyhow::anyhow!("unix directive requires a string path"))?;
        let raw = raw.trim();
        if raw.is_empty() {
            anyhow::bail!("unix directive path cannot be empty");
        }
        if raw.contains('\0') {
            anyhow::bail!("unix socket path contains NUL byte");
        }

        let mut path = PathBuf::from(raw);
        if !path.is_absolute() {
            if let Ok(new_path) = path.canonicalize() {
                path = new_path;
            }
        }

        // Length check (sun_path max ~108)
        let path_str = path.to_string_lossy();
        if path_str.len() >= 108 {
            anyhow::bail!("unix socket path too long ({} >= 108)", path_str.len());
        }

        let children = entry.children.as_ref();
        let backlog = children
            .and_then(|c| c.get_value("backlog"))
            .and_then(ferron_core::config::ServerConfigurationValue::as_number)
            .map(|n| i32::try_from(n).unwrap_or(-1));
        let mode = children
            .and_then(|c| c.get_value("mode"))
            .map(parse_mode_value)
            .transpose()
            .map_err(|e| anyhow::anyhow!("unix mode: {e}"))?;
        let owner = children
            .and_then(|c| c.get_value("owner"))
            .and_then(|v| v.as_string_with_interpolations(&HashMap::<String, String>::new()));
        let group = children
            .and_then(|c| c.get_value("group"))
            .and_then(|v| v.as_string_with_interpolations(&HashMap::<String, String>::new()));

        out.push(UnixListenerOptions {
            path,
            backlog,
            mode,
            owner: owner
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            group: group
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
        });
    }
    // Deduplicate check
    let mut seen = std::collections::HashSet::new();
    for opt in &out {
        if !seen.insert(opt.path.clone()) {
            anyhow::bail!("duplicate unix socket path '{}'", opt.path.display());
        }
    }
    Ok(out)
}

fn parse_mode_value(value: &ServerConfigurationValue) -> anyhow::Result<u32> {
    match value {
        ServerConfigurationValue::Number(n, _) => match u32::try_from(*n) {
            Ok(mode) if mode <= 0o777 => Ok(mode),
            _ => anyhow::bail!("mode number must be 0..0o777 (0..511), got {n}"),
        },
        ServerConfigurationValue::String(s, _) => parse_mode_str(s),
        ServerConfigurationValue::InterpolatedString(parts, _) => {
            // For interpolated, we cannot resolve at this point without variables; treat as string and try parse its literal parts
            // Reconstruct as string of literal parts only
            let mut s = String::new();
            for p in parts {
                match p {
                    ServerConfigurationInterpolatedStringPart::String(lit) => {
                        s.push_str(lit);
                    }
                    ServerConfigurationInterpolatedStringPart::Variable(_v) => {
                        // Cannot validate variable mode at config build time; skip check
                        return Ok(0o666);
                    }
                }
            }
            parse_mode_str(&s)
        }
        ServerConfigurationValue::Float(..) | ServerConfigurationValue::Boolean(..) => {
            anyhow::bail!("mode must be a string like \"0660\" or number")
        }
    }
}

fn parse_mode_str(s: &str) -> anyhow::Result<u32> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        anyhow::bail!("empty mode");
    }
    let octal_str = trimmed
        .strip_prefix("0o")
        .or_else(|| trimmed.strip_prefix("0O"))
        .unwrap_or(trimmed);
    if octal_str.is_empty() || !octal_str.chars().all(|c| ('0'..='7').contains(&c)) {
        anyhow::bail!("mode must be octal digits (0-7), got '{s}'");
    }
    let mode =
        u32::from_str_radix(octal_str, 8).map_err(|e| anyhow::anyhow!("invalid octal: {e}"))?;
    if mode > 0o777 {
        anyhow::bail!("mode must be <= 0o777, got {mode:o}");
    }
    Ok(mode)
}

fn build_unix_listener(
    options: &UnixListenerOptions,
) -> io::Result<std::os::unix::net::UnixListener> {
    let path = &options.path;
    // Remove stale socket file if it's a socket
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileTypeExt;
            if meta.file_type().is_socket() {
                // A failed removal shows up as a bind error below.
                let _removed = std::fs::remove_file(path);
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("path {} already exists and is not a socket", path.display()),
                ));
            }
        }
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }

    // Use socket2 to allow backlog customization
    let socket = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
    let addr = socket2::SockAddr::unix(path)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    // Allow reuse? not needed for unix
    socket.bind(&addr)?;
    let backlog = options.backlog.unwrap_or(DEFAULT_SOCKET_BACKLOG);
    socket.listen(backlog)?;
    // Convert to std listener
    let std_listener: std::os::unix::net::UnixListener = socket.into();

    // Apply permissions
    if let Some(mode) = options.mode {
        let mut perms = std::fs::metadata(path)?.permissions();
        perms.set_mode(mode);
        std::fs::set_permissions(path, perms)?;
    }
    if options.owner.is_some() || options.group.is_some() {
        if let Err(e) = apply_ownership(path, options.owner.as_deref(), options.group.as_deref()) {
            log_warn!("Failed to chown {}: {}", path.display(), e);
        }
    }
    Ok(std_listener)
}

fn apply_ownership(path: &Path, owner: Option<&str>, group: Option<&str>) -> io::Result<()> {
    let uid = match owner {
        Some(s) => Some(resolve_uid(s)?),
        None => None,
    };
    let gid = match group {
        Some(s) => Some(resolve_gid(s)?),
        None => None,
    };
    if uid.is_none() && gid.is_none() {
        return Ok(());
    }
    let uid_raw = uid.unwrap_or(u32::MAX);
    let gid_raw = gid.unwrap_or(u32::MAX);
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))?;
    // SAFETY: `c_path` is a valid NUL-terminated string that lives until the
    // call returns; `chown` does not keep the pointer.
    #[expect(
        unsafe_code,
        reason = "libc::chown has no safe wrapper among this crate's locked dependencies"
    )]
    let ret = unsafe { libc::chown(c_path.as_ptr(), uid_raw, gid_raw) };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn resolve_uid(s: &str) -> io::Result<u32> {
    if let Ok(num) = s.parse::<u32>() {
        return Ok(num);
    }
    let cname = std::ffi::CString::new(s)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "owner contains NUL"))?;
    // SAFETY: `cname` is a valid NUL-terminated string. `getpwnam` returns
    // null or a pointer to a static record, which is read at once, before any
    // other call could overwrite it. Listeners are set up on one thread.
    #[expect(
        unsafe_code,
        reason = "libc::getpwnam has no safe wrapper among this crate's locked dependencies"
    )]
    let uid = unsafe {
        let pwd = libc::getpwnam(cname.as_ptr());
        if pwd.is_null() {
            None
        } else {
            Some((*pwd).pw_uid)
        }
    };
    uid.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("user '{s}' not found")))
}

fn resolve_gid(s: &str) -> io::Result<u32> {
    if let Ok(num) = s.parse::<u32>() {
        return Ok(num);
    }
    let cname = std::ffi::CString::new(s)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "group contains NUL"))?;
    // SAFETY: `cname` is a valid NUL-terminated string. `getgrnam` returns
    // null or a pointer to a static record, which is read at once, before any
    // other call could overwrite it. Listeners are set up on one thread.
    #[expect(
        unsafe_code,
        reason = "libc::getgrnam has no safe wrapper among this crate's locked dependencies"
    )]
    let gid = unsafe {
        let grp = libc::getgrnam(cname.as_ptr());
        if grp.is_null() {
            None
        } else {
            Some((*grp).gr_gid)
        }
    };
    gid.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("group '{s}' not found")))
}

#[inline]
fn resolve_http_connection_options_opt(
    resolver: &RadixTree<HttpConnectionOptions>,
    ip: Option<std::net::IpAddr>,
    hostname: Option<&str>,
) -> HttpConnectionOptions {
    let normalized_hostname = hostname.and_then(normalize_host_for_lookup);
    let opt = match (ip, normalized_hostname.as_deref()) {
        (Some(ip), Some(host)) => resolver
            .lookup_ip_and_hostname(ip, host)
            .or_else(|| resolver.lookup_ip(ip)),
        (Some(ip), None) => resolver.lookup_ip(ip),
        (None, Some(host)) => resolver.lookup_hostname(host),
        (None, None) => resolver.root_data(),
    };
    opt.or_else(|| resolver.root_data()).unwrap_or_default()
}
