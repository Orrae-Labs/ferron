//! HTTP client and connection pooling for `FastCGI`.

use std::collections::HashMap;
use std::sync::Arc;

use bytes::Bytes;
use cegla_fcgi::client::SendRequest;
use http_body_util::combinators::UnsyncBoxBody;
use parking_lot::RwLock;

use crate::util::ConnectedSocket;
use crate::{ConnpoolItem, ProxyBody};

/// `FastCGI` handshake using zincio executor.
async fn fcgi_handshake<I>(
    io: I,
    keepalive: bool,
) -> Result<SendRequest<UnsyncBoxBody<Bytes, std::io::Error>>, std::io::Error>
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + 'static,
{
    let (sender, conn) = cegla_fcgi::client::handshake(io, keepalive).await?;
    zincio::spawn_detached(async move {
        // The connection's own error ends it; the request side sees the closed sender.
        let _connection_result = conn.await;
    });
    Ok(sender)
}

#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum ClientError {
    /// The backend refused the connection or could not be reached; answered with a 503.
    ServiceUnavailable(std::io::Error),
    InvalidUrl(http::uri::InvalidUri),
    MissingHost,
    MissingPort,
    UnsupportedScheme,
    Connect(std::io::Error),
    Handshake(std::io::Error),
}

impl std::error::Error for ClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ServiceUnavailable(err) | Self::Connect(err) | Self::Handshake(err) => Some(err),
            Self::InvalidUrl(err) => Some(err),
            Self::MissingHost | Self::MissingPort | Self::UnsupportedScheme => None,
        }
    }
}

impl std::fmt::Display for ClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ServiceUnavailable(err) => write!(f, "Service unavailable: {err}"),
            Self::InvalidUrl(err) => write!(f, "{err}"),
            Self::MissingHost => f.write_str("The FastCGI URL doesn't include the host"),
            Self::MissingPort => f.write_str("The FastCGI URL doesn't include the port"),
            Self::UnsupportedScheme => f.write_str("Only TCP and Unix socket URLs are supported."),
            Self::Connect(err) | Self::Handshake(err) => write!(f, "{err}"),
        }
    }
}

/// Establish a new connection to the `FastCGI` backend.
#[expect(
    clippy::future_not_send,
    reason = "zincio sockets belong to one thread-per-core runtime and never move between threads"
)]
async fn establish_connection(
    url: &str,
    keepalive: bool,
) -> Result<SendRequest<UnsyncBoxBody<Bytes, std::io::Error>>, ClientError> {
    let backend_uri = url.parse::<http::Uri>().map_err(ClientError::InvalidUrl)?;
    let scheme_str = backend_uri.scheme_str();

    let connect_result = match scheme_str {
        Some("tcp") => {
            let host = backend_uri.host().ok_or(ClientError::MissingHost)?;
            let port = backend_uri.port_u16().ok_or(ClientError::MissingPort)?;

            let addr = format!("{host}:{port}");

            ConnectedSocket::connect_tcp(&addr).await
        }
        Some("unix") => {
            let path = backend_uri.path();
            ConnectedSocket::connect_unix(path).await
        }
        _ => return Err(ClientError::UnsupportedScheme),
    };

    let connected_socket = match connect_result {
        Ok(socket) => socket,
        Err(err) if is_service_unavailable(&err) => {
            return Err(ClientError::ServiceUnavailable(err));
        }
        Err(err) => return Err(ClientError::Connect(err)),
    };

    fcgi_handshake(connected_socket, keepalive)
        .await
        .map_err(ClientError::Handshake)
}

/// Returns whether a connect error means the backend is down, which is answered with a 503.
fn is_service_unavailable(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::NotFound
            | std::io::ErrorKind::HostUnreachable
    )
}

/// Shared state for the `FastCGI` client.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct FcgiClient {
    /// Connection pool
    pool: Arc<connpool::Pool<String, SendRequest<ProxyBody>>>,
    /// Global connection limit
    global_limit: usize,
    /// Per-upstream local limits
    local_limit_ids: Arc<RwLock<HashMap<String, LocalLimitId>>>,
}

/// Index of a per-backend connection limit in the pool, as `connpool::Pool::set_local_limit`
/// returns it; not the limit itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct LocalLimitId(usize);

impl FcgiClient {
    /// Create a new `FastCGI` client.
    pub(crate) fn new(global_limit: usize) -> Self {
        Self {
            pool: Arc::new(connpool::Pool::new(global_limit)),
            global_limit,
            local_limit_ids: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Establish a new connection to the `FastCGI` backend.
    #[expect(
        clippy::future_not_send,
        reason = "zincio sockets belong to one thread-per-core runtime and never move between threads"
    )]
    async fn establish_connection(
        &self,
        url: &str,
        keep_alive: bool,
    ) -> Result<SendRequest<UnsyncBoxBody<Bytes, std::io::Error>>, ClientError> {
        establish_connection(url, keep_alive).await
    }

    /// Get or create a connection from the pool.
    #[expect(
        clippy::future_not_send,
        reason = "zincio sockets belong to one thread-per-core runtime and never move between threads"
    )]
    pub(crate) async fn get_connection(
        &self,
        url: &str,
        keep_alive: bool,
        local_limit_id: Option<LocalLimitId>,
    ) -> Result<ConnpoolItem, ClientError> {
        // Try to get from pool first
        let mut item = self
            .pool
            .pull_with_wait_local_limit(
                url.to_string(),
                local_limit_id.map(|LocalLimitId(index)| index),
            )
            .await;
        if let Some(inner) = item.inner_mut() {
            // Check if connection is closed
            if !inner.is_closed() {
                return Ok(item);
            }
        }

        // Establish new connection
        let established = self.establish_connection(url, keep_alive).await?;

        // Fill the item
        *item.inner_mut() = Some(established);

        Ok(item)
    }

    /// Update global connection limit.
    pub(crate) const fn update_global_limit(&mut self, new_limit: usize) {
        self.global_limit = new_limit;
    }

    /// Returns the pool's limit id for `url`. The first `Some(limit)` given for a URL registers
    /// that limit; later limits for the same URL are ignored. `None` only looks the id up.
    pub(crate) fn local_limit_id(&self, url: &str, limit: Option<usize>) -> Option<LocalLimitId> {
        let Some(limit) = limit else {
            return self.local_limit_ids.read().get(url).copied();
        };
        Some(
            *self
                .local_limit_ids
                .write()
                .entry(url.to_string())
                .or_insert_with(|| LocalLimitId(self.pool.set_local_limit(limit))),
        )
    }
}

impl Clone for FcgiClient {
    fn clone(&self) -> Self {
        Self {
            pool: self.pool.clone(),
            global_limit: self.global_limit,
            local_limit_ids: self.local_limit_ids.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ClientError, FcgiClient};

    #[test]
    fn first_limit_for_a_url_wins_and_none_only_looks_up() {
        let client = FcgiClient::new(16);
        assert_eq!(client.local_limit_id("tcp://a:1/", None), None);
        let first = client.local_limit_id("tcp://a:1/", Some(2));
        assert!(first.is_some());
        assert_eq!(client.local_limit_id("tcp://a:1/", Some(5)), first);
        assert_eq!(client.local_limit_id("tcp://a:1/", None), first);
        assert_ne!(client.local_limit_id("tcp://b:1/", Some(2)), first);
    }

    #[test]
    fn url_errors_keep_their_messages() {
        assert_eq!(
            ClientError::MissingHost.to_string(),
            "The FastCGI URL doesn't include the host"
        );
        assert_eq!(
            ClientError::MissingPort.to_string(),
            "The FastCGI URL doesn't include the port"
        );
        assert_eq!(
            ClientError::UnsupportedScheme.to_string(),
            "Only TCP and Unix socket URLs are supported."
        );
    }

    #[test]
    fn io_errors_show_only_the_io_message() {
        let connect = ClientError::Connect(std::io::Error::other("connect failed"));
        assert_eq!(connect.to_string(), "connect failed");
        let handshake = ClientError::Handshake(std::io::Error::other("handshake failed"));
        assert_eq!(handshake.to_string(), "handshake failed");
    }
}
