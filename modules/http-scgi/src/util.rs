use tokio::io::{AsyncRead, AsyncWrite};

use pin_project_lite::pin_project;

#[cfg(unix)]
pin_project! {
    #[project = ConnectedSocketProj]
    pub(crate) enum ConnectedSocket {
        Tcp {
            #[pin]
            socket: zincio::net::PollTcpStream,
        },
        Unix {
            #[pin]
            socket: zincio::net::PollUnixStream,
        },
    }
}

#[cfg(not(unix))]
pin_project! {
    #[project = ConnectedSocketProj]
    pub(crate) enum ConnectedSocket {
        Tcp {
            #[pin]
            socket: zincio::net::PollTcpStream,
        },
    }
}

impl ConnectedSocket {
    #[expect(
        clippy::future_not_send,
        reason = "zincio sockets belong to one thread-per-core runtime and never move between threads"
    )]
    pub(crate) async fn connect_tcp(addr: &str) -> Result<Self, std::io::Error> {
        let socket = zincio::net::TcpStream::connect(addr).await?;
        socket.set_nodelay(true)?;
        Ok(Self::Tcp {
            socket: socket.into_poll()?,
        })
    }

    #[cfg(unix)]
    #[expect(
        clippy::future_not_send,
        reason = "zincio sockets belong to one thread-per-core runtime and never move between threads"
    )]
    pub(crate) async fn connect_unix(path: &str) -> Result<Self, std::io::Error> {
        Ok(Self::Unix {
            socket: zincio::net::UnixStream::connect(path).await?.into_poll()?,
        })
    }

    /// STUB: Intentional platform stub. Unix sockets are unavailable on non-Unix platforms;
    /// the full implementation is the `#[cfg(unix)]` variant above.
    /// Returns a ready future so callers await it like the Unix variant.
    #[cfg(not(unix))]
    pub(crate) fn connect_unix(_path: &str) -> std::future::Ready<Result<Self, std::io::Error>> {
        std::future::ready(Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "Unix sockets are not supports on non-Unix platforms.",
        )))
    }
}

impl AsyncRead for ConnectedSocket {
    #[inline]
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.project() {
            ConnectedSocketProj::Tcp { socket } => socket.poll_read(cx, buf),
            #[cfg(unix)]
            ConnectedSocketProj::Unix { socket } => socket.poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ConnectedSocket {
    #[inline]
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.project() {
            ConnectedSocketProj::Tcp { socket } => socket.poll_write(cx, buf),
            #[cfg(unix)]
            ConnectedSocketProj::Unix { socket } => socket.poll_write(cx, buf),
        }
    }

    #[inline]
    fn poll_write_vectored(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.project() {
            ConnectedSocketProj::Tcp { socket } => socket.poll_write_vectored(cx, bufs),
            #[cfg(unix)]
            ConnectedSocketProj::Unix { socket } => socket.poll_write_vectored(cx, bufs),
        }
    }

    #[inline]
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.project() {
            ConnectedSocketProj::Tcp { socket } => socket.poll_flush(cx),
            #[cfg(unix)]
            ConnectedSocketProj::Unix { socket } => socket.poll_flush(cx),
        }
    }

    #[inline]
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.project() {
            ConnectedSocketProj::Tcp { socket } => socket.poll_shutdown(cx),
            #[cfg(unix)]
            ConnectedSocketProj::Unix { socket } => socket.poll_shutdown(cx),
        }
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Tcp { socket } => socket.is_write_vectored(),
            #[cfg(unix)]
            Self::Unix { socket } => socket.is_write_vectored(),
        }
    }
}

/// Lets a `!Send` response body satisfy the `Send` bound of `HttpResponse::Custom`.
///
/// # Panics
///
/// Polling or dropping the body on a thread other than the one that created it panics
/// (`send_wrapper` checks the thread). The caller must keep the response on the zincio
/// worker thread that ran the SCGI stage.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct SendWrapBody<B> {
    inner: send_wrapper::SendWrapper<std::pin::Pin<Box<B>>>,
}

impl<B> SendWrapBody<B> {
    #[inline]
    pub(crate) fn new(inner: B) -> Self {
        Self {
            inner: send_wrapper::SendWrapper::new(Box::pin(inner)),
        }
    }
}

impl<B> http_body::Body for SendWrapBody<B>
where
    B: http_body::Body + 'static,
{
    type Data = B::Data;
    type Error = B::Error;

    #[inline]
    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        self.inner.as_mut().poll_frame(cx)
    }
}
