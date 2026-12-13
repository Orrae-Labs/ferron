use std::mem::ManuallyDrop;
#[cfg(unix)]
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, IntoRawFd, RawFd};
#[cfg(windows)]
use std::os::windows::io::{
    AsRawSocket, AsSocket, BorrowedSocket, FromRawSocket, IntoRawSocket, RawSocket,
};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::thread::ThreadId;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use zincio::net::PollTcpStream;
#[cfg(unix)]
use zincio::net::PollUnixStream;

/// A wrapper around a `PollTcpStream` that supports cross-thread safety.
pub type SendTcpStreamPoll = SendStreamPoll<PollTcpStream>;
/// A guard that ensures the inner stream is properly marked as dropped when dropped.
pub type SendTcpStreamPollDropGuard = SendStreamPollDropGuard<PollTcpStream>;

/// A wrapper around a `PollUnixStream` that supports cross-thread safety.
#[cfg(unix)]
pub type SendUnixStreamPoll = SendStreamPoll<PollUnixStream>;

/// A trait that allows a stream to be wrapped in a `SendStreamPoll`.
#[cfg(unix)]
trait SendableStreamPoll: Sized + AsyncRead + AsyncWrite + IntoRawFd + AsRawFd + Unpin {
    /// Creates a `SendableStreamPoll` from a raw file descriptor.
    ///
    /// # Safety
    ///
    /// `fd` must be an open socket of the stream's type, and no other live
    /// owner may close it or use it for I/O while the returned stream exists.
    #[expect(
        unsafe_code,
        reason = "rebuilding a stream from a raw fd has no safe form; callers uphold the ownership contract"
    )]
    unsafe fn from_raw_fd(fd: RawFd) -> std::io::Result<Self>;
}

/// A trait that allows a stream to be wrapped in a `SendStreamPoll`.
#[cfg(windows)]
trait SendableStreamPoll: Sized + AsyncRead + AsyncWrite + IntoRawSocket + AsRawSocket + Unpin {
    /// Creates a `SendableStreamPoll` from a raw socket.
    ///
    /// # Safety
    ///
    /// `fd` must be an open socket of the stream's type, and no other live
    /// owner may close it or use it for I/O while the returned stream exists.
    #[expect(
        unsafe_code,
        reason = "rebuilding a stream from a raw socket has no safe form; callers uphold the ownership contract"
    )]
    unsafe fn from_raw_socket(fd: RawSocket) -> std::io::Result<Self>;
}

impl SendableStreamPoll for PollTcpStream {
    #[cfg(unix)]
    #[expect(
        unsafe_code,
        reason = "forwards the trait's raw-fd contract to std's `FromRawFd`"
    )]
    unsafe fn from_raw_fd(fd: RawFd) -> std::io::Result<Self> {
        // SAFETY: the caller guarantees `fd` is an open TCP socket with no
        // other live owner, which is what `TcpStream::from_raw_fd` requires.
        let std_tcp_stream = unsafe { std::net::TcpStream::from_raw_fd(fd) };
        // The fd comes from a zincio stream, which is already non-blocking;
        // this only re-asserts it, so a failure changes nothing.
        let _nonblocking_reasserted = std_tcp_stream.set_nonblocking(true);
        Self::from_std(std_tcp_stream)
    }
    #[cfg(windows)]
    #[expect(
        unsafe_code,
        reason = "forwards the trait's raw-socket contract to std's `FromRawSocket`"
    )]
    unsafe fn from_raw_socket(fd: RawSocket) -> std::io::Result<Self> {
        // SAFETY: the caller guarantees `fd` is an open TCP socket with no
        // other live owner, which is what `TcpStream::from_raw_socket` requires.
        let std_tcp_stream = unsafe { std::net::TcpStream::from_raw_socket(fd) };
        // The socket comes from a zincio stream, which is already non-blocking;
        // this only re-asserts it, so a failure changes nothing.
        let _nonblocking_reasserted = std_tcp_stream.set_nonblocking(true);
        Self::from_std(std_tcp_stream)
    }
}

#[cfg(unix)]
impl SendableStreamPoll for PollUnixStream {
    #[expect(
        unsafe_code,
        reason = "forwards the trait's raw-fd contract to std's `FromRawFd`"
    )]
    unsafe fn from_raw_fd(fd: RawFd) -> std::io::Result<Self> {
        // SAFETY: the caller guarantees `fd` is an open Unix stream socket
        // with no other live owner, which is what `UnixStream::from_raw_fd` requires.
        let std_unix_stream = unsafe { std::os::unix::net::UnixStream::from_raw_fd(fd) };
        // The fd comes from a zincio stream, which is already non-blocking;
        // this only re-asserts it, so a failure changes nothing.
        let _nonblocking_reasserted = std_unix_stream.set_nonblocking(true);
        Self::from_std(std_unix_stream)
    }
}

/// The error a `SendStreamPoll` returns once its stream could not be rebuilt.
fn stream_gone_error() -> std::io::Error {
    std::io::Error::other("SendStreamPoll inner stream is not present")
}

/// A wrapper around zincio's poll-based stream that implements
/// `tokio::io::AsyncRead + AsyncWrite + Send` for use with hyper's client API.
///
/// This wrapper handles cross-thread safety by reconstructing the stream
/// from a raw file descriptor when moved between threads.
#[expect(
    private_bounds,
    reason = "`SendableStreamPoll` is internal: making it public would expose its unsafe raw-fd constructor"
)]
pub struct SendStreamPoll<S: SendableStreamPoll> {
    thread_id: ThreadId,
    inner: Option<S>,
    prev_inner: Option<ManuallyDrop<S>>,
    is_write_vectored: bool,
    #[cfg(unix)]
    inner_fd: RawFd,
    #[cfg(windows)]
    inner_fd: RawSocket,
    obtained_dropped: bool,
    marked_dropped: Arc<AtomicBool>,
    /// Fast-path flag: when true, we know we're on the creation thread and
    /// no drop guard has fired, so a single atomic load of `marked_dropped`
    /// suffices to skip the full `std::thread::current().id()` call.
    same_thread_cache: bool,
}

#[expect(
    private_bounds,
    reason = "`SendableStreamPoll` is internal: making it public would expose its unsafe raw-fd constructor"
)]
impl<S: SendableStreamPoll> SendStreamPoll<S> {
    /// Creates a new wrapper from a zincio poll-based stream.
    #[inline]
    pub fn new(inner: S) -> Self {
        #[cfg(unix)]
        let inner_fd = inner.as_raw_fd();
        #[cfg(not(unix))]
        let inner_fd = inner.as_raw_socket();
        let is_write_vectored = inner.is_write_vectored();
        Self {
            thread_id: std::thread::current().id(),
            inner: Some(inner),
            prev_inner: None,
            is_write_vectored,
            inner_fd,
            obtained_dropped: false,
            marked_dropped: Arc::new(AtomicBool::new(false)),
            same_thread_cache: true,
        }
    }

    /// Obtains a drop guard for the inner stream.
    ///
    /// The guard holds a bitwise copy of the inner stream. Whichever of the
    /// guard and this wrapper drops first releases the stream; the other
    /// sees `marked_dropped` and leaves it alone.
    ///
    /// # Safety
    ///
    /// At most one guard may exist per wrapper (an assert checks this). The
    /// guard's copy shares the stream's thread-local state, so it must be
    /// dropped on the thread that created the wrapper. zincio streams are
    /// `!Send`, which makes the guard `!Send` and keeps it on that thread.
    ///
    /// # Panics
    ///
    /// Panics if a drop guard was already obtained for this wrapper.
    #[inline]
    #[expect(
        unsafe_code,
        reason = "the guard is a bitwise copy of the stream; only the caller can keep the copy and the original from both being dropped"
    )]
    pub unsafe fn get_drop_guard(&mut self) -> SendStreamPollDropGuard<S> {
        assert!(
            !self.obtained_dropped,
            "the SendStreamPoll's get_drop_guard method can be used only once"
        );
        self.obtained_dropped = true;
        let inner = self.inner.as_ref().map(|inner| {
            // Copy the inner TcpStreamPoll
            let mut inner_data = std::mem::MaybeUninit::uninit();
            // SAFETY: `inner` is a valid, aligned `S` and `inner_data` is a
            // separate allocation of the same type, so the regions do not
            // overlap. The copy is fully initialised by `copy_nonoverlapping`,
            // and it is wrapped in `ManuallyDrop` so it is never dropped
            // implicitly; the `marked_dropped` flag lets only one side release it.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    std::ptr::from_ref(inner),
                    inner_data.as_mut_ptr(),
                    1,
                );
                ManuallyDrop::new(inner_data.assume_init())
            }
        });
        SendStreamPollDropGuard {
            inner,
            marked_dropped: self.marked_dropped.clone(),
        }
    }

    /// Rebuilds the inner stream from the raw fd when the wrapper moved to
    /// another thread or its drop guard fired.
    ///
    /// # Errors
    ///
    /// Returns an error when an earlier rebuild failed (the stream is gone)
    /// or when registering the rebuilt stream with zincio fails. After a
    /// failure the wrapper has no stream and every later call errors.
    ///
    /// # Panics
    ///
    /// Panics if a rebuild is needed but no drop guard was obtained, or if
    /// the stream was already rebuilt once.
    #[inline]
    fn populate_if_different_thread_or_marked_dropped(
        &mut self,
        dropped: bool,
    ) -> std::io::Result<()> {
        // Fast path: when same_thread_cache is true and we're not handling a
        // drop guard firing, a single Relaxed atomic load suffices to confirm
        // the connection is still valid on this thread, no syscall needed.
        if !dropped && self.prev_inner.is_none() && self.same_thread_cache {
            if self.marked_dropped.load(Ordering::Relaxed) {
                // Drop guard fired on the same thread, invalidate cache,
                // fall through to the slow path which will reconstruct.
                self.same_thread_cache = false;
            } else {
                return Ok(()); // Common case: same thread, no drop, skip entirely.
            }
        }

        if self.inner.is_none() {
            return Err(stream_gone_error());
        }

        let current_thread_id = std::thread::current().id();
        let marked_dropped = !dropped
            && self.prev_inner.is_none()
            && self.marked_dropped.load(Ordering::Relaxed)
            && self.marked_dropped.swap(false, Ordering::Relaxed);

        if marked_dropped || current_thread_id != self.thread_id {
            assert!(
                self.obtained_dropped,
                "the SendStreamPoll can be used only once if drop guard is not obtained"
            );
            assert!(self.prev_inner.is_none(), "the SendStreamPoll can be moved only once across threads or if it is marked as dropped");

            // Keep the old stream undropped: it belongs to another thread (or
            // its copy in the drop guard was already released), so only the
            // fd it wraps is reused.
            self.prev_inner = self.inner.take().map(ManuallyDrop::new);
            #[cfg(unix)]
            #[expect(
                unsafe_code,
                reason = "moving a zincio stream across threads requires rebuilding it from its raw fd"
            )]
            // SAFETY: `inner_fd` is the fd of the stream now held undropped in
            // `prev_inner`. That stream is never used or dropped again, and the
            // drop guard's copy only ever releases it with `into_raw_fd`, which
            // does not close it. So the fd is open and the rebuilt stream is
            // its only user.
            let send_stream_poll = unsafe { S::from_raw_fd(self.inner_fd) }?;
            #[cfg(windows)]
            #[expect(
                unsafe_code,
                reason = "moving a zincio stream across threads requires rebuilding it from its raw socket"
            )]
            // SAFETY: `inner_fd` is the socket of the stream now held undropped
            // in `prev_inner`. That stream is never used or dropped again, and
            // the drop guard's copy only ever releases it with
            // `into_raw_socket`, which does not close it. So the socket is open
            // and the rebuilt stream is its only user.
            let send_stream_poll = unsafe { S::from_raw_socket(self.inner_fd) }?;
            self.is_write_vectored = send_stream_poll.is_write_vectored();
            self.inner = Some(send_stream_poll);
            self.thread_id = current_thread_id;
            self.same_thread_cache = true;
        }
        Ok(())
    }

    /// Makes the inner stream usable on this thread and returns it pinned.
    fn ready_inner(&mut self) -> std::io::Result<Pin<&mut S>> {
        self.populate_if_different_thread_or_marked_dropped(false)?;
        self.inner
            .as_mut()
            .map(Pin::new)
            .ok_or_else(stream_gone_error)
    }
}

impl<S: SendableStreamPoll> AsyncRead for SendStreamPoll<S> {
    #[inline]
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.ready_inner() {
            Ok(inner) => inner.poll_read(cx, buf),
            Err(error) => Poll::Ready(Err(error)),
        }
    }
}

impl<S: SendableStreamPoll> AsyncWrite for SendStreamPoll<S> {
    #[inline]
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.ready_inner() {
            Ok(inner) => inner.poll_write(cx, buf),
            Err(error) => Poll::Ready(Err(error)),
        }
    }

    #[inline]
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.ready_inner() {
            Ok(inner) => inner.poll_flush(cx),
            Err(error) => Poll::Ready(Err(error)),
        }
    }

    #[inline]
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.ready_inner() {
            Ok(inner) => inner.poll_shutdown(cx),
            Err(error) => Poll::Ready(Err(error)),
        }
    }

    #[inline]
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<Result<usize, std::io::Error>> {
        match self.ready_inner() {
            Ok(inner) => inner.poll_write_vectored(cx, bufs),
            Err(error) => Poll::Ready(Err(error)),
        }
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        // The inner stream may only be asked on its own thread; elsewhere
        // (or once the stream is gone) use the value cached at the last rebuild.
        let on_inner_thread = (self.same_thread_cache && self.prev_inner.is_none())
            || std::thread::current().id() == self.thread_id;
        match &self.inner {
            Some(inner) if on_inner_thread => inner.is_write_vectored(),
            Some(_) | None => self.is_write_vectored,
        }
    }
}

#[cfg(unix)]
impl<S: SendableStreamPoll> AsRawFd for SendStreamPoll<S> {
    #[inline]
    fn as_raw_fd(&self) -> RawFd {
        self.inner_fd
    }
}

#[cfg(unix)]
impl<S: SendableStreamPoll> AsFd for SendStreamPoll<S> {
    #[inline]
    #[expect(
        unsafe_code,
        reason = "the fd is owned by the inner stream, which cannot lend it while it may be on another thread"
    )]
    fn as_fd(&self) -> BorrowedFd<'_> {
        // SAFETY: `inner_fd` is the fd of the stream this wrapper owns. The
        // wrapper closes it only when it drops, so it stays open for the
        // borrow's lifetime, which is tied to `&self`.
        unsafe { BorrowedFd::borrow_raw(self.inner_fd) }
    }
}

#[cfg(not(unix))]
impl<S: SendableStreamPoll> AsRawSocket for SendStreamPoll<S> {
    #[inline]
    fn as_raw_socket(&self) -> RawSocket {
        self.inner_fd
    }
}

#[cfg(not(unix))]
impl<S: SendableStreamPoll> AsSocket for SendStreamPoll<S> {
    #[inline]
    #[expect(
        unsafe_code,
        reason = "the socket is owned by the inner stream, which cannot lend it while it may be on another thread"
    )]
    fn as_socket(&self) -> BorrowedSocket<'_> {
        // SAFETY: `inner_fd` is the socket of the stream this wrapper owns.
        // The wrapper closes it only when it drops, so it stays open for the
        // borrow's lifetime, which is tied to `&self`.
        unsafe { BorrowedSocket::borrow_raw(self.inner_fd) }
    }
}

impl<S: SendableStreamPoll> Drop for SendStreamPoll<S> {
    #[inline]
    fn drop(&mut self) {
        if self.marked_dropped.swap(true, Ordering::Relaxed) {
            // The drop guard already released the stream; dropping `inner`
            // too would release it twice, so leave it undropped.
            let _released_by_guard = ManuallyDrop::new(self.inner.take());
        } else {
            // Rebuild on this thread (if needed) so `inner` drops where it
            // belongs. If that fails, `inner` is already gone and nothing is
            // left to drop.
            let _rebuild_result = self.populate_if_different_thread_or_marked_dropped(true);
        }
    }
}

// SAFETY: the inner zincio stream holds thread-local state (`Rc`). The
// wrapper never touches a stream from a thread other than the one that
// created it: every poll first calls `populate_if_different_thread_or_marked_dropped`,
// which rebuilds the stream from the raw fd on the new thread and keeps the
// old one undropped in `prev_inner`. `Drop` does the same before dropping.
#[expect(
    unsafe_code,
    clippy::non_send_fields_in_send_ty,
    reason = "the wrapper rebuilds its !Send stream on each new thread instead of using it across threads; the compiler cannot see that"
)]
unsafe impl<S: SendableStreamPoll> Send for SendStreamPoll<S> {}

/// Drop guard for `SendStreamPoll`.
///
/// Ensures the inner stream is properly marked as dropped to prevent double-free
/// when the stream is returned to the connection pool.
#[expect(
    private_bounds,
    reason = "`SendableStreamPoll` is internal: making it public would expose its unsafe raw-fd constructor"
)]
pub struct SendStreamPollDropGuard<S: SendableStreamPoll> {
    inner: Option<ManuallyDrop<S>>,
    marked_dropped: Arc<AtomicBool>,
}

impl<S: SendableStreamPoll> Drop for SendStreamPollDropGuard<S> {
    #[inline]
    fn drop(&mut self) {
        if let Some(inner) = self.inner.take() {
            if !self.marked_dropped.swap(true, Ordering::Relaxed) {
                // Drop if not marked as dropped
                // Release the copy without closing the fd: the wrapper may
                // still rebuild a stream from it.
                #[cfg(unix)]
                let _fd_left_open = ManuallyDrop::into_inner(inner).into_raw_fd();
                #[cfg(not(unix))]
                let _socket_left_open = ManuallyDrop::into_inner(inner).into_raw_socket();
            }
        }
    }
}
