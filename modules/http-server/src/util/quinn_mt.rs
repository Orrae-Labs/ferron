use std::{
    collections::VecDeque,
    hash::{Hash, Hasher},
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Waker},
    time::Duration,
};

use parking_lot::Mutex;
use rand::Rng;
use smallvec::ToSmallVec;

/// A QUIC datagram together with the receive metadata produced by the
/// underlying socket. The metadata (source address, ECN, destination IP) must
/// travel with the bytes, otherwise a datagram routed to a different endpoint
/// would lose the information quinn needs to answer it.
#[derive(Debug, Clone)]
struct QuinnMTDatagram {
    data: smallvec::SmallVec<[u8; 1536]>,
    meta: quinn::udp::RecvMeta,
}

/// A runtime that fans a single UDP socket out to several independent quinn
/// endpoints.
///
/// Each endpoint gets its own `QuinnMTUdpSocket` that wraps the
/// same underlying socket and routes every incoming datagram to the endpoint
/// that owns the connection, chosen by hashing the destination connection ID.
///
/// For routing to stay consistent across a connection's lifetime the endpoints
/// must use [`QuinnMTConnectionIdGenerator`], which only issues connection IDs
/// that hash back to the endpoint that generated them.
#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct QuinnMTRuntime<Rt> {
    inner: Rt,
    channels: Arc<QuinnMTChannels>,
    /// Stable index of this endpoint in the shared channel table.
    id: usize,
}

/// Shared routing table. One slot per endpoint, indexed by its `id`. Each
/// endpoint registers its sender here when its socket is created.
#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct QuinnMTChannels {
    inner: Mutex<Vec<Option<Arc<QuinnMTDatagramQueue>>>>,
    /// Length of the server connection IDs used for routing. It must match the
    /// connection ID length the endpoints issue, because short-header packets
    /// carry no length field and the router has to know where the ID ends.
    cid_len: usize,
}

impl QuinnMTChannels {
    /// `endpoint_count` is the number of endpoints sharing the socket; `cid_len`
    /// is the server connection ID length they will issue (8 by default).
    #[inline]
    #[must_use]
    pub(crate) fn new(endpoint_count: usize, cid_len: usize) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(vec![None; endpoint_count]),
            cid_len: if cid_len == 0 { 8 } else { cid_len },
        })
    }

    #[inline]
    fn register(&self, id: usize, queue: Arc<QuinnMTDatagramQueue>) {
        // `id` is always below the endpoint count the table was built with.
        // An out-of-range id leaves the table as is, so datagrams for that
        // endpoint stay on whichever endpoint received them.
        if let Some(slot) = self.inner.lock().get_mut(id) {
            *slot = Some(queue);
        }
    }

    /// Map a hashable key to the endpoint that should handle it.
    ///
    /// Returns `None` when the datagram belongs to the endpoint calling this
    /// method (`inner_id`), or `Some(sender)` for the owning endpoint.
    #[inline]
    fn select(&self, hashable: impl Hash, inner_id: usize) -> Option<Arc<QuinnMTDatagramQueue>> {
        let guard = self.inner.lock();
        let len = guard.len();
        if len == 0 {
            return None;
        }
        let selected = endpoint_index(hashable, len);
        if selected == inner_id {
            None
        } else {
            guard.get(selected).cloned().flatten()
        }
    }
}

/// Hashes `key` and maps it to an endpoint index in `0..endpoint_count`.
/// [`QuinnMTChannels::select`] and [`QuinnMTConnectionIdGenerator`] must use
/// this same function, or connection IDs stop routing back to their endpoint.
#[inline]
fn endpoint_index(key: impl Hash, endpoint_count: usize) -> usize {
    let mut hasher = rustc_hash::FxHasher::default();
    key.hash(&mut hasher);
    let count = u64::try_from(endpoint_count.max(1)).unwrap_or(u64::MAX);
    // The remainder is below `endpoint_count`, so it always fits in `usize`.
    usize::try_from(hasher.finish() % count).unwrap_or(0)
}

/// Copies as much of `src` as fits into the front of `dst` and returns the
/// number of bytes copied.
#[inline]
fn copy_prefix(dst: &mut [u8], src: &[u8]) -> usize {
    let len = dst.len().min(src.len());
    if let (Some(dst), Some(src)) = (dst.get_mut(..len), src.get(..len)) {
        dst.copy_from_slice(src);
    }
    len
}

impl<Rt: quinn::Runtime> QuinnMTRuntime<Rt> {
    /// Build a runtime sharing `channels` with other endpoints. `id` is this
    /// endpoint's stable index (`0..endpoint_count`); pass the same `channels`
    /// `Arc` to every endpoint.
    #[inline]
    pub(crate) const fn new(inner: Rt, channels: Arc<QuinnMTChannels>, id: usize) -> Self {
        Self {
            inner,
            channels,
            id,
        }
    }

    /// Build the connection ID generator this endpoint must use on its
    /// `EndpointConfig`, so the CIDs it issues route back to this endpoint.
    #[inline]
    pub(crate) fn cid_generator(&self) -> QuinnMTConnectionIdGenerator {
        QuinnMTConnectionIdGenerator::new(self.id, self.channels.clone())
    }
}

impl<Rt: quinn::Runtime + std::fmt::Debug> quinn::Runtime for QuinnMTRuntime<Rt> {
    #[inline]
    fn new_timer(&self, i: std::time::Instant) -> Pin<Box<dyn quinn::AsyncTimer>> {
        self.inner.new_timer(i)
    }

    #[inline]
    fn now(&self) -> std::time::Instant {
        self.inner.now()
    }

    #[inline]
    fn spawn(&self, future: Pin<Box<dyn std::future::Future<Output = ()> + Send>>) {
        self.inner.spawn(future);
    }

    #[inline]
    fn wrap_udp_socket(
        &self,
        t: std::net::UdpSocket,
    ) -> io::Result<Arc<dyn quinn::AsyncUdpSocket>> {
        let inner = self.inner.wrap_udp_socket(t)?;
        let queue = Arc::new(QuinnMTDatagramQueue::new());
        self.channels.register(self.id, queue.clone());
        Ok(Arc::new(QuinnMTUdpSocket {
            inner,
            channels: self.channels.clone(),
            queue,
            id: self.id,
        }))
    }
}

#[derive(Debug)]
struct QuinnMTUdpSocket {
    inner: Arc<dyn quinn::AsyncUdpSocket>,
    channels: Arc<QuinnMTChannels>,
    queue: Arc<QuinnMTDatagramQueue>,
    /// Index of this endpoint in the shared channel table.
    id: usize,
}

/// Copy a datagram that another endpoint forwarded to us into the caller's
/// first buffer. Returns the number of datagrams delivered: 1, or 0 if the
/// caller passed no buffer or no metadata slot (the datagram is dropped).
#[inline]
fn deliver(
    dgram: &QuinnMTDatagram,
    bufs: &mut [IoSliceMut<'_>],
    meta: &mut [quinn::udp::RecvMeta],
) -> usize {
    let (Some(buf), Some(slot)) = (bufs.first_mut(), meta.first_mut()) else {
        return 0;
    };
    let mut m = dgram.meta;
    m.len = copy_prefix(buf, &dgram.data);
    *slot = m;
    1
}

impl quinn::AsyncUdpSocket for QuinnMTUdpSocket {
    #[inline]
    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    #[inline]
    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    #[inline]
    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }

    #[inline]
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    #[inline]
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    #[inline]
    fn try_send(&self, transmit: &quinn::udp::Transmit) -> io::Result<()> {
        self.inner.try_send(transmit)
    }

    #[inline]
    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            // Could have used `kanal`, but using that would cause too much packet loss...
            if let Some(dgram) = self.queue.try_recv() {
                return Poll::Ready(Ok(deliver(&dgram, bufs, meta)));
            }

            // A batch may carry several datagrams (GRO) for different endpoints; route
            // each one to the endpoint that owns it.
            let n = match self.inner.poll_recv(cx, bufs, meta) {
                Poll::Ready(Ok(n)) => n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    // Register a waker on the channel so a datagram forwarded to
                    // us wakes this task even when no new data arrives on the
                    // underlying socket. `poll_recv` keeps the waker registered
                    // (unlike a one-shot future), so it is safe to drop here.
                    if let Poll::Ready(dgram) = self.queue.poll_recv(cx) {
                        return Poll::Ready(Ok(deliver(&dgram, bufs, meta)));
                    }
                    return Poll::Pending;
                }
            };

            // Walk every segment in the batch. Segments for other endpoints are
            // forwarded; segments for this endpoint are compacted to the front of
            // the buffer so we can return them all in one `poll_recv` call.
            let cid_len = self.channels.cid_len;
            let mut keep = 0;
            for src in 0..n {
                // The inner socket fills `n` entries of both slices, each with
                // `len` bytes at most its buffer's size. Entries outside that
                // contract are dropped rather than indexed.
                let Some(&src_meta) = meta.get(src) else {
                    break;
                };
                let len = src_meta.len;
                let Some(packet) = bufs.get(src).and_then(|buf| buf.get(..len)) else {
                    continue;
                };
                // `None` means the packet is unparseable or it's connection establishment:
                // IP-hash it rather than drop it, so this endpoint can reject it itself.
                let routed = extract_short_conn_id(packet, cid_len).map_or_else(
                    || self.channels.select(src_meta.addr, self.id),
                    |cid| self.channels.select(cid, self.id),
                );
                match routed {
                    // Belongs to this endpoint (or is unparseable): keep it.
                    None => {
                        // `keep < src` always holds here, so splitting at `src`
                        // lets us copy from `src` into `keep` without aliasing
                        // the same mutable borrow of `bufs`.
                        if keep != src {
                            if let Some((left, right)) = bufs.split_at_mut_checked(src) {
                                if let (Some(dst), Some(src_buf)) =
                                    (left.get_mut(keep), right.first())
                                {
                                    copy_prefix(dst, src_buf.get(..len).unwrap_or_default());
                                }
                            }
                            if let Some(slot) = meta.get_mut(keep) {
                                *slot = src_meta;
                            }
                        }
                        keep += 1;
                    }
                    // Belongs to another endpoint: forward the whole segment.
                    Some(target) => {
                        target.send(QuinnMTDatagram {
                            data: packet.to_smallvec(),
                            meta: src_meta,
                        });
                    }
                }
            }

            if keep == 0 {
                // Every datagram in this batch belongs to another endpoint. The
                // batch is already consumed from the socket, so loop to receive
                // the next one rather than re-reading stale buffers.
                continue;
            }
            return Poll::Ready(Ok(keep));
        }
    }
}

/// Connection ID generator that keeps a connection's packets on the endpoint
/// that owns it.
///
/// quinn generates a fresh local connection ID per connection and uses it as the
/// destination connection ID on every packet the client sends afterwards. This
/// generator only returns IDs whose hash (using the same function and modulus
/// as `QuinnMTChannels::select`) equals `id`, so all of a connection's
/// packets route back to this endpoint regardless of the random connection ID
/// the client chose for its first Initial.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct QuinnMTConnectionIdGenerator {
    id: usize,
    channels: Arc<QuinnMTChannels>,
}

impl QuinnMTConnectionIdGenerator {
    #[inline]
    const fn new(id: usize, channels: Arc<QuinnMTChannels>) -> Self {
        Self { id, channels }
    }
}

impl quinn::ConnectionIdGenerator for QuinnMTConnectionIdGenerator {
    #[inline]
    fn generate_cid(&mut self) -> quinn::ConnectionId {
        let len = {
            let guard = self.channels.inner.lock();
            guard.len().max(1)
        };
        let cid_len = self.channels.cid_len;
        let mut bytes: smallvec::SmallVec<[u8; 8]> = smallvec::smallvec![0u8; cid_len];
        loop {
            rand::rng().fill_bytes(&mut bytes);
            if endpoint_index(&bytes, len) == self.id {
                return quinn::ConnectionId::new(&bytes);
            }
        }
    }

    #[inline]
    fn cid_len(&self) -> usize {
        self.channels.cid_len
    }

    #[inline]
    fn cid_lifetime(&self) -> Option<Duration> {
        None
    }
}

/// Extract the connection ID used for routing from a raw QUIC packet,
/// from a short header packet.
///
/// The destination connection ID is the server's chosen connection ID, which is
/// the stable key that maps an incoming packet to the endpoint that owns the
/// connection.
#[inline]
fn extract_short_conn_id(packet: &[u8], cid_len: usize) -> Option<&[u8]> {
    let &first = packet.first()?;
    if first & 0x80 == 0 {
        // Short header: flag (1) + DCID (cid_len) ...
        packet.get(1..=cid_len)
    } else {
        None
    }
}

/// A queue of [`QuinnMTDatagram`]s, used for buffering incoming datagrams before they
/// are delivered to the application.
///
/// This queue also supports wakers so that it can be used in poll functions of Futures.
#[derive(Debug)]
struct QuinnMTDatagramQueue {
    // Here, Mutex is fine, since QuinnMTRuntime is supposed to be per-thread
    inner: Mutex<VecDeque<QuinnMTDatagram>>,
    wakers: Mutex<smallvec::SmallVec<[Waker; 8]>>,
}

impl QuinnMTDatagramQueue {
    #[inline]
    fn new() -> Self {
        Self::default()
    }

    #[inline]
    fn try_recv(&self) -> Option<QuinnMTDatagram> {
        let mut inner = self.inner.lock();
        inner.pop_front()
    }

    #[inline]
    fn poll_recv(&self, cx: &Context<'_>) -> Poll<QuinnMTDatagram> {
        let mut inner = self.inner.lock();
        inner.pop_front().map_or_else(
            || {
                self.wakers.lock().push(cx.waker().clone());
                Poll::Pending
            },
            Poll::Ready,
        )
    }

    #[inline]
    fn send(&self, datagram: QuinnMTDatagram) {
        self.inner.lock().push_back(datagram);
        // A receiver registers its waker while it still holds `inner`, so a
        // push that lands after its empty check is always followed by this
        // drain seeing the waker.
        let wakers = std::mem::take(&mut *self.wakers.lock());
        for waker in wakers {
            waker.wake();
        }
    }
}

impl Default for QuinnMTDatagramQueue {
    #[inline]
    fn default() -> Self {
        Self {
            inner: parking_lot::Mutex::new(VecDeque::with_capacity(64)),
            wakers: parking_lot::Mutex::new(smallvec::SmallVec::new()),
        }
    }
}
