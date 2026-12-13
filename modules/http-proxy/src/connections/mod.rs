//! Connection pool using thread-local storage.
//!
//! This is a simple, single-threaded pool stored in thread-local storage.
//! Each thread owns its own pool exclusively, eliminating synchronization
//! overhead entirely.

use std::cell::{Cell, OnceCell};
use std::net::IpAddr;
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::thread::ThreadId;
use std::time::Duration;

use crossbeam_queue::SegQueue;
use rustc_hash::FxHashMap;
use tokio_util::sync::CancellationToken;

mod pool;
mod stats;

use self::pool::SingleThreadPool;
use crate::send_request::SendRequestWrapper;
use crate::types::upstream::ResolvedUpstream;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use stats::*;

/// Connection pool key type: (upstream via Arc for cheap cloning, optional client IP for PROXY protocol).
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) type PoolKey = (Arc<ResolvedUpstream>, Option<IpAddr>);

/// Thread-local pool storage.
///
/// Since we use a thread-per-core runtime, each thread gets its own pool.
/// The pools are created once per thread (`OnceCell`); the pools and the
/// capacity marker use their own interior mutability.
struct ThreadLocalPools {
    /// TCP connection pool.
    tcp_pool: Rc<SingleThreadPool<PoolKey, Arc<ResolvedUpstream>, SendRequestWrapper>>,
    /// Unix socket pool (unbounded, separate from TCP pools).
    #[cfg(unix)]
    unix_pool: Rc<SingleThreadPool<PoolKey, Arc<ResolvedUpstream>, SendRequestWrapper>>,
    /// Last per-thread TCP capacity that was synced into this TLS pool.
    last_global_limit: Cell<usize>,
    /// Cached thread ID for this thread, computed once at pool initialization.
    thread_id: ThreadId,
}

// Thread-local storage for connection pools.
thread_local! {
    static TLS_POOLS: OnceCell<ThreadLocalPools> = const { OnceCell::new() };
}

impl ThreadLocalPools {
    /// Creates the pools for the current thread with the given TCP capacity.
    fn new(per_thread: usize) -> Self {
        Self {
            tcp_pool: Rc::new(SingleThreadPool::new(per_thread)),
            #[cfg(unix)]
            unix_pool: Rc::new(SingleThreadPool::new_unbounded()),
            last_global_limit: Cell::new(per_thread),
            thread_id: std::thread::current().id(),
        }
    }

    /// Applies a changed per-thread TCP capacity, if it changed since the last call.
    fn sync_capacity(&self, per_thread: usize) {
        if self.last_global_limit.get() != per_thread {
            self.tcp_pool.update_capacity(per_thread);
            self.last_global_limit.set(per_thread);
        }
    }

    /// The pool for an upstream: the Unix socket pool for `unix:` upstreams,
    /// the TCP pool otherwise.
    #[cfg(unix)]
    const fn pool_for(
        &self,
        upstream: &ResolvedUpstream,
    ) -> &Rc<SingleThreadPool<PoolKey, Arc<ResolvedUpstream>, SendRequestWrapper>> {
        if upstream.proxy_unix.is_some() {
            &self.unix_pool
        } else {
            &self.tcp_pool
        }
    }

    /// The pool for an upstream. Without Unix sockets every upstream uses the TCP pool.
    #[cfg(not(unix))]
    const fn pool_for(
        &self,
        _upstream: &ResolvedUpstream,
    ) -> &Rc<SingleThreadPool<PoolKey, Arc<ResolvedUpstream>, SendRequestWrapper>> {
        &self.tcp_pool
    }
}

/// Waiters for pool capacity, keyed by (local limit upstream, is Unix).
type PendingPulls = FxHashMap<(Option<Arc<ResolvedUpstream>>, bool), SegQueue<CancellationToken>>;

static PENDING_PULLS: LazyLock<parking_lot::RwLock<PendingPulls>> =
    LazyLock::new(|| parking_lot::RwLock::new(FxHashMap::default()));

/// Fast-path flag for `PENDING_PULLS`: when zero, no thread is waiting for a
/// connection and `return_connection_to_pool` can skip the read lock entirely.
static PENDING_PULL_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Concrete pool item type used throughout the proxy.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct PooledConnection {
    inner: Option<self::pool::PoolItem<PoolKey, Arc<ResolvedUpstream>, SendRequestWrapper>>,
}

impl PooledConnection {
    /// Creates a pooled connection from pool item
    const fn new(
        inner: self::pool::PoolItem<PoolKey, Arc<ResolvedUpstream>, SendRequestWrapper>,
    ) -> Self {
        Self { inner: Some(inner) }
    }

    /// Takes the inner value from the item, preventing it from being returned to the pool.
    ///
    /// The pool slot is released when the emptied item drops, and the
    /// connection is recorded as returned without being stored.
    #[inline]
    pub(crate) fn take(mut self) -> Option<SendRequestWrapper> {
        let item = self.inner.take()?;
        if let Some(key) = item.key() {
            POOL_STATS.record_return(get_tls_thread_id(), &key.0, false);
        }
        item.take()
    }
}

impl std::ops::Deref for PooledConnection {
    type Target = self::pool::PoolItem<PoolKey, Arc<ResolvedUpstream>, SendRequestWrapper>;

    #[inline]
    #[expect(
        clippy::expect_used,
        reason = "`inner` is `None` only inside `take` and `drop`, which consume or end the value, so `deref` never sees `None`"
    )]
    fn deref(&self) -> &Self::Target {
        self.inner
            .as_ref()
            .expect("invalid pooled connection state")
    }
}

impl std::ops::DerefMut for PooledConnection {
    #[inline]
    #[expect(
        clippy::expect_used,
        reason = "`inner` is `None` only inside `take` and `drop`, which consume or end the value, so `deref_mut` never sees `None`"
    )]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.inner
            .as_mut()
            .expect("invalid pooled connection state")
    }
}

impl Drop for PooledConnection {
    #[inline]
    fn drop(&mut self) {
        if let Some(key) = self.inner.as_ref().and_then(|k| k.key()) {
            let stored = self.inner.as_ref().is_some_and(|i| i.inner().is_some()); // See what's in `pool.rs`...
            let thread_id = get_tls_thread_id();
            POOL_STATS.record_return(thread_id, &key.0, stored);
        }
    }
}

/// Connection pool manager for the reverse proxy.
///
/// This manager coordinates thread-local pools with a global concurrent limit.
/// Each thread owns its own pool instance, eliminating cross-thread contention.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ConnectionManager {
    /// Pre-thread global limit. Uses `AtomicUsize` for thread-safe interior mutability.
    global_limit_per_thread: AtomicUsize,
    /// Per-upstream local limits, already scaled to the per-thread capacity.
    local_limits: parking_lot::RwLock<FxHashMap<Arc<ResolvedUpstream>, usize>>,
    /// Available parallelism for thread-local pool sizing.
    available_parallelism: usize,
}

impl ConnectionManager {
    /// Creates a new `ConnectionManager` with the given global limit.
    #[inline]
    #[must_use]
    pub(crate) fn with_global_limit(global_limit: usize) -> Self {
        let available_parallelism = std::thread::available_parallelism()
            .ok()
            .map_or(1, std::num::NonZero::get);
        let per_thread = if available_parallelism > 0 {
            global_limit.div_ceil(available_parallelism)
        } else {
            global_limit
        };
        Self {
            global_limit_per_thread: AtomicUsize::new(per_thread),
            local_limits: parking_lot::RwLock::new(FxHashMap::default()),
            available_parallelism,
        }
    }

    /// Set or update a per-upstream local connection limit.
    #[inline]
    pub(crate) fn set_local_limit(&self, upstream: Arc<ResolvedUpstream>, limit: usize) -> usize {
        POOL_STATS.record_local_limit(&upstream, limit);
        self.local_limits.write().insert(upstream, limit);
        limit
    }

    /// Get the local limit value for an upstream.
    #[inline]
    pub(crate) fn get_local_limit(&self, upstream: &Arc<ResolvedUpstream>) -> Option<usize> {
        self.local_limits.read().get(upstream).copied()
    }

    /// Updates the global concurrent connections limit.
    ///
    /// Existing thread-local pools observe the new capacity on their next access.
    #[inline]
    pub(crate) fn update_global_limit(&self, new_limit: usize) {
        let available_parallelism = self.available_parallelism;
        let per_thread = if available_parallelism > 0 {
            new_limit.div_ceil(available_parallelism)
        } else {
            new_limit
        };

        self.global_limit_per_thread
            .store(per_thread, Ordering::Relaxed);
    }

    #[inline]
    async fn wait_until_available(
        &self,
        upstream: Arc<ResolvedUpstream>,
        local_limit: Option<usize>,
        evict: bool,
    ) {
        // Try evicting idle connections first for global limit being hit
        if evict && local_limit.is_none() {
            let at_global_limit = TLS_POOLS.with(|c| {
                c.get().is_some_and(|pool| {
                    let (evicted, at_limit) = if upstream.proxy_unix.is_some() {
                        #[cfg(unix)]
                        let evicted = pool.unix_pool.evict_excess_idle();
                        #[cfg(not(unix))]
                        let evicted: usize = 0;

                        #[cfg(unix)]
                        let at_limit = pool.unix_pool.is_at_global_limit();
                        #[cfg(not(unix))]
                        let at_limit = false;

                        (evicted, at_limit)
                    } else {
                        let evicted = pool.tcp_pool.evict_excess_idle();
                        let at_limit = pool.tcp_pool.is_at_global_limit();

                        (evicted, at_limit)
                    };

                    if evicted > 0 {
                        let thread_id = get_tls_thread_id();
                        POOL_STATS.record_idle_eviction(thread_id, &upstream, evicted);
                    }

                    at_limit
                })
            });

            if !at_global_limit {
                // No need to wait after eviction
                return;
            }
        }

        // Check if local limit is exceeded
        let at_local_limit = local_limit.is_some_and(|ll| {
            TLS_POOLS.with(|c| {
                c.get().is_some_and(|p| {
                    if upstream.proxy_unix.is_some() {
                        #[cfg(unix)]
                        let r = p.unix_pool.is_at_local_limit(&upstream, ll);
                        #[cfg(not(unix))]
                        let r = false;

                        r
                    } else {
                        p.tcp_pool.is_at_local_limit(&upstream, ll)
                    }
                })
            })
        });

        // Pool likely under capacity, wait for a connection to become available
        // Had to wrap in `{ ... }` to prevent subtle `PENDING_PULLS` deadlock,
        // because the lock was held across async boundary.
        PENDING_PULL_COUNT.fetch_add(1, Ordering::Relaxed);
        let cancel_token = {
            // Fast path: concurrent read lock (multiple threads can access simultaneously)
            let pending_pulls_key = (
                at_local_limit.then_some(upstream.clone()),
                upstream.proxy_unix.is_some(),
            );
            let cancel_token = CancellationToken::new();

            let pending_pulls_read = PENDING_PULLS.read();
            let queue_opt = pending_pulls_read.get(&pending_pulls_key);
            if let Some(queue) = queue_opt {
                queue.push(cancel_token.clone());
            } else {
                drop(pending_pulls_read);
                // Slow path: upgrade to write lock only if the queue doesn't exist yet
                PENDING_PULLS
                    .write()
                    .entry(pending_pulls_key)
                    .or_default()
                    .push(cancel_token.clone());
            }

            cancel_token
        };

        // Wait for the connection to be available.
        cancel_token.cancelled().await;
    }

    /// Pulls a connection from the pool, waiting if necessary for one to become available.
    #[inline]
    pub(crate) async fn pull(
        &self,
        upstream: Arc<ResolvedUpstream>,
        client_ip: Option<IpAddr>,
        idle_timeout: Duration,
    ) -> PooledConnection {
        loop {
            if let Some(conn) = self.try_pull(upstream.clone(), client_ip, idle_timeout) {
                // Pool not under capacity.
                return conn;
            }

            self.wait_until_available(upstream.clone(), None, true)
                .await;
        }
    }

    /// Pull a connection from the pool with local limit, waiting if necessary for one to become
    /// available.
    ///
    /// Returns `None` if the pool is at capacity (caller should establish a new connection).
    #[inline]
    pub(crate) async fn pull_with_local_limit(
        &self,
        upstream: Arc<ResolvedUpstream>,
        client_ip: Option<IpAddr>,
        local_limit: Option<usize>,
        idle_timeout: Duration,
    ) -> PooledConnection {
        loop {
            if let Some(conn) = self.try_pull_with_local_limit(
                upstream.clone(),
                client_ip,
                local_limit,
                idle_timeout,
            ) {
                // Pool not under capacity.
                return conn;
            }

            self.wait_until_available(upstream.clone(), local_limit, true)
                .await;
        }
    }

    /// Pulls an existing connection from the pool, waiting if necessary for one to become available.
    #[inline]
    pub(crate) async fn pull_existing(
        &self,
        upstream: Arc<ResolvedUpstream>,
        client_ip: Option<IpAddr>,
        idle_timeout: Duration,
    ) -> PooledConnection {
        loop {
            let mut evict = true;

            if let Some(conn) = self.try_pull(upstream.clone(), client_ip, idle_timeout) {
                evict = false;
                if conn.inner().is_some() {
                    return conn;
                }
            }

            self.wait_until_available(upstream.clone(), None, evict)
                .await;
        }
    }

    /// Pull an existing connection from the pool with local limit, waiting if necessary for
    /// one to become available.
    ///
    /// Returns `None` if the pool is at capacity (caller should establish a new connection).
    #[inline]
    pub(crate) async fn pull_existing_with_local_limit(
        &self,
        upstream: Arc<ResolvedUpstream>,
        client_ip: Option<IpAddr>,
        local_limit: Option<usize>,
        idle_timeout: Duration,
    ) -> PooledConnection {
        loop {
            let mut evict = true;

            if let Some(conn) = self
                .try_pull_with_local_limit(upstream.clone(), client_ip, local_limit, idle_timeout)
                .filter(|c| c.inner().is_some())
            {
                evict = false;
                if conn.inner().is_some() {
                    return conn;
                }
            }

            self.wait_until_available(upstream.clone(), local_limit, evict)
                .await;
        }
    }

    /// Pull a connection from the pool, returning immediately.
    ///
    /// Returns `None` if the pool is at capacity (caller should establish a new connection).
    #[inline]
    fn try_pull(
        &self,
        upstream: Arc<ResolvedUpstream>,
        client_ip: Option<IpAddr>,
        idle_timeout: Duration,
    ) -> Option<PooledConnection> {
        let upstream_for_stats = upstream.clone();
        let key = (upstream, client_ip);
        let per_thread = self.global_limit_per_thread.load(Ordering::Relaxed);

        let result = TLS_POOLS.with(|c| {
            let pools = c.get_or_init(|| ThreadLocalPools::new(per_thread));
            pools.sync_capacity(per_thread);
            pools
                .pool_for(&key.0)
                .pull(key, |c| c.check_ready(Some(idle_timeout)))
        });

        if let Some((item, evicted)) = &result {
            let thread_id = get_tls_thread_id();
            POOL_STATS.record_idle_eviction(thread_id, &upstream_for_stats, *evicted);
            POOL_STATS.record_pull(thread_id, &upstream_for_stats, item.inner().is_some());
        }

        result.map(|(item, _)| PooledConnection::new(item))
    }

    /// Pull a connection with a local limit applied, returning immediately.
    ///
    /// Returns `None` if the local or global limit is reached.
    #[inline]
    fn try_pull_with_local_limit(
        &self,
        upstream: Arc<ResolvedUpstream>,
        client_ip: Option<IpAddr>,
        local_limit: Option<usize>,
        idle_timeout: Duration,
    ) -> Option<PooledConnection> {
        let upstream_for_stats = upstream.clone();
        let upstream_key = upstream;
        let key = (upstream_key.clone(), client_ip);
        let limit = local_limit.map(|limit| (upstream_key, limit));
        let per_thread = self.global_limit_per_thread.load(Ordering::Relaxed);

        let result = TLS_POOLS.with(|c| {
            let pools = c.get_or_init(|| ThreadLocalPools::new(per_thread));
            pools.sync_capacity(per_thread);
            pools
                .pool_for(&key.0)
                .pull_with_local_limit(key, limit, |c| c.check_ready(Some(idle_timeout)))
        });

        if let Some((item, evicted)) = &result {
            let thread_id = get_tls_thread_id();
            POOL_STATS.record_idle_eviction(thread_id, &upstream_for_stats, *evicted);
            POOL_STATS.record_pull(thread_id, &upstream_for_stats, item.inner().is_some());
        }

        result.map(|(item, _)| PooledConnection::new(item))
    }
}

/// Return a connection to the thread-local pool.
///
/// This is used by `TrackedBody` to return connections after the response body
/// is fully consumed.
#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn return_connection_to_pool(
    key: &PoolKey,
    wrapper: SendRequestWrapper,
    local_limit_key: Option<&Arc<ResolvedUpstream>>,
    is_unix: bool,
) {
    let stored = TLS_POOLS.with(|tls| {
        let Some(pools) = tls.get() else {
            return false; // Pool not initialized, discard connection
        };

        let stored = if is_unix {
            #[cfg(unix)]
            let stored = pools.unix_pool.return_connection_with_local_limit(
                key.clone(),
                wrapper,
                local_limit_key,
            );
            #[cfg(not(unix))]
            let stored = false;

            stored
        } else {
            pools
                .tcp_pool
                .return_connection_with_local_limit(key.clone(), wrapper, local_limit_key)
        };

        // Freed capacity may unblock a waiter regardless of storing.
        wake_pending_pull(local_limit_key, is_unix);

        stored
    });

    let thread_id = get_tls_thread_id();
    POOL_STATS.record_return(thread_id, &key.0, stored);
}

/// Discard a pulled pool slot without returning a connection.
///
/// Used when a proxied response body was truncated or abandoned mid-stream:
/// an HTTP/1 connection with unread bytes cannot be safely reused, so the
/// slot is released (outstanding is decremented, waiters are woken) and the
/// connection is dropped instead of parked as idle.
#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn discard_connection_to_pool(
    key: &PoolKey,
    local_limit_key: Option<&Arc<ResolvedUpstream>>,
    is_unix: bool,
) {
    TLS_POOLS.with(|tls| {
        let Some(pools) = tls.get() else {
            return;
        };

        if is_unix {
            #[cfg(unix)]
            pools
                .unix_pool
                .discard_slot_with_local_limit(local_limit_key);
        } else {
            pools
                .tcp_pool
                .discard_slot_with_local_limit(local_limit_key);
        }

        wake_pending_pull(local_limit_key, is_unix);
    });

    let thread_id = get_tls_thread_id();
    POOL_STATS.record_return(thread_id, &key.0, false);
}

/// Wake one waiter for freed pool capacity, if any.
///
/// Shared by the return and discard paths: both release an outstanding slot.
#[inline]
fn wake_pending_pull(local_limit_key: Option<&Arc<ResolvedUpstream>>, is_unix: bool) {
    // Fast path: if no thread is waiting for a connection, skip the
    // PENDING_PULLS lock entirely. This avoids RwLock contention on the
    // hot path when the pool is not exhausted.
    if PENDING_PULL_COUNT.load(Ordering::Relaxed) > 0 {
        let local_waiter = PENDING_PULLS
            .read()
            .get(&(local_limit_key.cloned(), is_unix))
            .and_then(crossbeam_queue::SegQueue::pop);
        if let Some(pending_pull) = local_waiter {
            // Cancel any pending pull for this local limit key, if one exists.
            PENDING_PULL_COUNT.fetch_sub(1, Ordering::Relaxed);
            pending_pull.cancel();
        } else if local_limit_key.is_some() {
            let global_waiter = PENDING_PULLS
                .read()
                .get(&(None, is_unix))
                .and_then(crossbeam_queue::SegQueue::pop);
            if let Some(pending_pull) = global_waiter {
                // Cancel any pending pull for the global key, if one exists.
                PENDING_PULL_COUNT.fetch_sub(1, Ordering::Relaxed);
                pending_pull.cancel();
            }
        }
    }
}

/// Get the cached thread ID from thread-local pool storage.
///
/// Returns the thread ID that was captured when the pool was first initialized,
/// avoiding repeated `std::thread::current().id()` calls.
#[inline]
fn get_tls_thread_id() -> ThreadId {
    TLS_POOLS.with(|c| {
        c.get()
            .map_or_else(|| std::thread::current().id(), |p| p.thread_id)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::Arc;

    fn obtain_test_connection() -> (PooledConnection, ConnectionManager, Arc<ResolvedUpstream>) {
        let upstream = Arc::new(crate::types::upstream::ResolvedUpstream {
            proxy_to: "http://backend".to_string(),
            connect_to: None,
            proxy_unix: None,
            inner: crate::types::upstream::UpstreamInner {
                weight: 1,
                mtls: None,
                priority: 0,
                connection_timeout: None,
                idle_timeout: std::time::Duration::from_secs(60),
                limit: None,
            },
            dns_status: crate::types::upstream::DnsResolutionStatus::default(),
        });
        let item = crate::send_request::SendRequestWrapper::empty();

        let cm = ConnectionManager::with_global_limit(2);
        let mut conn = cm
            .try_pull(upstream.clone(), None, Duration::from_secs(10))
            .expect("failed to pull connection");

        *conn.inner_mut() = Some(item);

        (conn, cm, upstream)
    }

    fn get_stats_snapshot(upstream: &Arc<ResolvedUpstream>) -> (usize, usize) {
        let snapshot = POOL_STATS.snapshot();
        let snapshot_for_upstream = snapshot
            .iter()
            .find(|p| Arc::ptr_eq(&p.0 .1, upstream))
            .expect("snapshot for tested upstream not found");
        snapshot_for_upstream.1
    }

    #[test]
    fn test_pooled_connection_lifecycle_drop() {
        let (conn, _cm, up) = obtain_test_connection();

        // There should be one outstanding connection that's just pulled
        assert_eq!(get_stats_snapshot(&up), (0, 1)); // stats: (idle, outstanding)

        drop(conn);

        // There should be one idle connection that's just returned to the pool
        assert_eq!(get_stats_snapshot(&up), (1, 0));
    }

    #[test]
    fn test_pooled_connection_lifecycle_take() {
        let (conn, _cm, up) = obtain_test_connection();
        assert_eq!(get_stats_snapshot(&up), (0, 1)); // stats: (idle, outstanding)

        let wrapper = conn.take();
        assert!(wrapper.is_some());

        // The taken connection is no longer outstanding and was not stored.
        assert_eq!(get_stats_snapshot(&up), (0, 0));
    }

    #[test]
    fn test_pooled_connection_lifecycle_returninfo() {
        let (mut conn, _cm, up) = obtain_test_connection();

        // There should be one outstanding connection that's just pulled
        assert_eq!(get_stats_snapshot(&up), (0, 1)); // stats: (idle, outstanding)

        let wrapper = conn.inner_mut().take().expect("invalid connection state");
        let ret_info = crate::send_request::PoolReturnInfo::from_item(conn, wrapper, false);
        drop(ret_info);

        // There should be one idle connection that's just returned to the pool
        assert_eq!(get_stats_snapshot(&up), (1, 0));
    }

    #[test]
    fn test_pooled_connection_lifecycle_returninfo_discard() {
        let (mut conn, _cm, up) = obtain_test_connection();

        // There should be one outstanding connection that's just pulled
        assert_eq!(get_stats_snapshot(&up), (0, 1)); // stats: (idle, outstanding)

        let wrapper = conn.inner_mut().take().expect("invalid connection state");
        let ret_info = crate::send_request::PoolReturnInfo::from_item(conn, wrapper, false);
        ret_info.discard();

        // There should be zero idle connections (the connection is discarded earlier)
        assert_eq!(get_stats_snapshot(&up), (0, 0));
    }
}
