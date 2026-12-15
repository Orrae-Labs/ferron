//! Secondary Tokio runtime handle for blocking/distributed backends.
//!
//! Request stages run on primary `zincio` threads. The `redis` crate
//! requires a Tokio runtime, so all Redis I/O is spawned onto the
//! secondary Tokio runtime captured during `Module::start` (same pattern
//! as `http-proxy` and `http-cache`).

use std::sync::OnceLock;

/// Captured secondary runtime handle.
static SECONDARY_HANDLE: OnceLock<tokio::runtime::Handle> = OnceLock::new();

/// Try to get the captured secondary handle, if `Module::start` ran.
#[inline]
pub(super) fn try_get_secondary_handle() -> Option<tokio::runtime::Handle> {
    SECONDARY_HANDLE.get().cloned()
}

/// Capture the secondary handle from inside `Runtime::block_on`.
///
/// Must be called from `Module::start` via `runtime.block_on(...)`, where
/// `Handle::current()` refers to the secondary Tokio runtime.
#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn capture_secondary_handle(
    runtime: &ferron_core::runtime::Runtime,
) -> tokio::runtime::Handle {
    let handle = runtime.block_on(async move { tokio::runtime::Handle::current() });
    // A second capture keeps the first handle; both point at the same secondary runtime.
    let _already_captured = SECONDARY_HANDLE.set(handle.clone());
    handle
}

/// Sleep that works on both primary (`zincio`) and secondary/tests (`tokio`).
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
#[expect(
    clippy::future_not_send,
    reason = "the throttle sleep may use zincio timers, which belong to one thread-per-core runtime and never move between threads"
)]
pub(crate) async fn sleep_for_throttle(duration: std::time::Duration) {
    if tokio::runtime::Handle::try_current().is_ok() {
        tokio::time::sleep(duration).await;
    } else {
        zincio::time::sleep(duration).await;
    }
}
