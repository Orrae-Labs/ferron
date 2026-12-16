static LISTENER_MUTEX: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

#[derive(Clone)]
pub(super) struct ListenerMutexGuard {
    _permit: std::sync::Arc<tokio::sync::SemaphorePermit<'static>>,
}

impl ListenerMutexGuard {
    #[expect(
        clippy::expect_used,
        reason = "`acquire` errors only on a closed semaphore; `LISTENER_MUTEX` is private to this module and nothing calls `close` on it"
    )]
    pub(super) async fn acquire() -> Self {
        Self {
            _permit: std::sync::Arc::new(
                LISTENER_MUTEX
                    .acquire()
                    .await
                    .expect("listener mutex acquire failed"),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::task::Poll;

    use super::*;

    // Requirement: at most one admin listener holds the bind at a time, so a
    // second `acquire` waits while a guard is alive and completes once the
    // guard is dropped.
    #[tokio::test]
    async fn test_listener_mutex_guard() {
        let guard = ListenerMutexGuard::acquire().await;
        let mut next_acquire = std::pin::pin!(ListenerMutexGuard::acquire());
        let first_poll_is_pending =
            std::future::poll_fn(|cx| Poll::Ready(next_acquire.as_mut().poll(cx).is_pending()))
                .await;
        assert!(first_poll_is_pending);
        drop(guard);
        let _next_guard = next_acquire.await;
    }
}
