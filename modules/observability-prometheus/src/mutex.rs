static LISTENER_MUTEX: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[derive(Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ListenerMutexGuard {
    _guard: std::sync::Arc<tokio::sync::MutexGuard<'static, ()>>,
}

impl ListenerMutexGuard {
    pub(crate) async fn acquire() -> Self {
        Self {
            _guard: std::sync::Arc::new(LISTENER_MUTEX.lock().await),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    #[tokio::test]
    async fn test_listener_mutex_guard() {
        let guard = ListenerMutexGuard::acquire().await;
        let guard_clone = guard.clone();
        let would_wait = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let ww_clone = would_wait.clone();
        let next_guard_task = tokio::spawn(async move {
            let _ = ListenerMutexGuard::acquire().await;
            assert!(
                !ww_clone.load(std::sync::atomic::Ordering::Relaxed),
                "should not wait"
            );
        });
        would_wait.store(false, std::sync::atomic::Ordering::Relaxed);
        drop(guard);
        drop(guard_clone);
        next_guard_task.await.unwrap();
    }
}
