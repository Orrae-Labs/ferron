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
    use super::*;

    #[tokio::test]
    async fn test_listener_mutex_guard() {
        // Requirement: while any clone of a guard is alive, nobody else can
        // take the listener lock; once the last clone drops, the lock is free.
        let guard = ListenerMutexGuard::acquire().await;
        let guard_clone = guard.clone();
        std::assert_matches!(LISTENER_MUTEX.try_lock(), Err(_));

        drop(guard);
        std::assert_matches!(LISTENER_MUTEX.try_lock(), Err(_));

        drop(guard_clone);
        std::assert_matches!(LISTENER_MUTEX.try_lock(), Ok(_));

        let next_guard = ListenerMutexGuard::acquire().await;
        std::assert_matches!(LISTENER_MUTEX.try_lock(), Err(_));
        drop(next_guard);
    }
}
