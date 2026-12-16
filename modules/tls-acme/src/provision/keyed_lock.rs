//! Process-wide async locks keyed by name.
//!
//! Certificates are provisioned concurrently, so steps that touch state shared
//! between orders (an ACME account, the challenge for a name) take the lock for
//! that state's key first. The locks work within one process only.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::{Arc, LazyLock};

// FIXME: these maps are process-wide statics, a second owner of provisioning
// state; the ACME task state should own them and pass them to provisioning.
/// Serializes loading, creating, and recreating each cached ACME account.
pub(super) static ACCOUNT_LOCKS: LazyLock<KeyedLocks> = LazyLock::new(KeyedLocks::default);
/// Serializes orders that share a name, whose challenges would collide.
pub(super) static NAME_LOCKS: LazyLock<KeyedLocks> = LazyLock::new(KeyedLocks::default);

/// Async mutexes keyed by name. A key's entry exists while a caller holds or
/// waits for its lock, and is removed when the last of them is done.
#[derive(Default)]
pub(super) struct KeyedLocks(parking_lot::Mutex<HashMap<String, KeyEntry>>);

struct KeyEntry {
    mutex: Arc<tokio::sync::Mutex<()>>,
    /// Callers holding or waiting for `mutex`.
    users: usize,
}

impl KeyedLocks {
    pub(super) async fn lock(&self, key: &str) -> KeyedLockGuard<'_> {
        let (mutex, user) = {
            let mut entries = self.0.lock();
            let entry = entries.entry(key.to_string()).or_insert_with(|| KeyEntry {
                mutex: Arc::default(),
                users: 0,
            });
            entry.users += 1;
            (
                Arc::clone(&entry.mutex),
                KeyUser {
                    locks: self,
                    key: key.to_string(),
                },
            )
        };
        // A cancelled wait drops `user`, which gives up its share of the entry.
        let guard = mutex.lock_owned().await;
        KeyedLockGuard {
            _guard: guard,
            _user: user,
        }
    }
}

/// A held lock from [`KeyedLocks::lock`].
pub(super) struct KeyedLockGuard<'a> {
    // Declared first so the mutex is released before `_user` can remove the
    // entry: a caller arriving after the removal gets a fresh mutex, which
    // must not be lockable while this one is still held.
    _guard: tokio::sync::OwnedMutexGuard<()>,
    _user: KeyUser<'a>,
}

/// One caller's share of a key's entry, given up on drop.
struct KeyUser<'a> {
    locks: &'a KeyedLocks,
    key: String,
}

impl Drop for KeyUser<'_> {
    fn drop(&mut self) {
        let mut entries = self.locks.0.lock();
        if let Entry::Occupied(mut entry) = entries.entry(std::mem::take(&mut self.key)) {
            entry.get_mut().users -= 1;
            if entry.get().users == 0 {
                entry.remove();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn test_same_key_waits_other_keys_do_not() {
        let locks = KeyedLocks::default();
        let held = locks.lock("a").await;
        // Another key is free while "a" is held.
        assert!(
            tokio::time::timeout(Duration::from_millis(100), locks.lock("b"))
                .await
                .is_ok()
        );
        // The same key waits until the holder lets go.
        assert!(
            tokio::time::timeout(Duration::from_millis(100), locks.lock("a"))
                .await
                .is_err()
        );
        drop(held);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), locks.lock("a"))
                .await
                .is_ok()
        );
    }

    // Requirement: the map holds a key only while a caller holds or waits
    // for its lock, so names seen once do not accumulate.
    #[tokio::test]
    async fn test_entry_lives_while_held_or_awaited() {
        let locks = KeyedLocks::default();
        let held = locks.lock("a").await;
        let mut waiter = Box::pin(locks.lock("a"));
        assert!(futures_util::poll!(waiter.as_mut()).is_pending());

        // The holder leaves while a waiter remains: the entry stays.
        drop(held);
        assert_eq!(locks.0.lock().len(), 1);
        let second = waiter.await;
        assert_eq!(locks.0.lock().len(), 1);
        drop(second);
        assert_eq!(locks.0.lock().len(), 0);

        // A waiter cancelled after the holder left removes the entry.
        let held = locks.lock("b").await;
        let mut cancelled = Box::pin(locks.lock("b"));
        assert!(futures_util::poll!(cancelled.as_mut()).is_pending());
        drop(held);
        assert_eq!(locks.0.lock().len(), 1);
        drop(cancelled);
        assert_eq!(locks.0.lock().len(), 0);
    }
}
