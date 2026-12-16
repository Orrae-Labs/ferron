//! Distributed lockfiles for ACME provisioning.
//!
//! When `cache` points at a shared filesystem, only one node may create an
//! ACME order for a given certificate at a time. Coordination uses lockfiles
//! in the same directory with no extension:
//! - `lock_certificate_<hash>` pairs with `certificate_<hash>`
//! - `lock_account_<hash>` pairs with `account_<hash>`
//! - `lock_hostname_<hash>` pairs with `hostname_<hash>` (on-demand)
//!
//! Mechanism (NFS-safe, no `flock` which needs `lockd`):
//! - Acquire with atomic `O_CREAT|O_EXCL` (`create_new`). Exactly one node wins.
//! - Lock content is JSON `{owner, started_at_unix, heartbeat_at_unix, ...}`.
//! - Holder rewrites `heartbeat_at_unix` every [`HEARTBEAT_SECS`].
//! - Peers treat a lock as stale when `now - heartbeat_at > LEASE_SECS` and
//!   break it (remove + retry). Crashes/deadlocks therefore self-heal within
//!   one lease instead of wedging forever.
//! - Release only removes the file when it still holds our `owner` token, so a
//!   node never deletes a peer's fresh lock (prevents stealing/deadlock).
//! - Dropping a guard without releasing it (a cancelled order) removes the
//!   file the same way, so a reload never leaves a lock to wait out.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::io::AsyncWriteExt;

use crate::cache::is_valid_key;

/// Lease after which a lock without heartbeat is considered stale/dead.
pub const LOCK_LEASE_SECS: u64 = 300;
/// Interval at which the holder refreshes the heartbeat.
pub const HEARTBEAT_SECS: u64 = 30;
/// How long to wait between acquire retries (plus small deterministic jitter).
pub const RETRY_DELAY_MS: u64 = 500;
/// Files younger than this with unreadable content are treated as contended
/// (a peer is mid-write), not stale.
pub const UNPARSEABLE_GRACE_SECS: u64 = 30;
/// Clock-skew tolerance: headers dated this far in the future are never stale.
pub const FUTURE_SKEW_TOLERANCE_SECS: u64 = 300;

/// Lockfile payload.
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
pub struct LockHeader {
    /// Unique owner token (`host-pid-nanos`), used to avoid deleting peers' locks.
    pub owner: String,
    pub started_at_unix: u64,
    pub heartbeat_at_unix: u64,
    /// Human label for logs (e.g. domains or `contact;directory`).
    pub label: String,
    /// ACME directory URL, for debugging which provider the holder uses.
    pub directory: String,
}

/// Outcome of a non-blocking acquire attempt.
#[derive(Debug)]
pub enum TryAcquireOutcome {
    /// This node now holds the lock.
    Acquired(DistributedLockGuard),
    /// A live peer holds the lock.
    Contended { owner: String, age_secs: u64 },
    /// The lockfile is younger than [`UNPARSEABLE_GRACE_SECS`] and does not
    /// parse yet, so a peer is likely still writing it.
    MidWrite { age_secs: u64 },
    /// A dead lock was removed. `previous_owner` is `None` when its content
    /// did not parse. The path is free for the next attempt.
    StaleBroken {
        previous_owner: Option<String>,
        age_secs: u64,
    },
    /// Acquisition failed for an I/O reason.
    Error(std::io::Error),
}

/// Result of [`acquire_with_timeout`]. `stale_broken` reports whether a dead
/// lock was removed while waiting.
#[derive(Debug)]
pub enum LockAcquisition {
    /// This node now holds the lock.
    Acquired {
        guard: DistributedLockGuard,
        stale_broken: bool,
    },
    /// A peer still held the lock when the deadline passed.
    TimedOut { stale_broken: bool },
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn now_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos())
}

/// Builds a unique owner token for this acquisition.
#[must_use]
pub fn owner_token() -> String {
    let host = std::env::var("HOSTNAME").unwrap_or_else(|_| "ferron".to_string());
    let host: String = host
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .take(64)
        .collect();
    format!("{}-{}-{}", host, std::process::id(), now_nanos())
}

/// Returns true when `header` should be considered stale/dead at `now`.
#[must_use]
pub const fn is_stale(header: &LockHeader, now: u64) -> bool {
    // Peer clock ahead of us: never break, avoid false stale during skew.
    if header.heartbeat_at_unix > now.saturating_add(FUTURE_SKEW_TOLERANCE_SECS) {
        return false;
    }
    now.saturating_sub(header.heartbeat_at_unix) > LOCK_LEASE_SECS
}

async fn file_age_secs(path: &Path) -> Option<u64> {
    let meta = tokio::fs::metadata(path).await.ok()?;
    let modified = meta.modified().ok()?;
    SystemTime::now()
        .duration_since(modified)
        .map(|d| d.as_secs())
        .ok()
}

/// RAII guard for a held distributed lock.
///
/// Call [`DistributedLockGuard::release`] to stop the heartbeat and remove the
/// lockfile (only if it still holds our token). Dropping the guard does the
/// same synchronously, for orders cancelled before they could release.
pub struct DistributedLockGuard {
    dir: PathBuf,
    key: String,
    owner: String,
    started_at: u64,
    heartbeat: Option<tokio::task::JoinHandle<()>>,
}

impl std::fmt::Debug for DistributedLockGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DistributedLockGuard")
            .field("dir", &self.dir)
            .field("key", &self.key)
            .field("owner", &self.owner)
            .field("started_at", &self.started_at)
            .finish_non_exhaustive()
    }
}

impl DistributedLockGuard {
    /// Releases the lock if it still holds our token. Always aborts the heartbeat.
    pub async fn release(mut self) {
        if let Some(handle) = &self.heartbeat {
            handle.abort();
        }
        let path = self.dir.join(&self.key);
        // Only delete our own lock — a peer may have taken over after a stale break.
        let ours = tokio::fs::read(&path)
            .await
            .is_ok_and(|b| holds(&b, &self.owner, self.started_at));
        if ours {
            let _best_effort_removal = tokio::fs::remove_file(&path).await;
        }
        // Released: `Drop` has nothing left to do. Until here, a cancelled
        // `release()` still leaves the handle for `Drop` to clean up after.
        self.heartbeat = None;
    }
}

/// Whether lockfile `bytes` still carry the given owner token.
fn holds(bytes: &[u8], owner: &str, started_at: u64) -> bool {
    serde_json::from_slice::<LockHeader>(bytes)
        .is_ok_and(|h| h.owner == owner && h.started_at_unix == started_at)
}

impl Drop for DistributedLockGuard {
    fn drop(&mut self) {
        // Stop heartbeating so a dropped guard can never overwrite a peer's
        // lock taken over after our lease expired.
        if let Some(handle) = self.heartbeat.take() {
            handle.abort();
            // Dropped without `release()`, e.g. when a configuration reload
            // cancels an in-flight order. Remove our lockfile, or the restarted
            // ACME task would treat it as a live peer's lock until the lease
            // expires; its acquire retries far longer than the removal takes.
            // The lease remains the backstop for crashed holders.
            let path = self.dir.join(&self.key);
            let owner = std::mem::take(&mut self.owner);
            let started_at = self.started_at;
            let remove = move || {
                if std::fs::read(&path).is_ok_and(|b| holds(&b, &owner, started_at)) {
                    let _best_effort_removal = std::fs::remove_file(&path);
                }
            };
            // Off the async worker, so a hung cache filesystem can't stall it.
            match tokio::runtime::Handle::try_current() {
                Ok(runtime) => drop(runtime.spawn_blocking(remove)),
                Err(_) => remove(),
            }
        }
    }
}

async fn write_header_atomic(dir: &Path, key: &str, header: &LockHeader) {
    if let Ok(bytes) = serde_json::to_vec(header) {
        crate::cache::AcmeCache::File(dir.to_path_buf())
            .set(key, bytes)
            .await
            .ok();
    }
}

fn spawn_heartbeat(
    dir: PathBuf,
    key: String,
    owner: String,
    started_at: u64,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(HEARTBEAT_SECS)).await;
            // Re-check ownership before every rewrite so a stale-broken former
            // holder stops instead of clobbering the new owner's lock.
            let path = dir.join(&key);
            let current: Option<LockHeader> = tokio::fs::read(&path)
                .await
                .ok()
                .and_then(|b| serde_json::from_slice(&b).ok());
            match current {
                Some(h) if h.owner == owner && h.started_at_unix == started_at => {
                    let refreshed = LockHeader {
                        heartbeat_at_unix: now_unix(),
                        ..h
                    };
                    write_header_atomic(&dir, &key, &refreshed).await;
                }
                _ => break,
            }
        }
    })
}

/// Attempts once to acquire `lock_key` in `dir` (non-blocking).
///
/// Stale locks are broken (removed) and reported as `StaleBroken` so the
/// caller can retry or skip this cycle; the next attempt will then race
/// fairly via `create_new`.
pub async fn try_acquire(
    dir: &Path,
    lock_key: &str,
    label: &str,
    directory: &str,
) -> TryAcquireOutcome {
    if !is_valid_key(lock_key) || !lock_key.starts_with("lock_") {
        return TryAcquireOutcome::Error(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid lock key: {lock_key:?}"),
        ));
    }
    if let Err(e) = tokio::fs::create_dir_all(dir).await {
        return TryAcquireOutcome::Error(e);
    }
    let path = dir.join(lock_key);
    let owner = owner_token();
    let now = now_unix();

    match tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .await
    {
        Ok(mut file) => {
            let header = LockHeader {
                owner: owner.clone(),
                started_at_unix: now,
                heartbeat_at_unix: now,
                label: label.to_string(),
                directory: directory.to_string(),
            };
            let bytes = serde_json::to_vec(&header).unwrap_or_default();
            if let Err(e) = async {
                file.write_all(&bytes).await?;
                file.flush().await.unwrap_or_default();
                file.sync_all().await.unwrap_or_default();
                Ok::<(), std::io::Error>(())
            }
            .await
            {
                let _best_effort_removal = tokio::fs::remove_file(&path).await;
                return TryAcquireOutcome::Error(e);
            }
            drop(file);
            let heartbeat =
                spawn_heartbeat(dir.to_path_buf(), lock_key.to_string(), owner.clone(), now);
            TryAcquireOutcome::Acquired(DistributedLockGuard {
                dir: dir.to_path_buf(),
                key: lock_key.to_string(),
                owner,
                started_at: now,
                heartbeat: Some(heartbeat),
            })
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            // Someone holds (or held) the lock. Inspect it.
            let existing = tokio::fs::read(&path).await.ok();
            let parsed: Option<LockHeader> = existing
                .as_deref()
                .and_then(|b| serde_json::from_slice(b).ok());
            if let Some(header) = parsed {
                if is_stale(&header, now_unix()) {
                    // Break the dead lock; caller retries and races fairly.
                    let _best_effort_removal = tokio::fs::remove_file(&path).await;
                    let age = now_unix().saturating_sub(header.heartbeat_at_unix);
                    TryAcquireOutcome::StaleBroken {
                        previous_owner: Some(header.owner),
                        age_secs: age,
                    }
                } else {
                    let age = now_unix().saturating_sub(header.heartbeat_at_unix);
                    TryAcquireOutcome::Contended {
                        owner: header.owner,
                        age_secs: age,
                    }
                }
            } else {
                // Unparseable (peer mid-write or crashed mid-write).
                let age = file_age_secs(&path).await.unwrap_or(0);
                if age > UNPARSEABLE_GRACE_SECS {
                    let _best_effort_removal = tokio::fs::remove_file(&path).await;
                    TryAcquireOutcome::StaleBroken {
                        previous_owner: None,
                        age_secs: age,
                    }
                } else {
                    TryAcquireOutcome::MidWrite { age_secs: age }
                }
            }
        }
        Err(e) => TryAcquireOutcome::Error(e),
    }
}

/// Tries to acquire the lock until `deadline`, with backoff + jitter.
///
/// I/O errors other than contention abort early with the error.
///
/// # Errors
///
/// Returns the I/O error when creating, writing or inspecting the lockfile
/// fails for a reason other than the lock being held.
pub async fn acquire_with_timeout(
    dir: &Path,
    lock_key: &str,
    label: &str,
    directory: &str,
    deadline: std::time::Duration,
) -> Result<LockAcquisition, std::io::Error> {
    let start = std::time::Instant::now();
    let mut stale_broken = false;
    let mut attempt: u64 = 0;
    loop {
        match try_acquire(dir, lock_key, label, directory).await {
            TryAcquireOutcome::Acquired(guard) => {
                return Ok(LockAcquisition::Acquired {
                    guard,
                    stale_broken,
                });
            }
            TryAcquireOutcome::Error(e) => return Err(e),
            TryAcquireOutcome::StaleBroken { .. } => {
                stale_broken = true;
                // Retry immediately: the path is now free and create_new decides fairly.
            }
            TryAcquireOutcome::Contended { .. } | TryAcquireOutcome::MidWrite { .. } => {
                if start.elapsed() >= deadline {
                    return Ok(LockAcquisition::TimedOut { stale_broken });
                }
                attempt += 1;
                // Deterministic jitter from time+pid so restarted peers desynchronize
                // without needing a `rand` dependency (thundering-herd damping).
                let jitter = (now_nanos() % 250) as u64 + (u64::from(std::process::id()) % 100);
                let backoff = RETRY_DELAY_MS
                    .saturating_mul(attempt.min(4))
                    .saturating_add(jitter)
                    .min(2000);
                // Don't oversleep past the deadline.
                let remaining = deadline.saturating_sub(start.elapsed());
                let sleep_ms =
                    backoff.min(u64::try_from(remaining.as_millis()).unwrap_or(u64::MAX));
                if sleep_ms > 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(sleep_ms)).await;
                }
            }
        }
        if start.elapsed() >= deadline {
            return Ok(LockAcquisition::TimedOut { stale_broken });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// The guard and stale-break flag of an acquisition that must succeed.
    fn acquired(acquisition: LockAcquisition) -> (DistributedLockGuard, bool) {
        match acquisition {
            LockAcquisition::Acquired {
                guard,
                stale_broken,
            } => (guard, stale_broken),
            LockAcquisition::TimedOut { .. } => panic!("lock acquisition timed out"),
        }
    }

    /// A runtime with one blocking thread, which runs blocking tasks in the
    /// order they were spawned.
    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap()
    }

    /// Waits until every blocking task spawned before this call has run.
    async fn drain_blocking_tasks() {
        tokio::task::spawn_blocking(|| ()).await.unwrap();
    }

    #[test]
    fn test_is_stale_logic() {
        let fresh = LockHeader {
            owner: "a".into(),
            started_at_unix: 1000,
            heartbeat_at_unix: 1000,
            label: String::new(),
            directory: String::new(),
        };
        assert!(!is_stale(&fresh, 1000 + LOCK_LEASE_SECS));
        assert!(is_stale(&fresh, 1000 + LOCK_LEASE_SECS + 1));
        // Far-future heartbeat (clock skew) is never stale.
        let future = LockHeader {
            heartbeat_at_unix: 10_000,
            ..fresh
        };
        assert!(!is_stale(&future, 100));
    }

    #[tokio::test]
    async fn test_acquire_contend_release_cycle() {
        let tmp = tempfile::tempdir().unwrap();
        // Requirement: the first acquire on a fresh shared cache creates the
        // lock directory.
        let dir = &tmp.path().join("locks");
        let key = "lock_certificate_test1";
        let (guard, _) = acquired(
            acquire_with_timeout(dir, key, "example.com", "dir", Duration::from_secs(5))
                .await
                .unwrap(),
        );
        // Second acquire while held times out.
        std::assert_matches!(
            acquire_with_timeout(dir, key, "example.com", "dir", Duration::from_millis(600))
                .await
                .unwrap(),
            LockAcquisition::TimedOut {
                stale_broken: false
            }
        );
        // Release frees the path for the next acquirer.
        guard.release().await;
        let (third, _) = acquired(
            acquire_with_timeout(dir, key, "example.com", "dir", Duration::from_secs(5))
                .await
                .unwrap(),
        );
        third.release().await;
    }

    #[tokio::test]
    async fn test_stale_lock_is_broken() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let key = "lock_certificate_stale1";
        let dead = LockHeader {
            owner: "dead-peer".into(),
            started_at_unix: 1,
            heartbeat_at_unix: 1, // ancient → stale
            label: "example.com".into(),
            directory: "dir".into(),
        };
        tokio::fs::write(dir.join(key), serde_json::to_vec(&dead).unwrap())
            .await
            .unwrap();
        let (guard, stale_broken) = acquired(
            acquire_with_timeout(dir, key, "example.com", "dir", Duration::from_secs(5))
                .await
                .unwrap(),
        );
        assert!(stale_broken);
        guard.release().await;
    }

    // Requirement: an unparseable lockfile younger than the grace period is a
    // peer still writing it; an older one is dead and is removed.
    #[tokio::test]
    async fn test_unparseable_lock_is_mid_write_then_stale() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let key = "lock_certificate_unparseable1";
        let path = dir.join(key);
        std::fs::write(&path, b"{\"owner\":").unwrap();
        std::assert_matches!(
            try_acquire(dir, key, "example.com", "dir").await,
            TryAcquireOutcome::MidWrite { .. }
        );
        assert!(path.exists());

        let past = SystemTime::now() - std::time::Duration::from_secs(UNPARSEABLE_GRACE_SECS + 10);
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(past)
            .unwrap();
        std::assert_matches!(
            try_acquire(dir, key, "example.com", "dir").await,
            TryAcquireOutcome::StaleBroken {
                previous_owner: None,
                ..
            }
        );
        assert!(!path.exists());
    }

    // Requirement: a lock whose heartbeat is older than the lease is removed,
    // and the outcome names its previous owner.
    #[tokio::test]
    async fn test_stale_lock_reports_previous_owner() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let key = "lock_certificate_staleowner1";
        let dead = LockHeader {
            owner: "dead-peer".into(),
            started_at_unix: 1,
            heartbeat_at_unix: 1,
            label: "example.com".into(),
            directory: "dir".into(),
        };
        tokio::fs::write(dir.join(key), serde_json::to_vec(&dead).unwrap())
            .await
            .unwrap();
        std::assert_matches!(
            try_acquire(dir, key, "example.com", "dir").await,
            TryAcquireOutcome::StaleBroken {
                previous_owner: Some(owner),
                ..
            } if owner == "dead-peer"
        );
        assert!(!dir.join(key).exists());
    }

    #[tokio::test]
    async fn test_release_never_deletes_peer_lock() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let key = "lock_certificate_peer1";
        let (guard, _) = acquired(
            acquire_with_timeout(dir, key, "example.com", "dir", Duration::from_secs(5))
                .await
                .unwrap(),
        );
        // Simulate a peer taking over (e.g. our lease expired): overwrite file.
        let peer = LockHeader {
            owner: "peer-owner".into(),
            started_at_unix: now_unix(),
            heartbeat_at_unix: now_unix(),
            label: "example.com".into(),
            directory: "dir".into(),
        };
        tokio::fs::write(dir.join(key), serde_json::to_vec(&peer).unwrap())
            .await
            .unwrap();
        guard.release().await;
        // Peer's lock must survive our release.
        assert!(tokio::fs::try_exists(dir.join(key)).await.unwrap());
    }

    // Requirement: a guard dropped without release (a cancelled order)
    // removes its own lockfile, so the next acquirer gets the lock without
    // waiting out the lease or breaking a stale lock.
    #[test]
    fn test_dropped_guard_removes_own_lock() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let key = "lock_certificate_drop1";
        runtime().block_on(async {
            let (guard, _) = acquired(
                acquire_with_timeout(dir, key, "example.com", "dir", Duration::from_secs(5))
                    .await
                    .unwrap(),
            );
            drop(guard);
            drain_blocking_tasks().await;
            assert!(!dir.join(key).exists());

            let (next, stale_broken) = acquired(
                acquire_with_timeout(dir, key, "example.com", "dir", Duration::from_secs(5))
                    .await
                    .unwrap(),
            );
            assert!(!stale_broken);
            next.release().await;
        });
    }

    // Requirement: a dropped guard never removes a lock a peer took over.
    #[test]
    fn test_dropped_guard_never_deletes_peer_lock() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let key = "lock_certificate_droppeer1";
        runtime().block_on(async {
            let (guard, _) = acquired(
                acquire_with_timeout(dir, key, "example.com", "dir", Duration::from_secs(5))
                    .await
                    .unwrap(),
            );
            let peer = LockHeader {
                owner: "peer-owner".into(),
                started_at_unix: now_unix(),
                heartbeat_at_unix: now_unix(),
                label: "example.com".into(),
                directory: "dir".into(),
            };
            tokio::fs::write(dir.join(key), serde_json::to_vec(&peer).unwrap())
                .await
                .unwrap();
            drop(guard);
            drain_blocking_tasks().await;
            assert!(dir.join(key).exists());
        });
    }

    #[tokio::test]
    async fn test_invalid_lock_key_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let err = acquire_with_timeout(dir, "../evil", "x", "d", Duration::from_millis(100))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }
}
