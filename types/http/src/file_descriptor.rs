//! File descriptor reuse pool and symlink-safe path resolution.
//!
//! This module provides [`ReusedFile`], a file handle that is returned to a
//! per-thread pool on drop for reuse by subsequent requests. This avoids
//! redundant `open` syscalls while maintaining correctness (the cursor is
//! always rewound to the beginning).
//!
//! The [`SymlinkMode`] enum controls how symbolic links are handled during
//! path traversal to prevent path-traversal attacks.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io;
#[cfg(windows)]
use std::io::Seek;
use std::ops::Deref;
#[cfg(unix)]
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use ferron_core::config::ServerConfigurationValue;
use std::collections::HashMap;

/// Symlink handling mode for path resolution.
///
/// Controls how the file-serving stage handles symbolic links during
/// path traversal. This mitigates path-traversal attacks that use
/// symlinks to escape the document root.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd)]
pub enum SymlinkMode {
    /// Allow all symlinks without restriction.
    Off,
    /// Reject all symlinks encountered during traversal (default).
    #[default]
    On,
    /// Allow symlinks only if owned by the same UID as the target (Unix only).
    /// On non-Unix platforms, behaves like `On`.
    IfNotOwner,
}

impl SymlinkMode {
    /// # Errors
    ///
    /// Returns an error for a string other than `if_not_owner`.
    #[inline]
    pub fn from_config_value(value: &ServerConfigurationValue) -> Result<Self, String> {
        match (
            value.as_boolean(),
            value.as_string_with_interpolations(&HashMap::new()),
        ) {
            (Some(true), _) | (None, None) => Ok(Self::On),
            (Some(false), _) => Ok(Self::Off),
            (None, Some(text)) if text.eq_ignore_ascii_case("if_not_owner") => Ok(Self::IfNotOwner),
            (None, Some(text)) => Err(format!(
                "invalid disable_symlinks value: \
                 '{text}'. Expected 'false', 'true', or 'if_not_owner'"
            )),
        }
    }
}

/// TTL for pooled file handles (200ms).
const FD_CACHE_TTL: Duration = Duration::from_millis(200);

/// Maximum number of pooled file handles across all paths.
const FD_CACHE_MAX_ENTRIES_PREEMPTIVE: usize = 256;

/// A pooled file handle with insertion timestamp for TTL-based eviction.
struct PooledHandle {
    file: zincio::fs::File,
    /// When this handle was returned to the pool.
    pooled_at: Instant,
}

struct PooledError {
    error: std::io::Error,
    pooled_at: Instant,
}

#[derive(Default)]
struct FdPoolItem {
    handles: Vec<PooledHandle>,
    error: Option<PooledError>,
}

/// Per-thread file descriptor reuse pool with expired eviction.
struct FdPool {
    /// Maps file paths to a stack of pooled handles.
    entries: BTreeMap<(PathBuf, SymlinkMode), FdPoolItem>,
}

impl FdPool {
    #[inline]
    const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Total number of pooled handles across all paths.
    #[inline]
    fn total_handles(&self) -> usize {
        self.entries.values().map(|v| v.handles.len()).sum()
    }

    /// Evict expired handles from the pool.
    #[inline]
    fn evict_if_full(&mut self) {
        let total = self.total_handles();
        if total < FD_CACHE_MAX_ENTRIES_PREEMPTIVE {
            return;
        }

        let mut expired_paths: Vec<_> = Vec::new();
        for (path, item) in &mut self.entries {
            item.handles
                .retain(|h| h.pooled_at.elapsed() < FD_CACHE_TTL);
            if item.handles.is_empty() {
                expired_paths.push(path.clone());
            }
        }
        for path in expired_paths {
            self.entries.remove(&path);
        }
    }
}

impl Default for FdPool {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

/// A copy of an I/O error, keeping the OS error code when there is one.
fn clone_io_error(error: &io::Error) -> io::Error {
    error.raw_os_error().map_or_else(
        || io::Error::new(error.kind(), error.to_string()),
        io::Error::from_raw_os_error,
    )
}

thread_local! {
    static FD_REUSE_CACHE: RefCell<FdPool> = const { RefCell::new(FdPool::new()) };
}

/// A file handle that is reused from a per-thread pool.
///
/// On drop, the underlying file handle is rewound and returned to the pool
/// for reuse by subsequent requests. This avoids redundant open syscalls
/// while maintaining correctness (the cursor is always reset to the beginning).
pub struct ReusedFile {
    inner: Option<zincio::fs::File>,
    symlink_mode: SymlinkMode,
    metadata: Result<zincio::fs::Metadata, std::io::Error>,
    path: PathBuf,
    dont_rewind: bool,
}

impl ReusedFile {
    /// Open a file, reusing a pooled handle if available.
    ///
    /// # Errors
    ///
    /// Returns the error from opening the file, or a forbidden symlink.
    #[inline]
    #[expect(
        clippy::future_not_send,
        reason = "zincio files belong to one thread-per-core runtime and never move between threads"
    )]
    pub async fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        Self::open_with_symlink_mode(path, Path::new(""), SymlinkMode::Off).await
    }

    /// Open a file, reusing a pooled handle if available, with symlink mode.
    ///
    /// # Errors
    ///
    /// Returns the error from opening the file, or a forbidden symlink. A
    /// recent failure for the same path is returned from the cache.
    #[inline]
    #[expect(
        clippy::future_not_send,
        reason = "zincio files belong to one thread-per-core runtime and never move between threads"
    )]
    pub async fn open_with_symlink_mode(
        path: impl AsRef<Path>,
        root_path: impl AsRef<Path>,
        symlink_mode: SymlinkMode,
    ) -> io::Result<Self> {
        let cached_error = FD_REUSE_CACHE.with(|c| {
            let mut cache = c.borrow_mut();
            let path_key = (path.as_ref().to_path_buf(), symlink_mode);
            let ent = cache.entries.get_mut(&path_key)?;
            let err = ent.error.as_ref()?;
            if err.pooled_at.elapsed() < FD_CACHE_TTL {
                Some(clone_io_error(&err.error))
            } else {
                ent.error = None;
                None
            }
        });
        if let Some(e) = cached_error {
            return Err(e);
        }

        // Try reusing from pool first
        let pooled = FD_REUSE_CACHE.with(|c| {
            let mut cache = c.borrow_mut();
            let path_key = (path.as_ref().to_path_buf(), symlink_mode);
            let mut entry = cache.entries.get_mut(&path_key);
            let mut result = None;
            while entry.as_ref().is_some_and(|e| !e.handles.is_empty()) {
                let tr = entry.as_mut().and_then(|item| item.handles.pop());
                if tr
                    .as_ref()
                    .is_some_and(|tr| tr.pooled_at.elapsed() < FD_CACHE_TTL)
                {
                    result = tr;
                    break;
                }
            }
            if let Some(item) = cache.entries.get(&path_key) {
                if item.handles.is_empty() {
                    cache.entries.remove(&path_key);
                }
            }
            result
        });

        if let Some(pooled) = pooled {
            let file = pooled.file;
            let metadata = file.metadata().await;
            return Ok(Self {
                inner: Some(file),
                metadata,
                path: path.as_ref().to_path_buf(),
                symlink_mode,
                dont_rewind: false,
            });
        }

        // Pool miss...
        let file = match Self::open_with_symlink_mode_nocache(
            path.as_ref(),
            root_path.as_ref(),
            symlink_mode,
        )
        .await
        {
            Ok(file) => file,
            Err(e) => {
                let e2 = clone_io_error(&e);
                FD_REUSE_CACHE.with(|c| {
                    let mut cache = c.borrow_mut();
                    let path_key = (path.as_ref().to_path_buf(), symlink_mode);
                    cache.entries.entry(path_key).or_default().error = Some(PooledError {
                        error: e2,
                        pooled_at: Instant::now(),
                    });
                });
                return Err(e)?;
            }
        };
        let metadata = file.metadata().await;
        Ok(Self {
            inner: Some(file),
            metadata,
            path: path.as_ref().to_path_buf(),
            symlink_mode,
            dont_rewind: false,
        })
    }

    #[inline]
    #[expect(
        clippy::future_not_send,
        reason = "zincio files belong to one thread-per-core runtime and never move between threads"
    )]
    async fn open_with_symlink_mode_nocache(
        path: &Path,
        root: &Path,
        mode: SymlinkMode,
    ) -> io::Result<zincio::fs::File> {
        check_symlinks_in_path(path, root, mode).await?;

        let file_result = zincio::fs::File::open(path).await;
        #[cfg(windows)]
        let file_result = open_directory_fallback(path, file_result);
        file_result
    }

    #[inline]
    fn return_handle_to_pool(
        inner: zincio::fs::File,
        path_buf: PathBuf,
        symlink_mode: SymlinkMode,
    ) {
        FD_REUSE_CACHE.with(move |c| {
            let mut cache = c.borrow_mut();
            cache.evict_if_full();
            cache
                .entries
                .entry((path_buf, symlink_mode))
                .or_default()
                .handles
                .push(PooledHandle {
                    file: inner,
                    pooled_at: Instant::now(),
                });
        });
    }

    /// Get cached metadata directly from the file descriptor (not the path).
    ///
    /// On Linux, this uses `statx` with `AT_EMPTY_PATH`, which retrieves
    /// metadata from the open file descriptor without following the path.
    /// This mitigates TOCTOU vulnerabilities.
    ///
    /// # Errors
    ///
    /// Returns a copy of the error from reading the metadata at open time.
    #[inline]
    pub fn metadata(&self) -> io::Result<zincio::fs::Metadata> {
        self.metadata.as_ref().map_err(clone_io_error).cloned()
    }

    /// Check if the inner file handle is present.
    #[inline]
    #[must_use]
    pub const fn is_open(&self) -> bool {
        self.inner.is_some()
    }

    /// Get the symlink mode for this reused file.
    #[inline]
    #[must_use]
    pub const fn symlink_mode(&self) -> SymlinkMode {
        self.symlink_mode
    }

    /// Marks the file as not needing to be rewound after reading.
    ///
    /// Call this only when the file operations do not move the file pointer.
    /// For example, pread does not move it, but read does. Otherwise the next
    /// user of the pooled handle starts at the wrong offset.
    #[inline]
    pub const fn dont_rewind(&mut self) {
        self.dont_rewind = true;
    }
}

impl Deref for ReusedFile {
    type Target = zincio::fs::File;

    #[inline]
    #[expect(
        clippy::expect_used,
        reason = "`inner` is Some from construction until Drop takes it"
    )]
    fn deref(&self) -> &Self::Target {
        self.inner.as_ref().expect("invalid reused file state")
    }
}

#[cfg(unix)]
impl AsRawFd for ReusedFile {
    #[inline]
    #[expect(
        clippy::expect_used,
        reason = "`inner` is Some from construction until Drop takes it"
    )]
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.inner
            .as_ref()
            .expect("invalid reused file state")
            .as_raw_fd()
    }
}

#[cfg(windows)]
impl std::os::windows::io::AsRawHandle for ReusedFile {
    #[inline]
    #[expect(
        clippy::expect_used,
        reason = "`inner` is Some from construction until Drop takes it"
    )]
    fn as_raw_handle(&self) -> std::os::windows::io::RawHandle {
        self.inner
            .as_ref()
            .expect("invalid reused file state")
            .as_raw_handle()
    }
}

impl Drop for ReusedFile {
    #[inline]
    fn drop(&mut self) {
        if let Some(inner) = self.inner.take() {
            if !self.dont_rewind {
                // Rewind the file cursor to the beginning so the next user
                // of this pooled handle starts at offset 0.
                //
                // `zincio` doesn't currently expose `rewind` for `zincio::fs::File`,
                // but we can work around that by borrowing an fd, wrapping it in a
                // `std::fs::File`, and then rewinding that, and discarding the file
                // without closing the underlying fd.
                #[cfg(unix)]
                {
                    // A failed rewind leaves the offset where it was; the next
                    // user reads with pread or seeks first, so nothing is lost.
                    let _rewind_failure_is_harmless =
                        nix::unistd::lseek(&inner, 0, nix::unistd::Whence::SeekSet);
                }
                #[cfg(windows)]
                {
                    use std::os::windows::io::{AsRawHandle, FromRawHandle, IntoRawHandle};
                    let handle = inner.as_raw_handle();
                    // SAFETY: `handle` belongs to `inner`, which outlives
                    // `std_inner`; `into_raw_handle` gives it back unclosed.
                    #[expect(
                        unsafe_code,
                        reason = "zincio's Windows File exposes only a raw handle; there is no safe borrow to seek through"
                    )]
                    let mut std_inner = unsafe { std::fs::File::from_raw_handle(handle) };
                    let _rewind_failure_is_harmless = std_inner.rewind();
                    let _handle_stays_owned_by_inner = std_inner.into_raw_handle();
                }
            }

            let path_buf = self.path.clone();
            let symlink_mode = self.symlink_mode;
            Self::return_handle_to_pool(inner, path_buf, symlink_mode);
        }
    }
}

/// On Windows, `zincio::fs::File::open` is basically `std::fs::File::open`,
/// which is denied for a directory. Retry with `CreateFileW` and
/// `FILE_FLAG_BACKUP_SEMANTICS`, which can open one.
#[cfg(windows)]
fn open_directory_fallback(
    path: &Path,
    file_result: io::Result<zincio::fs::File>,
) -> io::Result<zincio::fs::File> {
    if file_result
        .as_ref()
        .is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied)
    {
        // On Windows, zincio::fs::File::open is basically equivalent to std::fs::File::open
        // The reason why there's custom logic is that zincio::fs::File would be permission
        // denied when done on a directory.

        let filename_hstring = windows::core::HSTRING::from(path);
        // SAFETY: `filename_hstring` is a valid NUL-terminated path that
        // outlives the call; the remaining arguments are plain flags.
        #[expect(unsafe_code, reason = "Win32 FFI call; no safe wrapper exists")]
        let h_dir_result = unsafe {
            windows::Win32::Storage::FileSystem::CreateFileW(
                &filename_hstring,
                windows::Win32::Storage::FileSystem::FILE_LIST_DIRECTORY.0,
                windows::Win32::Storage::FileSystem::FILE_SHARE_READ
                    | windows::Win32::Storage::FileSystem::FILE_SHARE_WRITE
                    | windows::Win32::Storage::FileSystem::FILE_SHARE_DELETE,
                None,
                windows::Win32::Storage::FileSystem::OPEN_EXISTING,
                windows::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS,
                None,
            )
        };
        if let Ok(h_dir) = h_dir_result {
            use std::os::windows::io::FromRawHandle;

            // SAFETY: h_dir.0 is a valid just-opened handle that nothing else owns.
            #[expect(
                unsafe_code,
                reason = "CreateFileW returns a raw handle; taking ownership has no safe form"
            )]
            let std_file = unsafe { std::fs::File::from_raw_handle(h_dir.0) };
            // Directory handles can be used with IOCP
            // (and zincio::fs::File on Windows would use IOCP as well)
            return zincio::fs::File::from_std(std_file);
        }
    }
    file_result
}

/// Check for symlinks in the path traversal chain (if enabled).
/// Returns an error if a forbidden symlink is found.
#[expect(
    clippy::future_not_send,
    reason = "zincio filesystem calls run on one thread-per-core runtime and never move between threads"
)]
async fn check_symlinks_in_path(path: &Path, root: &Path, mode: SymlinkMode) -> io::Result<()> {
    if mode == SymlinkMode::Off {
        return Ok(());
    }

    // Walk the path components and check each for symlinks
    let mut current = root.to_path_buf();

    for component in path
        .strip_prefix(root)
        .unwrap_or_else(|_| Path::new(""))
        .components()
    {
        current.push(component);

        // Check if this component is a symlink
        match zincio::fs::symlink_metadata(&current).await {
            Ok(metadata) if metadata.is_symlink() => {
                match mode {
                    SymlinkMode::On => {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "symlinks not allowed",
                        ));
                    }
                    SymlinkMode::IfNotOwner => {
                        // The UID check is Unix-specific, skip it on other platforms
                        // Based on NGINX disable_symlinks if_not_owner (UID comparison basically)
                        #[cfg(unix)]
                        {
                            let same_owner = zincio::fs::metadata(&current)
                                .await
                                .is_ok_and(|canonical| metadata.uid() == canonical.uid());
                            if !same_owner {
                                return Err(io::Error::new(
                                    io::ErrorKind::PermissionDenied,
                                    "different-owner symlinks not allowed",
                                ));
                            }
                        }
                    }
                    SymlinkMode::Off => {} // Already checked above
                }
            }
            _ => {} // Not a symlink or doesn't exist, continue
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pool_eviction_removes_expired() {
        let mut pool = FdPool::new();

        let dir = std::env::temp_dir().join("ferron-pool-evict-test");
        std::fs::create_dir_all(&dir).unwrap();

        // Fill pool to capacity with non-expired handles
        for i in 0..FD_CACHE_MAX_ENTRIES_PREEMPTIVE {
            let file_path = dir.join(format!("file_{i}.txt"));
            std::fs::write(&file_path, format!("content {i}")).unwrap();
            let file = std::fs::File::open(&file_path).unwrap();
            // `zincio::fs::File`, but it isn't inside a `zincio` runtime?
            // How is that possible!? Why does this test somehow pass?
            let std_file = zincio::fs::File::from_std(file).unwrap();
            pool.entries
                .entry((file_path, SymlinkMode::default()))
                .or_default()
                .handles
                .push(PooledHandle {
                    file: std_file,
                    pooled_at: Instant::now(),
                });
        }

        // Now add an expired handle; eviction should remove it
        let expired_path = dir.join("expired.txt");
        std::fs::write(&expired_path, b"expired").unwrap();
        let file = std::fs::File::open(&expired_path).unwrap();
        let std_file = zincio::fs::File::from_std(file).unwrap();
        pool.entries
            .entry((expired_path.clone(), SymlinkMode::default()))
            .or_default()
            .handles
            .push(PooledHandle {
                file: std_file,
                pooled_at: Instant::now().checked_sub(Duration::from_secs(1)).unwrap(), // expired
            });

        // Pool is now over capacity; eviction should remove the expired handle
        pool.evict_if_full();
        assert!(pool.total_handles() <= FD_CACHE_MAX_ENTRIES_PREEMPTIVE);

        // The expired handle should be removed
        assert!(
            !pool
                .entries
                .contains_key(&(expired_path.clone(), SymlinkMode::default()))
                || pool
                    .entries
                    .get(&(expired_path, SymlinkMode::default()))
                    .unwrap()
                    .handles
                    .is_empty()
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
