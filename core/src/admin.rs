//! Shared admin metrics types for the admin API.
//!
//! Provides atomic counters and RwLock-protected structs for tracking
//! server metrics. The data plane (TCP listener, request handler) updates
//! these counters, and the control plane (admin API handlers) reads them.
//!
//! # Thread safety
//!
//! All fields use lock-free atomics or [`parking_lot::RwLock`] for safe
//! concurrent access from multiple threads.

use std::sync::LazyLock;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU64;
use std::time::{Instant, SystemTime};

/// Default mtime used before any configuration has been loaded.
const DEFAULT_MTIME: SystemTime = SystemTime::UNIX_EPOCH;

/// Metrics for the configuration reload process.
#[non_exhaustive]
pub struct ReloadMetrics {
    /// Timestamp of the last reload attempt.
    pub last_reload_time: SystemTime,
    /// Error message from the last failed reload, if any.
    pub last_reload_error: Option<String>,
    /// Monotonically increasing generation counter for reloads.
    pub active_generation: u64,
}

impl Default for ReloadMetrics {
    #[inline]
    fn default() -> Self {
        Self {
            last_reload_time: SystemTime::now(),
            last_reload_error: None,
            active_generation: 0,
        }
    }
}

/// What became of `io_uring` on the primary threads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IoUringState {
    /// No primary thread has started yet.
    #[default]
    NotStarted,
    /// Configuration leaves `io_uring` off.
    DisabledByConfig,
    /// Configuration enables `io_uring`, but the kernel does not support it.
    Unsupported,
    /// Configuration enables `io_uring` and the kernel supports it, but no
    /// primary thread's runtime has reported whether it came up on it.
    Attempting,
    /// The kernel supports `io_uring`, but the primary thread's runtime came
    /// up without it and fell back to epoll.
    InitFailed,
    /// The primary threads run on `io_uring`.
    Enabled,
}

impl IoUringState {
    /// True when configuration enables `io_uring` and the kernel supports
    /// it, whether or not initialization then succeeded.
    // FIXME: the admin API and metrics report this as `io_uring_supported`,
    // so a kernel that supports io_uring reads as unsupported whenever
    // configuration disables it.
    #[inline]
    #[must_use]
    pub const fn was_attempted(self) -> bool {
        match self {
            Self::NotStarted | Self::DisabledByConfig | Self::Unsupported => false,
            Self::Attempting | Self::InitFailed | Self::Enabled => true,
        }
    }

    /// The state once a primary thread is about to build a runtime that
    /// tries `io_uring`. A state another primary thread already reported is
    /// kept.
    #[inline]
    #[must_use]
    pub const fn attempt_started(self) -> Self {
        match self {
            Self::NotStarted => Self::Attempting,
            Self::DisabledByConfig
            | Self::Unsupported
            | Self::Attempting
            | Self::InitFailed
            | Self::Enabled => self,
        }
    }

    #[inline]
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        match self {
            Self::NotStarted
            | Self::DisabledByConfig
            | Self::Unsupported
            | Self::Attempting
            | Self::InitFailed => false,
            Self::Enabled => true,
        }
    }
}

/// Metrics for the runtime.
#[derive(Default)]
#[non_exhaustive]
pub struct RuntimeMetrics {
    /// Number of primary (per-CPU) threads.
    pub primary_threads: usize,
    pub io_uring: IoUringState,
}

/// Global metrics store for admin API endpoints.
///
/// Counters are updated from the data plane (TCP listener and request
/// handler) and read by the control plane (admin API axum handlers).
///
/// Access the singleton via [`ADMIN_METRICS`].
#[non_exhaustive]
pub struct AdminMetrics {
    /// Server start time, used to compute uptime.
    pub start_time: Instant,
    /// Currently active TCP connections (incremented on accept, decremented on close).
    pub connections_active: AtomicU64,
    /// Total HTTP requests served across all HTTP servers.
    pub requests_total: AtomicU64,
    /// Total configuration reloads performed.
    pub reloads: AtomicU64,
    /// Total number of observability events dropped by non-blocking sinks.
    pub observability_events_dropped: AtomicU64,
    /// Approximate current number of enqueued observability events across sinks.
    pub observability_event_queue_len: AtomicU64,
    /// Metrics related to configuration reloads.
    pub reload_metrics: parking_lot::RwLock<ReloadMetrics>,
    /// Metrics related to runtime (thread count, `io_uring` status).
    pub runtime_metrics: parking_lot::RwLock<RuntimeMetrics>,
    /// Content hash of the loaded configuration (xxh3 hex).
    pub config_hash: parking_lot::RwLock<String>,
    /// Last modification time of the configuration source.
    pub config_mtime: parking_lot::RwLock<SystemTime>,
    /// Whether configuration drift is currently detected.
    pub config_drift: AtomicBool,
    /// Whether configuration drift hints are enabled.
    pub config_drift_hints_enabled: AtomicBool,
    /// Configuration metadata for drift detection (files + mtime from last load).
    pub config_drift_metadata: parking_lot::RwLock<Option<ConfigurationDriftMetadata>>,
}

/// Metadata used for configuration drift detection.
///
/// Stored after each successful configuration load. The server compares
/// current file mtimes against [`config_mtime`](Self::config_mtime) to
/// detect whether configuration files have changed.
pub struct ConfigurationDriftMetadata {
    /// Files that were loaded in the last successful configuration load.
    pub config_files: Vec<std::path::PathBuf>,
    /// Last modification time recorded at the last successful load.
    pub config_mtime: SystemTime,
}

impl AdminMetrics {
    /// Create a new metrics instance with the current time as start.
    #[inline]
    #[must_use]
    pub fn new() -> Self {
        Self {
            start_time: Instant::now(),
            connections_active: AtomicU64::new(0),
            requests_total: AtomicU64::new(0),
            reloads: AtomicU64::new(0),
            observability_events_dropped: AtomicU64::new(0),
            observability_event_queue_len: AtomicU64::new(0),
            reload_metrics: parking_lot::RwLock::new(ReloadMetrics::default()),
            runtime_metrics: parking_lot::RwLock::new(RuntimeMetrics::default()),
            config_hash: parking_lot::RwLock::new(String::new()),
            config_mtime: parking_lot::RwLock::new(DEFAULT_MTIME),
            config_drift: AtomicBool::new(false),
            config_drift_hints_enabled: AtomicBool::new(false),
            config_drift_metadata: parking_lot::RwLock::new(None),
        }
    }
}

impl Default for AdminMetrics {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

/// Global singleton for admin metrics.
pub static ADMIN_METRICS: LazyLock<AdminMetrics> = LazyLock::new(AdminMetrics::new);

/// Check whether configuration files have drifted from their last loaded state.
///
/// Re-stats all files in the metadata and compares their modification times
/// against the recorded mtime. Returns `true` if any file has changed.
#[must_use]
pub fn check_config_drift(metadata: &ConfigurationDriftMetadata) -> bool {
    let mut latest_mtime = std::time::UNIX_EPOCH;
    for file_path in &metadata.config_files {
        if let Ok(m) = std::fs::metadata(file_path)
            && let Ok(mtime) = m.modified()
            && mtime > latest_mtime
        {
            latest_mtime = mtime;
        }
    }
    latest_mtime != metadata.config_mtime
}

#[cfg(test)]
mod tests {
    use super::IoUringState;

    #[test]
    fn io_uring_counts_as_enabled_only_when_running() {
        // Requirement: `io_uring_runtime_enabled` is true only when the
        // primary threads actually run on io_uring.
        for (state, enabled) in [
            (IoUringState::NotStarted, false),
            (IoUringState::DisabledByConfig, false),
            (IoUringState::Unsupported, false),
            (IoUringState::Attempting, false),
            (IoUringState::InitFailed, false),
            (IoUringState::Enabled, true),
        ] {
            assert_eq!(state.is_enabled(), enabled, "{state:?}");
        }
    }

    #[test]
    fn io_uring_reads_as_supported_once_an_attempt_starts() {
        // Requirement: `io_uring_supported` turns true when a primary thread
        // starts building an io_uring runtime, before that runtime reports,
        // and an outcome another thread already reported is not lost.
        assert!(!IoUringState::NotStarted.was_attempted());
        let started = IoUringState::NotStarted.attempt_started();
        assert_eq!(started, IoUringState::Attempting);
        assert!(started.was_attempted());
        assert!(!started.is_enabled());
        for reported in [IoUringState::InitFailed, IoUringState::Enabled] {
            assert_eq!(reported.attempt_started(), reported);
        }
    }
}
