//! Lightweight logging module with stdio and Windows Event Log backends.
//!
//! This module provides a simple, low-overhead logging interface. On all
//! platforms logs go to stdout/stderr. On Windows, when running as a
//! service, logs are routed to the Windows Event Log instead.
//!
//! # Usage
//!
//! ```ignore
//! // Initialize once at startup
//! ferron_core::logging::init_stdio_logger(ferron_core::logging::LogLevel::Info)?;
//!
//! // Log messages via macros
//! ferron_core::log_info!("Server started on port {}", 8080);
//! ferron_core::log_error!("Failed to bind: {}", err);
//! ```
//!
//! # Log levels
//!
//! | Level | Macro | Purpose |
//! |---|---|---|
//! | [`Error`](LogLevel::Error) | [`log_error!`](crate::log_error) | Fatal or recoverable errors |
//! | [`Warn`](LogLevel::Warn) | [`log_warn!`](crate::log_warn) | Unexpected but non-fatal conditions |
//! | [`Info`](LogLevel::Info) | [`log_info!`](crate::log_info) | Startup, shutdown, and lifecycle events |
//! | [`Debug`](LogLevel::Debug) | [`log_debug!`](crate::log_debug) | Detailed diagnostic information |

use std::io::IsTerminal;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;

#[cfg(windows)]
use parking_lot::Mutex;

/// Log severity levels, ordered from most to least severe.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum LogLevel {
    /// Fatal or recoverable errors.
    Error = 0,
    /// Unexpected but non-fatal conditions.
    Warn = 1,
    /// Startup, shutdown, and lifecycle events.
    Info = 2,
    /// Detailed diagnostic information.
    Debug = 3,
}

impl LogLevel {
    #[inline]
    const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "ERROR",
            Self::Warn => "WARN",
            Self::Info => "INFO",
            Self::Debug => "DEBUG",
        }
    }

    #[inline]
    const fn color_code(self) -> &'static str {
        match self {
            Self::Error => "\x1b[31m", // Red
            Self::Warn => "\x1b[33m",  // Yellow
            Self::Info => "\x1b[36m",  // Cyan
            Self::Debug => "\x1b[35m", // Magenta
        }
    }
}

/// Logger backend types.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum LoggerBackend {
    /// Windows Event Log (only available on Windows).
    #[cfg(windows)]
    EventLog,
    /// Standard output for info/debug, standard error for warnings/errors.
    Stdio,
}

#[cfg(windows)]
struct WindowsEventSource {
    handle: windows::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
impl WindowsEventSource {
    fn new(source_name: &str) -> anyhow::Result<Self> {
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::INVALID_HANDLE_VALUE;
        use windows::Win32::System::EventLog::RegisterEventSourceW;

        let source_name_wide: Vec<u16> = source_name.encode_utf16().chain(Some(0)).collect();
        // SAFETY: both arguments are null or NUL-terminated UTF-16 buffers that
        // outlive the call.
        #[expect(unsafe_code, reason = "Win32 FFI call; no safe wrapper exists")]
        let handle =
            unsafe { RegisterEventSourceW(PCWSTR::null(), PCWSTR(source_name_wide.as_ptr())) }?;

        if handle == INVALID_HANDLE_VALUE {
            anyhow::bail!("Failed to register event source");
        }

        Ok(Self { handle })
    }

    fn log(&self, level: LogLevel, message: &str) {
        use windows::core::PCWSTR;
        use windows::Win32::System::EventLog::{
            ReportEventW, EVENTLOG_AUDIT_SUCCESS, EVENTLOG_ERROR_TYPE, EVENTLOG_INFORMATION_TYPE,
            EVENTLOG_WARNING_TYPE,
        };

        let event_type = match level {
            LogLevel::Error => EVENTLOG_ERROR_TYPE,
            LogLevel::Warn => EVENTLOG_WARNING_TYPE,
            LogLevel::Info => EVENTLOG_INFORMATION_TYPE,
            LogLevel::Debug => EVENTLOG_AUDIT_SUCCESS,
        };

        let message_wide: Vec<u16> = message.encode_utf16().chain(Some(0)).collect();
        let strings = [PCWSTR(message_wide.as_ptr())];

        // SAFETY: `handle` is a live event source and `strings` points at a
        // NUL-terminated buffer that outlives the call.
        #[expect(unsafe_code, reason = "Win32 FFI call; no safe wrapper exists")]
        let _logging_cannot_report_its_own_failure = unsafe {
            ReportEventW(
                self.handle,
                event_type,
                0,
                1000, // This will cause Windows Event Viewer to display fallback string.
                None,
                0,
                Some(&strings),
                None,
            )
        };
    }
}

#[cfg(windows)]
impl Drop for WindowsEventSource {
    fn drop(&mut self) {
        use windows::Win32::System::EventLog::DeregisterEventSource;
        // SAFETY: `handle` came from RegisterEventSourceW and is released once, here.
        #[expect(unsafe_code, reason = "Win32 FFI call; no safe wrapper exists")]
        let _nothing_to_do_on_failure_during_drop = unsafe { DeregisterEventSource(self.handle) };
    }
}

/// Global logger instance.
///
/// There is one logger per process, initialized once via [`init`],
/// [`init_stdio_logger`], or (on Windows) `init_service_logger`. All
/// subsequent log calls go through this instance.
pub struct AppLogger {
    backend: LoggerBackend,
    max_level: AtomicUsize,
    is_tty: bool,
    #[cfg(windows)]
    event_source: Mutex<Option<WindowsEventSource>>,
}

// SAFETY: the event-source HANDLE is a process-wide token from
// RegisterEventSourceW. ReportEventW and DeregisterEventSource accept it from
// any thread, and the Mutex in AppLogger serializes every use.
#[cfg(windows)]
#[expect(
    unsafe_code,
    reason = "HANDLE is a raw pointer, so the compiler cannot see that the event source may move between threads"
)]
unsafe impl Send for WindowsEventSource {}

static GLOBAL_LOGGER: OnceLock<AppLogger> = OnceLock::new();

/// Get the global logger instance
fn get_logger() -> Option<&'static AppLogger> {
    GLOBAL_LOGGER.get()
}

/// Check whether the global logger has been initialized.
#[inline]
#[must_use]
pub fn is_init() -> bool {
    get_logger().is_some()
}

/// Initialize the logger with the specified backend and maximum level.
///
/// Call this once at server startup before any log macros.
///
/// # Errors
///
/// Returns an error if the logger has already been initialized.
pub fn init(backend: LoggerBackend, level: LogLevel) -> anyhow::Result<()> {
    let is_tty = matches!(backend, LoggerBackend::Stdio) && std::io::stdout().is_terminal();
    let logger = AppLogger {
        backend,
        max_level: AtomicUsize::new(level as usize),
        is_tty,
        #[cfg(windows)]
        event_source: Mutex::new(None),
    };

    GLOBAL_LOGGER
        .set(logger)
        .map_err(|_| anyhow::anyhow!("Logger already initialized"))?;

    Ok(())
}

/// Initialize logger for Windows service (uses Event Log).
///
/// # Errors
///
/// Returns an error if the event source cannot be registered or the logger
/// has already been initialized.
#[cfg(windows)]
pub fn init_service_logger(service_name: &str, level: LogLevel) -> anyhow::Result<()> {
    let logger = AppLogger {
        backend: LoggerBackend::EventLog,
        max_level: AtomicUsize::new(level as usize),
        is_tty: false, // Windows Event Log isn't a TTY
        event_source: Mutex::new(Some(WindowsEventSource::new(service_name)?)),
    };

    GLOBAL_LOGGER
        .set(logger)
        .map_err(|_| anyhow::anyhow!("Logger already initialized"))?;

    Ok(())
}

/// Initialize logger for console application (uses stdout/stderr).
///
/// # Errors
///
/// Returns an error if the logger has already been initialized.
#[inline]
pub fn init_stdio_logger(level: LogLevel) -> anyhow::Result<()> {
    let is_tty = std::io::stdout().is_terminal();
    let logger = AppLogger {
        backend: LoggerBackend::Stdio,
        max_level: AtomicUsize::new(level as usize),
        is_tty,
        #[cfg(windows)]
        event_source: Mutex::new(None),
    };

    GLOBAL_LOGGER
        .set(logger)
        .map_err(|_| anyhow::anyhow!("Logger already initialized"))?;

    Ok(())
}

impl AppLogger {
    fn log(&self, level: LogLevel, message: &str) {
        if level as usize > self.max_level.load(Ordering::Relaxed) {
            return;
        }

        let timestamp = chrono::Local::now().format("%Y-%m-%d %H:%M:%S%.3f");

        // Indented message
        let message = message.to_string().replace('\n', "\n  ");

        let formatted = if self.is_tty {
            let color = level.color_code();
            let reset = "\x1b[0m";
            format!(
                "{}[{} {}]{} {}",
                color,
                timestamp,
                level.as_str(),
                reset,
                message.trim()
            )
        } else {
            format!("[{} {}] {}", timestamp, level.as_str(), message.trim())
        };

        match self.backend {
            LoggerBackend::Stdio => {
                if level == LogLevel::Error {
                    eprintln!("{formatted}");
                } else {
                    println!("{formatted}");
                }
            }
            #[cfg(windows)]
            LoggerBackend::EventLog => {
                if let Some(source) = self.event_source.lock().as_ref() {
                    source.log(level, &formatted);
                }
            }
        }
    }

    fn flush() {
        use std::io::{stderr, stdout, Write};
        let _stdout_flush_failure_has_nowhere_to_go = stdout().flush();
        let _stderr_flush_failure_has_nowhere_to_go = stderr().flush();
    }

    #[inline]
    fn set_max_level(&self, level: LogLevel) {
        self.max_level.store(level as usize, Ordering::Relaxed);
    }
}

/// Set the maximum log level at runtime.
///
/// Messages above this level are silently dropped.
pub fn set_max_level(level: LogLevel) {
    if let Some(logger) = get_logger() {
        logger.set_max_level(level);
    }
}

/// Get the current maximum log level.
#[inline]
#[must_use]
pub fn max_level() -> LogLevel {
    get_logger()
        .and_then(|logger| match logger.max_level.load(Ordering::Relaxed) {
            0 => Some(LogLevel::Error),
            1 => Some(LogLevel::Warn),
            2 => Some(LogLevel::Info),
            3 => Some(LogLevel::Debug),
            _ => None,
        })
        .unwrap_or(LogLevel::Error)
}

/// Check if a log level is currently enabled.
#[inline]
#[must_use]
pub fn enabled(level: LogLevel) -> bool {
    level <= max_level()
}

/// Internal log function used by the logging macros.
#[inline]
pub fn log(level: LogLevel, message: &str) {
    if let Some(logger) = get_logger() {
        logger.log(level, message);
    }
}

/// Flush the logger's output streams.
#[inline]
pub fn flush() {
    if get_logger().is_some() {
        AppLogger::flush();
    }
}

/// Logging macro for info-level messages
#[macro_export]
macro_rules! log_info {
    ($($arg:tt)*) => {
        if $crate::logging::enabled($crate::logging::LogLevel::Info) {
            $crate::logging::log($crate::logging::LogLevel::Info, &format!($($arg)*));
        }
    };
}

/// Logging macro for error-level messages
#[macro_export]
macro_rules! log_error {
    ($($arg:tt)*) => {
        if $crate::logging::enabled($crate::logging::LogLevel::Error) {
            $crate::logging::log($crate::logging::LogLevel::Error, &format!($($arg)*));
        }
    };
}

/// Logging macro for debug-level messages
#[macro_export]
macro_rules! log_debug {
    ($($arg:tt)*) => {
        if $crate::logging::enabled($crate::logging::LogLevel::Debug) {
            $crate::logging::log($crate::logging::LogLevel::Debug, &format!($($arg)*));
        }
    };
}

/// Logging macro for warning-level messages
#[macro_export]
macro_rules! log_warn {
    ($($arg:tt)*) => {
        if $crate::logging::enabled($crate::logging::LogLevel::Warn) {
            $crate::logging::log($crate::logging::LogLevel::Warn, &format!($($arg)*));
        }
    };
}
