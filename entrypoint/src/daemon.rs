//! Unix daemon module for running the web server as a background service.
//!
//! This module provides functionality to daemonize the process using `fork` and `setsid`,
//! manage PID files, and handle Unix signals (SIGINT, SIGTERM, SIGHUP) for graceful shutdown
//! and reload.

#![cfg(unix)]

use std::fs::{self, File};
use std::io::Write;
use std::os::fd::{AsRawFd, IntoRawFd};
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use ferron_core::{log_debug, log_info};

/// Detaches the process from its terminal: fork, `setsid`, then fork again so
/// the daemon is not a session leader and cannot reacquire a controlling
/// terminal. The daemon's umask is 0 and its standard streams point at
/// `/dev/null`.
///
/// Returns which of the three processes the caller now is. Only
/// [`ForkRole::Daemon`] should go on to run the server; the other two should
/// return without doing anything else.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn daemonize() -> Result<ForkRole> {
    use nix::sys::stat::Mode;
    use nix::unistd;

    match fork_process()? {
        unistd::ForkResult::Parent { child } => {
            log_debug!(
                "Parent process (PID {}) forking daemon, child PID: {}",
                unistd::getpid(),
                child
            );
            return Ok(ForkRole::Parent);
        }
        unistd::ForkResult::Child => {}
    }

    unistd::setsid().context("Failed to create new session")?;
    log_debug!("Created new session, SID: {}", unistd::getsid(None)?);

    match fork_process()? {
        unistd::ForkResult::Parent { child } => {
            log_debug!(
                "First child (PID {}) exiting, daemon PID: {}",
                unistd::getpid(),
                child
            );
            return Ok(ForkRole::SessionLeader);
        }
        unistd::ForkResult::Child => {}
    }

    nix::sys::stat::umask(Mode::from_bits_truncate(0));

    redirect_standard_fds_to_dev_null()?;

    log_info!("Daemon process started, PID: {}", unistd::getpid());

    Ok(ForkRole::Daemon)
}

/// Which process the caller is after [`daemonize`].
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum ForkRole {
    /// The original process; the daemon now runs in the background.
    Parent,
    /// The intermediate child that led the new session; it only existed to fork again.
    SessionLeader,
    /// The daemon process that runs the server.
    Daemon,
}

fn fork_process() -> Result<nix::unistd::ForkResult> {
    // SAFETY: `daemonize` runs before the server runtimes and the signal-handler
    // thread start, so the child does not inherit locks held by those threads.
    #[expect(
        unsafe_code,
        reason = "`fork` is unsafe in nix and has no safe wrapper"
    )]
    let result = unsafe { nix::unistd::fork() };
    Ok(result?)
}

fn redirect_standard_fds_to_dev_null() -> Result<()> {
    use nix::fcntl::{OFlag, open};
    use nix::sys::stat::Mode;
    use nix::unistd::{dup2_stderr, dup2_stdin, dup2_stdout};

    let devnull =
        open("/dev/null", OFlag::O_RDWR, Mode::empty()).context("Failed to open /dev/null")?;

    dup2_stdin(&devnull).context("Failed to redirect stdin")?;
    dup2_stdout(&devnull).context("Failed to redirect stdout")?;
    dup2_stderr(&devnull).context("Failed to redirect stderr")?;

    // Close the original fd if it's not 0, 1, or 2. If it is one of them, it now
    // serves as that stdio slot, so give up ownership instead of closing it.
    if devnull.as_raw_fd() > 2 {
        drop(devnull);
    } else {
        let _kept_as_stdio = devnull.into_raw_fd();
    }

    Ok(())
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn write_pid_file(path: &str) -> Result<()> {
    use nix::unistd::getpid;

    let pid = getpid().as_raw();
    let pid_path = Path::new(path);

    if let Some(parent) = pid_path.parent() {
        fs::create_dir_all(parent)
            .context(format!("Failed to create PID file directory: {path}"))?;
    }

    let mut file = File::create(pid_path).context(format!("Failed to create PID file: {path}"))?;

    writeln!(file, "{pid}").context(format!("Failed to write PID to file: {path}"))?;

    file.flush()
        .context(format!("Failed to flush PID file: {path}"))?;

    log_info!("PID file written: {} (PID: {})", path, pid);

    Ok(())
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn remove_pid_file(path: &str) -> Result<()> {
    fs::remove_file(path).context(format!("Failed to remove PID file: {path}"))?;

    log_debug!("PID file removed: {}", path);

    Ok(())
}

/// Check if a PID file exists and contains a valid PID of a running process
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn check_pid_file(path: &str) -> Result<bool> {
    use nix::sys::signal::kill;
    use nix::unistd::Pid;

    let pid_path = Path::new(path);

    if !pid_path.exists() {
        return Ok(false);
    }

    let content =
        fs::read_to_string(pid_path).context(format!("Failed to read PID file: {path}"))?;

    let pid: i32 = content
        .trim()
        .parse()
        .context(format!("Invalid PID in file: {path}"))?;

    // FIXME: `kill` treats 0 as the caller's process group, -1 as every
    // process it can signal, and the negation of an existing process group ID
    // as that group. For those values it succeeds, so the file is reported as
    // a running daemon.
    // Check if the process is running by sending signal 0
    match kill(Pid::from_raw(pid), None) {
        Ok(()) => Ok(true),
        Err(nix::errno::Errno::ESRCH) => Ok(false), // Process doesn't exist
        Err(e) => Err(anyhow::anyhow!("Failed to check process: {e}")),
    }
}

/// Set up Unix signal handlers for graceful shutdown and reload.
///
/// This function spawns a thread that listens for SIGINT, SIGTERM and SIGHUP signals:
/// - SIGINT and SIGTERM trigger a graceful shutdown (cancels `SHUTDOWN_TOKEN`)
/// - SIGHUP triggers a configuration reload (cancels `RELOAD_TOKEN`)
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn setup_signal_handlers() -> Result<()> {
    use ferron_core::shutdown::{RELOAD_TOKEN, SHUTDOWN_TOKEN};
    use signal_hook::consts::signal::{SIGHUP, SIGINT, SIGTERM};
    use signal_hook::iterator::Signals;

    let mut signals = Signals::new([SIGINT, SIGTERM, SIGHUP])
        .context("Failed to set up signal handlers for SIGINT, SIGTERM and SIGHUP")?;
    std::thread::spawn(move || {
        for signal in signals.forever() {
            match signal {
                SIGTERM => {
                    log_debug!("Received SIGTERM, initiating graceful shutdown");
                    SHUTDOWN_TOKEN
                        .swap(Arc::new(tokio_util::sync::CancellationToken::new()))
                        .cancel();
                }
                SIGINT => {
                    log_debug!("Received SIGINT, initiating graceful shutdown");
                    SHUTDOWN_TOKEN
                        .swap(Arc::new(tokio_util::sync::CancellationToken::new()))
                        .cancel();
                }
                SIGHUP => {
                    log_debug!("Received SIGHUP, initiating configuration reload");
                    RELOAD_TOKEN
                        .swap(Arc::new(tokio_util::sync::CancellationToken::new()))
                        .cancel();
                }
                other => log_debug!("Ignoring unexpected signal {}", other),
            }
        }
    });

    log_debug!("Signal handlers installed for SIGINT, SIGTERM and SIGHUP");

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct PidFile {
        path: String,
        _dir: tempfile::TempDir,
    }

    impl PidFile {
        fn in_fresh_dir() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("ferron.pid").to_str().unwrap().to_owned();
            Self { path, _dir: dir }
        }

        fn containing(content: &str) -> Self {
            let pid_file = Self::in_fresh_dir();
            fs::write(&pid_file.path, content).unwrap();
            pid_file
        }
    }

    #[test]
    fn test_pid_file_operations() {
        let pid_file = PidFile::in_fresh_dir();

        write_pid_file(&pid_file.path).unwrap();
        assert_eq!(
            fs::read_to_string(&pid_file.path).unwrap(),
            format!("{}\n", std::process::id())
        );

        assert!(check_pid_file(&pid_file.path).unwrap());

        remove_pid_file(&pid_file.path).unwrap();
        assert!(!Path::new(&pid_file.path).exists());
    }

    #[test]
    fn missing_pid_file_is_not_a_running_daemon() {
        let pid_file = PidFile::in_fresh_dir();
        assert!(!check_pid_file(&pid_file.path).unwrap());
    }

    #[test]
    fn pid_of_no_process_is_not_a_running_daemon() {
        let running = PidFile::containing(&std::process::id().to_string());
        assert!(check_pid_file(&running.path).unwrap());

        // No process can have this PID: Linux caps pid_max at 2^22
        // (PID_MAX_LIMIT), and macOS and FreeBSD stop at 99999.
        let no_process = PidFile::containing(&i32::MAX.to_string());
        assert!(!check_pid_file(&no_process.path).unwrap());
    }

    #[test]
    fn malformed_pid_is_refused() {
        let valid = PidFile::containing(&format!(" {}\n", std::process::id()));
        assert!(check_pid_file(&valid.path).unwrap());

        let malformed = PidFile::containing("ferron\n");
        let error = check_pid_file(&malformed.path).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("Invalid PID in file: {}", malformed.path)
        );
    }
}
