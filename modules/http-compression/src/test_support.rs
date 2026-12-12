//! Helpers shared by the crate's Unix-only unit tests.

use std::path::Path;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

/// How long a call that must not block gets before its test fails.
const BLOCKING_LIMIT: Duration = Duration::from_secs(10);

/// Creates a FIFO at `path`, without running an external program.
pub(crate) fn make_fifo(path: &Path) {
    use nix::sys::stat::Mode;

    nix::unistd::mkfifo(path, Mode::S_IRUSR | Mode::S_IWUSR).unwrap();
}

/// Runs `work` on its own thread and returns its result, or fails the
/// test when it has not returned within [`BLOCKING_LIMIT`]. The test
/// then fails instead of hanging; the blocked thread is left behind.
pub(crate) fn without_blocking<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        // The test may have stopped waiting; then nobody needs the result.
        let _receiver_gone = sender.send(work());
    });
    receiver
        .recv_timeout(BLOCKING_LIMIT)
        .unwrap_or_else(|error| panic!("the call blocked for {BLOCKING_LIMIT:?}: {error}"))
}
