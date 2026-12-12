//! `ferron-precompress` with standard output closed, as when its output is
//! piped to `head`. Covers `--check` reports and the progress line printed
//! before each asset is compressed.

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// A fixed modification time, so the test does not depend on the clock.
const BASE_TIME: Duration = Duration::from_secs(1_700_000_000);

/// Two versions of one asset and no deltas, which `--check` reports as a
/// note on standard output and does not count as a problem.
fn write_versions_without_deltas(directory: &Path) -> TestResult {
    for (name, offset) in [("app.0c1d2e3f.js", 0), ("app.3f9a1c2b.js", 30)] {
        let path = directory.join(name);
        std::fs::write(&path, b"const value = 1;\n")?;
        std::fs::File::options()
            .write(true)
            .open(&path)?
            .set_modified(SystemTime::UNIX_EPOCH + BASE_TIME + Duration::from_secs(offset))?;
    }
    Ok(())
}

fn check(directory: &Path, stdout: Stdio) -> TestResult<std::process::Output> {
    Ok(Command::new(env!("CARGO_BIN_EXE_ferron-precompress"))
        .args(["--check", "."])
        .current_dir(directory)
        .stdout(stdout)
        .output()?)
}

#[test]
fn check_with_a_closed_stdout_exits_cleanly() -> TestResult {
    let directory = tempfile::tempdir()?;
    write_versions_without_deltas(directory.path())?;
    let (reader, writer) = std::io::pipe()?;
    // Nothing reads the pipe, so the first write gets `BrokenPipe`.
    drop(reader);

    let checked = check(directory.path(), Stdio::from(writer))?;
    assert_eq!(checked.status.code(), Some(0), "{checked:?}");
    assert!(checked.stderr.is_empty(), "{checked:?}");
    Ok(())
}

#[test]
fn check_with_an_open_stdout_prints_the_note() -> TestResult {
    // Control: the same fixture prints the note when stdout is read.
    let directory = tempfile::tempdir()?;
    write_versions_without_deltas(directory.path())?;

    let checked = check(directory.path(), Stdio::piped())?;
    assert_eq!(checked.status.code(), Some(0), "{checked:?}");
    let stdout = String::from_utf8(checked.stdout)?;
    assert_eq!(stdout.lines().count(), 1, "{stdout}");
    assert!(
        stdout.contains("app.3f9a1c2b.js: note: earlier versions exist"),
        "{stdout}"
    );
    Ok(())
}

#[test]
fn check_with_a_closed_stdout_still_fails_on_a_stale_delta() -> TestResult {
    let directory = tempfile::tempdir()?;
    write_versions_without_deltas(directory.path())?;
    // A delta older than its asset, with no valid header.
    let delta = directory
        .path()
        .join(format!("app.3f9a1c2b.js.{}.dcz", "a".repeat(64)));
    std::fs::write(&delta, b"x")?;
    std::fs::File::options()
        .write(true)
        .open(&delta)?
        .set_modified(SystemTime::UNIX_EPOCH + BASE_TIME)?;
    let (reader, writer) = std::io::pipe()?;
    drop(reader);

    let checked = check(directory.path(), Stdio::from(writer))?;
    assert_eq!(checked.status.code(), Some(1), "{checked:?}");
    assert_eq!(
        String::from_utf8(checked.stderr)?,
        "2 dictionary delta problem(s) found\n"
    );
    Ok(())
}

#[test]
fn assets_are_compressed_when_stdout_is_closed() {
    let assets = tempfile::tempdir().unwrap();
    let asset = assets.path().join("app.js");
    std::fs::write(&asset, "console.log('hello');\n".repeat(64)).unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_ferron-precompress"))
        .arg(assets.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Closing the only reader makes every write to the pipe fail with
    // `BrokenPipe` (Rust ignores SIGPIPE).
    drop(child.stdout.take());
    let output = child.wait_with_output().unwrap();

    assert!(
        output.status.success(),
        "{:?}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    for extension in ["gz", "deflate", "br", "zst"] {
        let sidecar = assets.path().join(format!("app.js.{extension}"));
        assert!(sidecar.is_file(), "{} is missing", sidecar.display());
    }
}

#[test]
fn progress_is_printed_when_stdout_is_open() {
    // Control for the closed-stdout test: the same run with a reader
    // prints a progress line for the asset.
    let assets = tempfile::tempdir().unwrap();
    std::fs::write(assets.path().join("app.js"), "console.log('hello');\n").unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_ferron-precompress"))
        .arg(assets.path())
        .output()
        .unwrap();

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        stdout.contains("Compressing asset at ") && stdout.contains("app.js..."),
        "{stdout}"
    );
}
