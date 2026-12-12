//! `ferron-precompress --check` with standard output closed, as when its
//! output is piped to `head`.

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
