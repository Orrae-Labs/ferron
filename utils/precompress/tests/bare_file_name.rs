//! `ferron-precompress` run on a file named without a directory, from the
//! directory that holds it.

use std::path::Path;
use std::process::Command;
use std::time::{Duration, SystemTime};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const OLD: &str = "app.0c1d2e3f.js";
const NEW: &str = "app.3f9a1c2b.js";

/// Script-like text from a fixed word list, the same on every run.
fn script(len: usize) -> TestResult<Vec<u8>> {
    const WORDS: [&str; 8] = [
        "const", "value", "return", "function", "render", "state", "await", "fetch",
    ];
    let mut state = 7_u64;
    let mut out = Vec::with_capacity(len + 16);
    while out.len() < len {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let word = WORDS
            .get(usize::try_from(state >> 61)?)
            .ok_or("a 3-bit index is within the 8 words")?;
        out.extend_from_slice(word.as_bytes());
        out.push(if state.trailing_zeros() >= 4 {
            b'\n'
        } else {
            b' '
        });
    }
    Ok(out)
}

fn write_versions(directory: &Path) -> TestResult {
    let old = script(32 * 1024)?;
    let mut new = old.clone();
    new.splice(
        16_000..16_000,
        b"const release = 'second';\n".iter().copied(),
    );
    std::fs::write(directory.join(OLD), &old)?;
    std::fs::write(directory.join(NEW), &new)?;
    set_modified(&directory.join(OLD), 0)?;
    set_modified(&directory.join(NEW), 30)?;
    Ok(())
}

/// Sets a fixed modification time `offset_secs` after an arbitrary base,
/// so the tests do not read the clock.
fn set_modified(path: &Path, offset_secs: u64) -> TestResult {
    std::fs::File::options()
        .write(true)
        .open(path)?
        .set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000 + offset_secs))?;
    Ok(())
}

fn precompress(directory: &Path, args: &[&str]) -> TestResult<std::process::Output> {
    Ok(Command::new(env!("CARGO_BIN_EXE_ferron-precompress"))
        .args(args)
        .current_dir(directory)
        .output()?)
}

fn deltas(directory: &Path) -> TestResult<Vec<String>> {
    let mut names: Vec<String> = std::fs::read_dir(directory)?
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter(|name| {
            name.starts_with(&format!("{NEW}."))
                && Path::new(name)
                    .extension()
                    .is_some_and(|extension| extension == "dcz" || extension == "dcb")
        })
        .collect();
    names.sort();
    Ok(names)
}

#[test]
fn a_bare_file_name_uses_the_versions_next_to_it() -> TestResult {
    let directory = tempfile::tempdir().expect("temp dir");
    write_versions(directory.path())?;

    let built = precompress(directory.path(), &["--dictionaries", NEW])?;
    assert!(built.status.success(), "{built:?}");
    // One delta per coding, against the one earlier version.
    let delta_names = deltas(directory.path())?;
    assert_eq!(delta_names.len(), 2, "{built:?}");
    // Built after the asset, so --check finds them fresh.
    for name in delta_names {
        set_modified(&directory.path().join(name), 60)?;
    }

    let checked = precompress(directory.path(), &["--check", NEW])?;
    assert!(checked.status.success(), "{checked:?}");
    Ok(())
}

#[test]
fn the_same_file_through_its_directory_gives_the_same_deltas() -> TestResult {
    // Control: the path form that already worked.
    let directory = tempfile::tempdir().expect("temp dir");
    write_versions(directory.path())?;
    let path = directory.path().join(NEW);
    let built = precompress(
        directory.path(),
        &["--dictionaries", path.to_str().expect("UTF-8 path")],
    )?;
    assert!(built.status.success(), "{built:?}");
    assert_eq!(deltas(directory.path())?.len(), 2, "{built:?}");
    Ok(())
}

#[test]
fn a_bare_file_name_finds_its_version_in_the_previous_build() -> TestResult {
    let current = tempfile::tempdir().expect("temp dir");
    let previous = tempfile::tempdir().expect("temp dir");
    write_versions(current.path())?;
    // The earlier version exists only in the previous build.
    std::fs::rename(current.path().join(OLD), previous.path().join(OLD)).expect("move old version");
    let previous_path = previous.path().to_str().expect("UTF-8 path");

    let built = precompress(current.path(), &["--previous", previous_path, NEW])?;
    assert!(built.status.success(), "{built:?}");
    assert_eq!(deltas(current.path())?.len(), 2, "{built:?}");
    Ok(())
}
