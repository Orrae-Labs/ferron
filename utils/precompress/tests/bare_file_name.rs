//! `ferron-precompress` run on a file named without a directory, from the
//! directory that holds it.

use std::path::Path;
use std::process::Command;
use std::time::{Duration, SystemTime};

const OLD: &str = "app.0c1d2e3f.js";
const NEW: &str = "app.3f9a1c2b.js";

/// Script-like text from a fixed word list, the same on every run.
fn script(len: usize) -> Vec<u8> {
    const WORDS: [&str; 8] = [
        "const", "value", "return", "function", "render", "state", "await", "fetch",
    ];
    let mut state = 7_u64;
    let mut out = Vec::with_capacity(len + 16);
    while out.len() < len {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let index = usize::try_from(state >> 61).expect("3 bits fit in usize");
        out.extend_from_slice(WORDS[index].as_bytes());
        out.push(if state & 0x0f == 0 { b'\n' } else { b' ' });
    }
    out
}

fn write_versions(directory: &Path) {
    let old = script(32 * 1024);
    let mut new = old.clone();
    new.splice(
        16_000..16_000,
        b"const release = 'second';\n".iter().copied(),
    );
    std::fs::write(directory.join(OLD), &old).expect("write old version");
    std::fs::write(directory.join(NEW), &new).expect("write new version");
    let now = SystemTime::now();
    for (name, age) in [(OLD, 60), (NEW, 30)] {
        std::fs::File::options()
            .write(true)
            .open(directory.join(name))
            .and_then(|file| file.set_modified(now - Duration::from_secs(age)))
            .expect("set modification time");
    }
}

fn precompress(directory: &Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_ferron-precompress"))
        .args(args)
        .current_dir(directory)
        .output()
        .expect("run ferron-precompress")
}

fn deltas(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(directory)
        .expect("read directory")
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter(|name| {
            name.starts_with(&format!("{NEW}."))
                && (name.ends_with(".dcz") || name.ends_with(".dcb"))
        })
        .collect();
    names.sort();
    names
}

#[test]
fn a_bare_file_name_uses_the_versions_next_to_it() {
    let directory = tempfile::tempdir().expect("temp dir");
    write_versions(directory.path());

    let built = precompress(directory.path(), &["--dictionaries", NEW]);
    assert!(built.status.success(), "{built:?}");
    // One delta per coding, against the one earlier version.
    assert_eq!(deltas(directory.path()).len(), 2, "{built:?}");

    let checked = precompress(directory.path(), &["--check", NEW]);
    assert!(checked.status.success(), "{checked:?}");
}

#[test]
fn the_same_file_through_its_directory_gives_the_same_deltas() {
    // Control: the path form that already worked.
    let directory = tempfile::tempdir().expect("temp dir");
    write_versions(directory.path());
    let path = directory.path().join(NEW);
    let built = precompress(
        directory.path(),
        &["--dictionaries", path.to_str().expect("UTF-8 path")],
    );
    assert!(built.status.success(), "{built:?}");
    assert_eq!(deltas(directory.path()).len(), 2, "{built:?}");
}

#[test]
fn a_bare_file_name_finds_its_version_in_the_previous_build() {
    let current = tempfile::tempdir().expect("temp dir");
    let previous = tempfile::tempdir().expect("temp dir");
    write_versions(current.path());
    // The earlier version exists only in the previous build.
    std::fs::rename(current.path().join(OLD), previous.path().join(OLD)).expect("move old version");
    let previous_path = previous.path().to_str().expect("UTF-8 path");

    let built = precompress(current.path(), &["--previous", previous_path, NEW]);
    assert!(built.status.success(), "{built:?}");
    assert_eq!(deltas(current.path()).len(), 2, "{built:?}");
}
