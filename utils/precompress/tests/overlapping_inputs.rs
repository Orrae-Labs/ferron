//! `ferron-precompress` run with arguments that list one file more than
//! once.

use std::process::Command;

#[test]
fn each_file_is_compressed_once_when_arguments_overlap() {
    let directory = tempfile::tempdir().expect("tempdir");
    let dist = directory.path().join("dist");
    std::fs::create_dir(&dist).expect("mkdir");
    let page = "<p>overlapping inputs</p>".repeat(64);
    std::fs::write(dist.join("app.js"), &page).expect("write");
    std::fs::write(dist.join("other.js"), &page).expect("write");

    // `dist dist/app.js dist/./app.js`: the directory already lists app.js.
    let output = Command::new(env!("CARGO_BIN_EXE_ferron-precompress"))
        .current_dir(directory.path())
        .args(["dist", "dist/app.js", "dist/./app.js"])
        .output()
        .expect("run ferron-precompress");
    assert!(output.status.success(), "{output:?}");

    let stdout = String::from_utf8(output.stdout).expect("UTF-8 output");
    let jobs: Vec<&str> = stdout
        .lines()
        .filter(|line| line.starts_with("Compressing asset at "))
        .collect();
    assert_eq!(jobs.len(), 2, "{stdout}");
    assert_eq!(
        jobs.iter().filter(|line| line.contains("app.js")).count(),
        1,
        "{stdout}"
    );
    for sidecar in ["app.js.gz", "app.js.deflate", "app.js.br", "app.js.zst"] {
        assert!(dist.join(sidecar).is_file(), "{sidecar}");
    }
}
