pub mod dictionary;

use std::path::{Path, PathBuf};
use std::str::FromStr;

use clap::{crate_name, crate_version, Arg, ArgAction, ArgMatches, Command};

use crate::dictionary::{DeltaOutcome, DictionarySources, PlainSizes};

/// Default number of earlier versions to build deltas against.
const DEFAULT_MAX_DICTIONARIES: &str = "3";

const NON_COMPRESSIBLE_EXTENSIONS: &[&str] = &[
    "7z",
    "air",
    "amlx",
    "apk",
    "apng",
    "appinstaller",
    "appx",
    "appxbundle",
    "arj",
    "au",
    "avif",
    "bdoc",
    "boz",
    "br",
    "bz",
    "bz2",
    "caf",
    "class",
    "doc",
    "docx",
    "dot",
    "dvi",
    "ear",
    "epub",
    "flv",
    "gdoc",
    "gif",
    "gsheet",
    "gslides",
    "gz",
    "iges",
    "igs",
    "jar",
    "jnlp",
    "jp2",
    "jpe",
    "jpeg",
    "jpf",
    "jpg",
    "jpg2",
    "jpgm",
    "jpm",
    "jpx",
    "kmz",
    "latex",
    "m1v",
    "m2a",
    "m2v",
    "m3a",
    "m4a",
    "mesh",
    "mk3d",
    "mks",
    "mkv",
    "mov",
    "mp2",
    "mp2a",
    "mp3",
    "mp4",
    "mp4a",
    "mp4v",
    "mpe",
    "mpeg",
    "mpg",
    "mpg4",
    "mpga",
    "msg",
    "msh",
    "msix",
    "msixbundle",
    "odg",
    "odp",
    "ods",
    "odt",
    "oga",
    "ogg",
    "ogv",
    "ogx",
    "opus",
    "p12",
    "pdf",
    "pfx",
    "pgp",
    "pkpass",
    "png",
    "pot",
    "pps",
    "ppt",
    "pptx",
    "qt",
    "ser",
    "silo",
    "sit",
    "snd",
    "spx",
    "stpxz",
    "stpz",
    "swf",
    "tif",
    "tiff",
    "ubj",
    "usdz",
    "vbox-extpack",
    "vrml",
    "war",
    "wav",
    "weba",
    "webm",
    "wmv",
    "wrl",
    "x3dbz",
    "x3dvz",
    "xla",
    "xlc",
    "xlm",
    "xls",
    "xlsx",
    "xlt",
    "xlw",
    "xpi",
    "xps",
    "zip",
    "zst",
];

/// Parses the command-line arguments
fn parse_arguments() -> ArgMatches {
    Command::new(crate_name!())
        .version(crate_version!())
        .about("A utility that precompresses static files for Ferron")
        .arg(
            Arg::new("assets")
                .help("The path to the static assets (it can be a directory or a file)")
                .required(true)
                .action(ArgAction::Append)
                .value_parser(PathBuf::from_str),
        )
        .arg(
            Arg::new("threads")
                .long("threads")
                .short('t')
                .help("The number of threads to use for compression")
                .default_value("64")
                .action(ArgAction::Append)
                .value_parser(usize::from_str),
        )
        .arg(
            Arg::new("dictionaries")
                .long("dictionaries")
                .help("Also build RFC 9842 dictionary-compressed deltas (dcz, dcb) of versioned assets, such as app.3f9a1c2b.js, against their earlier versions in the same directory")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("previous")
                .long("previous")
                .help("A copy of the previous build. Earlier versions are also looked up at the same relative path in it. Implies --dictionaries")
                .action(ArgAction::Set)
                .value_parser(PathBuf::from_str),
        )
        .arg(
            Arg::new("max_dictionaries")
                .long("max-dictionaries")
                .help("How many earlier versions, newest first, to build deltas against")
                .default_value(DEFAULT_MAX_DICTIONARIES)
                .action(ArgAction::Set)
                .value_parser(usize::from_str),
        )
        .arg(
            Arg::new("check")
                .long("check")
                .help("Write nothing; report deltas that are stale or whose header does not match their name, and note versioned assets with no deltas. Exits with status 1 if a delta is stale or mismatched")
                .action(ArgAction::SetTrue),
        )
        .get_matches()
}

/// Obtains the paths of the assets
fn get_paths(assets_pathbuf: &PathBuf) -> Result<Vec<PathBuf>, std::io::Error> {
    if assets_pathbuf.is_dir() {
        let metadata = std::fs::read_dir(assets_pathbuf)?;
        let mut paths = Vec::new();
        for entry in metadata {
            let path = entry?.path();
            let extension = path.extension().and_then(|ext| ext.to_str());

            // Compressed files, including dictionary deltas
            if matches!(
                extension,
                Some("gz" | "deflate" | "br" | "zst" | "dcb" | "dcz")
            ) {
                continue;
            }

            // A delta left half-written by an interrupted run
            if extension.is_some_and(|ext| ext.starts_with("tmp-")) {
                continue;
            }

            if extension.is_some_and(|ext| NON_COMPRESSIBLE_EXTENSIONS.contains(&ext)) {
                continue;
            }

            if path.is_file() {
                paths.push(path);
            } else if path.is_dir() {
                paths.extend(get_paths(&path)?);
            }
        }
        Ok(paths)
    } else if assets_pathbuf.is_file() {
        Ok(vec![assets_pathbuf.clone()])
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Invalid path",
        ))
    }
}

/// Compresses an asset using gzip
fn compress_asset_gzip(path: &PathBuf) -> Result<(), std::io::Error> {
    let compressed_path = path.with_extension(
        path.extension()
            .and_then(|ext| ext.to_str())
            .map_or("gz".to_string(), |ext| format!("{}.gz", ext)),
    );
    let mut input = std::fs::File::open(path)?;
    let mut output = std::fs::File::create(&compressed_path)?;
    let mut encoder = flate2::write::GzEncoder::new(&mut output, flate2::Compression::default());
    std::io::copy(&mut input, &mut encoder)?;
    encoder.finish()?;
    Ok(())
}

/// Compresses an asset using deflate
fn compress_asset_deflate(path: &PathBuf) -> Result<(), std::io::Error> {
    let compressed_path = path.with_extension(
        path.extension()
            .and_then(|ext| ext.to_str())
            .map_or("deflate".to_string(), |ext| format!("{}.deflate", ext)),
    );
    let mut input = std::fs::File::open(path)?;
    let mut output = std::fs::File::create(&compressed_path)?;
    let mut encoder =
        flate2::write::DeflateEncoder::new(&mut output, flate2::Compression::default());
    std::io::copy(&mut input, &mut encoder)?;
    encoder.finish()?;
    Ok(())
}

/// Compresses an asset using Brotli
fn compress_asset_brotli(path: &PathBuf) -> Result<(), std::io::Error> {
    let compressed_path = path.with_extension(
        path.extension()
            .and_then(|ext| ext.to_str())
            .map_or("br".to_string(), |ext| format!("{}.br", ext)),
    );
    let mut input = std::fs::File::open(path)?;
    let mut output = std::fs::File::create(&compressed_path)?;
    brotli::enc::BrotliCompress(
        &mut input,
        &mut output,
        &brotli::enc::BrotliEncoderParams::default(),
    )?;
    Ok(())
}

/// Compresses an asset using Zstandard
fn compress_asset_zstd(path: &PathBuf) -> Result<(), std::io::Error> {
    let compressed_path = path.with_extension(
        path.extension()
            .and_then(|ext| ext.to_str())
            .map_or("zst".to_string(), |ext| format!("{}.zst", ext)),
    );
    let mut input = std::fs::File::open(path)?;
    let output = std::fs::File::create(&compressed_path)?;
    let mut encoder = zstd::Encoder::new(output, 0)?;
    encoder.window_log(17)?; // Limit the Zstandard window size to 128K (2^17 bytes) to support many HTTP clients
    std::io::copy(&mut input, &mut encoder)?;
    encoder.finish()?;
    Ok(())
}

/// Compresses an asset using multiple compression algorithms, then builds
/// dictionary deltas when `dictionary_sources` is set.
fn compress_asset(
    path: &PathBuf,
    dictionary_sources: Option<&DictionarySources>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    compress_asset_gzip(path)?;
    compress_asset_deflate(path)?;
    compress_asset_brotli(path)?;
    compress_asset_zstd(path)?;
    if let Some(sources) = dictionary_sources {
        let plain_sizes = PlainSizes {
            zstd: sidecar_len(path, "zst")?,
            brotli: sidecar_len(path, "br")?,
        };
        for report in dictionary::build_deltas(path, sources, plain_sizes)? {
            match report.outcome {
                DeltaOutcome::Written => println!(
                    "Wrote {} delta of {} against {}",
                    report.coding.token(),
                    path.display(),
                    report.dictionary.display()
                ),
                DeltaOutcome::NotSmaller => println!(
                    "Skipped {} delta of {} against {}: not smaller than without a dictionary",
                    report.coding.token(),
                    path.display(),
                    report.dictionary.display()
                ),
            }
        }
    }
    Ok(())
}

/// Size of the precompressed sidecar of `path` with extension `ext`.
fn sidecar_len(path: &Path, ext: &str) -> Result<usize, std::io::Error> {
    let sidecar = path.with_extension(
        path.extension()
            .and_then(|existing| existing.to_str())
            .map_or_else(|| ext.to_string(), |existing| format!("{existing}.{ext}")),
    );
    let len = std::fs::metadata(sidecar)?.len();
    Ok(usize::try_from(len).unwrap_or(usize::MAX))
}

/// The directory an asset argument names: itself, or a file's parent.
fn asset_root(assets_pathbuf: &Path) -> PathBuf {
    if assets_pathbuf.is_dir() {
        assets_pathbuf.to_path_buf()
    } else {
        assets_pathbuf
            .parent()
            .map_or_else(PathBuf::new, Path::to_path_buf)
    }
}

/// Drops every asset already listed, keeping the first entry for each file,
/// so overlapping arguments such as `dist dist/app.js` never schedule two
/// jobs that write the same sidecars at once. Files are compared by their
/// canonical path, so `dist/./app.js` and a symbolic link to it count as
/// the same file.
fn without_duplicates<T>(paths: Vec<(PathBuf, T)>) -> Vec<(PathBuf, T)> {
    let mut seen = std::collections::HashSet::new();
    paths
        .into_iter()
        .filter(|(path, _)| seen.insert(path.canonicalize().unwrap_or_else(|_| path.clone())))
        .collect()
}

fn main() {
    let args = parse_arguments();

    let assets_pathbufs: Vec<PathBuf> = match args.get_many::<PathBuf>("assets") {
        Some(paths) => paths.cloned().collect(),
        None => {
            eprintln!("Cannot obtain the assets paths");
            std::process::exit(1);
        }
    };

    let num_threads = match args.get_one::<usize>("threads") {
        Some(num) => *num,
        None => {
            eprintln!("Cannot obtain the number of threads");
            std::process::exit(1);
        }
    };

    let previous = args.get_one::<PathBuf>("previous").cloned();
    let build_dictionaries = args.get_flag("dictionaries") || previous.is_some();
    let check = args.get_flag("check");
    let Some(&max_dictionaries) = args.get_one::<usize>("max_dictionaries") else {
        eprintln!("Cannot obtain the maximum number of dictionaries");
        std::process::exit(1);
    };

    let mut paths = Vec::new();

    for assets_pathbuf in assets_pathbufs {
        let root = asset_root(&assets_pathbuf);
        let sources = DictionarySources {
            previous_build: previous.clone().map(|previous| (root.clone(), previous)),
            max_dictionaries,
        };
        paths.extend(match get_paths(&assets_pathbuf) {
            Ok(paths) => paths.into_iter().map(|path| (path, sources.clone())),
            Err(err) => {
                eprintln!(
                    "Error obtaining paths at {}: {}",
                    assets_pathbuf.display(),
                    err
                );
                std::process::exit(1);
            }
        });
    }

    let paths = without_duplicates(paths);

    if check {
        let mut finding_count = 0_usize;
        for (path, sources) in &paths {
            match dictionary::check_deltas(path, sources) {
                Ok(findings) => {
                    for finding in findings {
                        println!("{finding}");
                        if finding.is_problem() {
                            finding_count += 1;
                        }
                    }
                }
                Err(err) => {
                    eprintln!("Error checking deltas: {err}");
                    std::process::exit(1);
                }
            }
        }
        if finding_count > 0 {
            eprintln!("{finding_count} dictionary delta problem(s) found");
            std::process::exit(1);
        }
        return;
    }

    let thread_pool = match rayon::ThreadPoolBuilder::new()
        .num_threads(num_threads)
        .build()
    {
        Ok(pool) => pool,
        Err(err) => {
            eprintln!("Error initializing thread pool: {}", err);
            std::process::exit(1);
        }
    };

    // Use multithreading with rayon for better CPU utilization,
    // so the assets get compressed faster.
    thread_pool.scope(move |scope| {
        for (path, sources) in paths {
            println!("Compressing asset at {}...", path.display());
            scope.spawn(move |_| {
                let dictionary_sources = build_dictionaries.then_some(&sources);
                if let Err(err) = compress_asset(&path, dictionary_sources) {
                    eprintln!("Error compressing asset at {}: {}", path.display(), err);
                    std::process::exit(1);
                }
            });
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlapping_inputs_give_one_job_per_file() {
        let directory = tempfile::tempdir().expect("tempdir");
        let app = directory.path().join("app.3f9a1c2b.js");
        let other = directory.path().join("other.js");
        std::fs::write(&app, b"x").expect("write");
        std::fs::write(&other, b"x").expect("write");
        let mut paths: Vec<_> = get_paths(&directory.path().to_path_buf())
            .expect("listed")
            .into_iter()
            .map(|path| (path, "directory"))
            .collect();
        paths.sort();
        paths.push((app.clone(), "file"));
        paths.push((directory.path().join(".").join("app.3f9a1c2b.js"), "dotted"));
        assert_eq!(
            without_duplicates(paths),
            [(app, "directory"), (other, "directory")]
        );
    }

    #[test]
    fn get_paths_skips_sidecars_and_interrupted_deltas() {
        let directory = tempfile::tempdir().expect("tempdir");
        for name in [
            "app.3f9a1c2b.js",
            "app.3f9a1c2b.js.br",
            "app.3f9a1c2b.js.aa.dcz",
            "app.3f9a1c2b.js.aa.dcz.tmp-4242",
        ] {
            std::fs::write(directory.path().join(name), b"x").expect("write");
        }
        let paths = get_paths(&directory.path().to_path_buf()).expect("listed");
        assert_eq!(paths, [directory.path().join("app.3f9a1c2b.js")]);
    }
}
