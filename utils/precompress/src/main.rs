#![forbid(unsafe_code)]

pub mod dictionary;

use std::path::{Path, PathBuf};
use std::str::FromStr;

use clap::{crate_name, crate_version, Arg, ArgAction, ArgMatches, Command};

use std::io::Write as _;

use crate::dictionary::{
    DeltaOutcome, DeltaReport, DictionarySources, DirectoryIndexes, PlainSizes, PreviousBuild,
};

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
            .map_or_else(|| "gz".to_string(), |ext| format!("{ext}.gz")),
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
            .map_or_else(|| "deflate".to_string(), |ext| format!("{ext}.deflate")),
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
            .map_or_else(|| "br".to_string(), |ext| format!("{ext}.br")),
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
            .map_or_else(|| "zst".to_string(), |ext| format!("{ext}.zst")),
    );
    let mut input = std::fs::File::open(path)?;
    let output = std::fs::File::create(&compressed_path)?;
    let mut encoder = zstd::Encoder::new(output, 0)?;
    encoder.window_log(17)?; // Limit the Zstandard window size to 128K (2^17 bytes) to support many HTTP clients
    std::io::copy(&mut input, &mut encoder)?;
    encoder.finish()?;
    Ok(())
}

/// Why an asset could not be compressed.
#[derive(Debug)]
enum CompressError {
    /// Writing a `.gz`, `.deflate`, `.br` or `.zst` sidecar failed.
    Sidecar(std::io::Error),
    /// Reading the size of a sidecar failed.
    SidecarSize(std::io::Error),
    /// A sidecar is larger than `usize` can count, so a delta's size
    /// cannot be compared with it.
    SidecarTooLarge { len: u64 },
    /// Building a dictionary delta failed.
    Delta(dictionary::DeltaError),
    /// Writing the delta report to standard output failed.
    Report(std::io::Error),
}

impl std::fmt::Display for CompressError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Sidecar(error) | Self::SidecarSize(error) | Self::Report(error) => {
                error.fmt(formatter)
            }
            Self::SidecarTooLarge { len } => write!(
                formatter,
                "a sidecar of {len} bytes is too large to compare with a delta"
            ),
            Self::Delta(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for CompressError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Sidecar(error) | Self::SidecarSize(error) | Self::Report(error) => Some(error),
            Self::SidecarTooLarge { .. } => None,
            Self::Delta(error) => Some(error),
        }
    }
}

/// Compresses an asset using multiple compression algorithms, then builds
/// dictionary deltas when `dictionaries` is set.
fn compress_asset(
    path: &PathBuf,
    dictionaries: Option<(&DictionarySources, &DirectoryIndexes)>,
) -> Result<(), CompressError> {
    compress_asset_gzip(path).map_err(CompressError::Sidecar)?;
    compress_asset_deflate(path).map_err(CompressError::Sidecar)?;
    compress_asset_brotli(path).map_err(CompressError::Sidecar)?;
    compress_asset_zstd(path).map_err(CompressError::Sidecar)?;
    if let Some((sources, indexes)) = dictionaries {
        let plain_sizes = PlainSizes {
            zstd: sidecar_len(path, "zst")?,
            brotli: sidecar_len(path, "br")?,
        };
        let reports = dictionary::build_deltas(path, sources, plain_sizes, indexes)
            .map_err(CompressError::Delta)?;
        match write_delta_reports(path, &reports) {
            // Standard output was closed, as by `| head`. The deltas are
            // already written; only their report stops.
            Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => {}
            Err(error) => return Err(CompressError::Report(error)),
            Ok(()) => {}
        }
    }
    Ok(())
}

/// Writes one line per delta of `path` to standard output.
fn write_delta_reports(path: &Path, reports: &[DeltaReport]) -> std::io::Result<()> {
    let mut stdout = std::io::stdout().lock();
    for report in reports {
        match report.outcome {
            DeltaOutcome::Written => writeln!(
                stdout,
                "Wrote {} delta of {} against {}",
                report.coding.token(),
                path.display(),
                report.dictionary.display()
            )?,
            DeltaOutcome::NotSmaller => writeln!(
                stdout,
                "Skipped {} delta of {} against {}: not smaller than without a dictionary",
                report.coding.token(),
                path.display(),
                report.dictionary.display()
            )?,
        }
    }
    Ok(())
}

/// Size of the precompressed sidecar of `path` with extension `ext`.
fn sidecar_len(path: &Path, ext: &str) -> Result<usize, CompressError> {
    let sidecar = path.with_extension(
        path.extension()
            .and_then(|existing| existing.to_str())
            .map_or_else(|| ext.to_string(), |existing| format!("{existing}.{ext}")),
    );
    let len = std::fs::metadata(sidecar)
        .map_err(CompressError::SidecarSize)?
        .len();
    usize::try_from(len).map_err(|_too_large| CompressError::SidecarTooLarge { len })
}

/// The directory an asset argument names: itself, or the directory that
/// holds a file.
fn asset_root(assets_pathbuf: &Path) -> PathBuf {
    if assets_pathbuf.is_dir() {
        assets_pathbuf.to_path_buf()
    } else {
        dictionary::asset_directory(assets_pathbuf).to_path_buf()
    }
}

/// Where an asset's sidecars are written: the asset's own path with its
/// directory resolved. Two inputs with the same key would write the same
/// `.gz`, `.deflate`, `.br`, `.zst` and delta files.
///
/// Only the directory is canonicalized. Sidecars go next to the name the
/// asset was listed under, so a symbolic link to a file gets sidecars of its
/// own and is a different asset from its target. A symbolic link to a
/// directory, `.` and `..` all resolve to the same directory, and a bare file
/// name is in the current directory.
///
/// A directory that cannot be resolved is an error, not a key: keying the
/// path as spelled would let two spellings of one file through as two jobs.
fn sidecar_key(path: &Path) -> std::io::Result<PathBuf> {
    let Some(name) = path.file_name() else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "the path does not name a file",
        ));
    };
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    Ok(parent.canonicalize()?.join(name))
}

/// Drops every asset already listed, keeping the first entry for each
/// sidecar location ([`sidecar_key`]), so overlapping arguments such as
/// `dist dist/app.js` never schedule two jobs that write the same sidecars
/// at once.
///
/// The two entries can disagree on where earlier versions are found: with
/// `--previous`, `dist` maps `dist/js/app.js` to `<previous>/js/app.js`, but
/// `dist/js/app.js` alone maps it to `<previous>/app.js`. The first argument
/// wins, and each disagreement is returned for the caller to report.
fn without_duplicates<T: PartialEq>(
    paths: Vec<(PathBuf, T)>,
) -> Result<Deduplicated<T>, (PathBuf, std::io::Error)> {
    // The first entry for each key, with its position in `paths` so the
    // kept entries can be put back in argument order.
    let mut first_by_key: std::collections::HashMap<PathBuf, (usize, PathBuf, T)> =
        std::collections::HashMap::with_capacity(paths.len());
    let mut conflicts = Vec::new();
    for (position, (path, sources)) in paths.into_iter().enumerate() {
        let key = match sidecar_key(&path) {
            Ok(key) => key,
            Err(err) => return Err((path, err)),
        };
        match first_by_key.entry(key) {
            std::collections::hash_map::Entry::Occupied(entry) => {
                let (_position, first, first_sources) = entry.get();
                if *first_sources != sources {
                    conflicts.push(SourceConflict {
                        dropped: path,
                        kept: first.clone(),
                    });
                }
            }
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert((position, path, sources));
            }
        }
    }
    let mut kept: Vec<(usize, PathBuf, T)> = first_by_key.into_values().collect();
    kept.sort_unstable_by_key(|(position, _path, _sources)| *position);
    let kept = kept
        .into_iter()
        .map(|(_position, path, sources)| (path, sources))
        .collect();
    Ok(Deduplicated { kept, conflicts })
}

/// The assets [`without_duplicates`] keeps, in argument order, and the
/// listings it dropped whose sources disagreed with the kept one.
#[derive(Debug)]
struct Deduplicated<T> {
    kept: Vec<(PathBuf, T)>,
    conflicts: Vec<SourceConflict>,
}

/// One asset listed under two arguments that look up its earlier versions
/// in different places. The first listing is kept.
#[derive(Debug, PartialEq, Eq)]
struct SourceConflict {
    /// The later listing, which is dropped.
    dropped: PathBuf,
    /// The first listing, which is used.
    kept: PathBuf,
}

/// Why `--check` could not finish.
#[derive(Debug)]
enum CheckError {
    /// Reading an asset or its deltas failed.
    Delta(dictionary::DeltaError),
    /// Writing the report to standard output failed.
    Report(std::io::Error),
}

/// `--check`: prints what is wrong with the existing deltas of `paths`, and
/// returns how many of the findings are problems.
fn run_check(paths: &[(PathBuf, std::sync::Arc<DictionarySources>)]) -> Result<usize, CheckError> {
    let indexes = DirectoryIndexes::of_assets(
        paths
            .iter()
            .map(|(path, sources)| (path.as_path(), sources.as_ref())),
    )
    .map_err(|error| CheckError::Delta(error.into()))?;
    let mut problem_count = 0_usize;
    let mut stdout = std::io::stdout().lock();
    // Once standard output is closed, as by `| head`, the check goes on
    // without printing, so the exit status still counts every problem.
    let mut stdout_open = true;
    for (path, sources) in paths {
        for finding in
            dictionary::check_deltas(path, sources, &indexes).map_err(CheckError::Delta)?
        {
            if stdout_open {
                match writeln!(stdout, "{finding}") {
                    Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => {
                        stdout_open = false;
                    }
                    Err(error) => return Err(CheckError::Report(error)),
                    Ok(()) => {}
                }
            }
            if finding.is_problem() {
                problem_count += 1;
            }
        }
    }
    Ok(problem_count)
}

/// The command-line options `main` needs.
struct Options {
    assets: Vec<PathBuf>,
    num_threads: usize,
    previous: Option<PathBuf>,
    build_dictionaries: bool,
    check: bool,
    max_dictionaries: usize,
}

fn read_options(args: &ArgMatches) -> Result<Options, &'static str> {
    let assets = args
        .get_many::<PathBuf>("assets")
        .ok_or("Cannot obtain the assets paths")?
        .cloned()
        .collect();
    let num_threads = *args
        .get_one::<usize>("threads")
        .ok_or("Cannot obtain the number of threads")?;
    let previous = args.get_one::<PathBuf>("previous").cloned();
    let max_dictionaries = *args
        .get_one::<usize>("max_dictionaries")
        .ok_or("Cannot obtain the maximum number of dictionaries")?;
    Ok(Options {
        assets,
        num_threads,
        build_dictionaries: args.get_flag("dictionaries") || previous.is_some(),
        previous,
        check: args.get_flag("check"),
        max_dictionaries,
    })
}

/// Every asset under the arguments, each listed once, with the places its
/// dictionaries come from.
fn collect_paths(
    options: &Options,
) -> Result<Vec<(PathBuf, std::sync::Arc<DictionarySources>)>, String> {
    let mut paths = Vec::new();

    for assets_pathbuf in &options.assets {
        let root = asset_root(assets_pathbuf);
        // One copy per argument, shared by every asset it lists.
        let sources = std::sync::Arc::new(DictionarySources {
            previous_build: options.previous.clone().map(|previous_root| PreviousBuild {
                current_root: root.clone(),
                previous_root,
            }),
            max_dictionaries: options.max_dictionaries,
        });
        let found = get_paths(assets_pathbuf).map_err(|err| {
            format!(
                "Error obtaining paths at {}: {}",
                assets_pathbuf.display(),
                err
            )
        })?;
        paths.extend(
            found
                .into_iter()
                .map(|path| (path, std::sync::Arc::clone(&sources))),
        );
    }

    // Overlapping arguments list an asset more than once. Two jobs for one
    // asset would truncate and write the same sidecars at the same time.
    let Deduplicated { kept, conflicts } = without_duplicates(paths).map_err(|(path, err)| {
        format!(
            "Error resolving the directory of {}: {}",
            path.display(),
            err
        )
    })?;
    for conflict in conflicts {
        eprintln!(
            "Warning: {} is listed under two asset arguments that look up earlier versions in different places; using the first, {}",
            conflict.dropped.display(),
            conflict.kept.display()
        );
    }
    Ok(kept)
}

fn main() {
    let args = parse_arguments();

    let options = match read_options(&args) {
        Ok(options) => options,
        Err(message) => {
            eprintln!("{message}");
            std::process::exit(1);
        }
    };
    let paths = match collect_paths(&options) {
        Ok(paths) => paths,
        Err(message) => {
            eprintln!("{message}");
            std::process::exit(1);
        }
    };
    let Options {
        num_threads,
        build_dictionaries,
        check,
        ..
    } = options;

    if check {
        match run_check(&paths) {
            Ok(0) => return,
            Ok(problem_count) => {
                eprintln!("{problem_count} dictionary delta problem(s) found");
            }
            Err(CheckError::Delta(err)) => eprintln!("Error checking deltas: {err}"),
            Err(CheckError::Report(err)) => eprintln!("Error writing the check report: {err}"),
        }
        std::process::exit(1);
    }

    let thread_pool = match rayon::ThreadPoolBuilder::new()
        .num_threads(num_threads)
        .build()
    {
        Ok(pool) => pool,
        Err(err) => {
            eprintln!("Error initializing thread pool: {err}");
            std::process::exit(1);
        }
    };

    // Each directory that assets look in is listed once, before any
    // delta is built.
    let indexes = if build_dictionaries {
        let assets = paths
            .iter()
            .map(|(path, sources)| (path.as_path(), sources.as_ref()));
        match DirectoryIndexes::of_assets(assets) {
            Ok(indexes) => Some(indexes),
            Err(err) => {
                eprintln!("Error listing directories: {err}");
                std::process::exit(1);
            }
        }
    } else {
        None
    };
    let indexes = indexes.as_ref();

    // Use multithreading with rayon for better CPU utilization,
    // so the assets get compressed faster.
    thread_pool.scope(move |scope| {
        let mut progress = Some(std::io::stdout().lock());
        for (path, sources) in paths {
            if let Some(stdout) = progress.as_mut() {
                if let Err(err) = writeln!(stdout, "Compressing asset at {}...", path.display()) {
                    // The progress lines are informational. With standard
                    // output gone (as after `| head`), the assets are still
                    // compressed; only the lines stop.
                    if err.kind() != std::io::ErrorKind::BrokenPipe {
                        eprintln!("Cannot print progress to standard output: {err}");
                    }
                    progress = None;
                }
            }
            scope.spawn(move |_| {
                let dictionaries = indexes.map(|indexes| (sources.as_ref(), indexes));
                if let Err(err) = compress_asset(&path, dictionaries) {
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
            .map(|path| (path, 1))
            .collect();
        paths.sort();
        paths.push((app.clone(), 1));
        paths.push((directory.path().join(".").join("app.3f9a1c2b.js"), 1));
        let other_with_other_sources = directory
            .path()
            .join("..")
            .join(directory.path().file_name().expect("name"))
            .join("other.js");
        // Different sources: still dropped, and reported as a conflict.
        paths.push((other_with_other_sources.clone(), 2));
        let Deduplicated { kept, conflicts } = without_duplicates(paths).expect("resolved");
        assert_eq!(kept, [(app, 1), (other.clone(), 1)]);
        assert_eq!(
            conflicts,
            [SourceConflict {
                dropped: other_with_other_sources,
                kept: other,
            }]
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_link_to_a_file_is_its_own_asset_but_a_linked_directory_is_not() {
        let directory = tempfile::tempdir().expect("tempdir");
        let dist = directory.path().join("dist");
        std::fs::create_dir(&dist).expect("mkdir");
        let app = dist.join("app.js");
        std::fs::write(&app, b"x").expect("write");
        // Sidecars of `latest.js` are `latest.js.br` and so on, not those
        // of `app.js`.
        let latest = dist.join("latest.js");
        std::os::unix::fs::symlink("app.js", &latest).expect("symlink");
        // `public/app.js` and `dist/app.js` share their sidecars.
        let public = directory.path().join("public");
        std::os::unix::fs::symlink(&dist, &public).expect("symlink");
        let paths = vec![
            (app.clone(), ()),
            (latest.clone(), ()),
            (public.join("app.js"), ()),
            (public.join("latest.js"), ()),
        ];
        let Deduplicated { kept, conflicts } = without_duplicates(paths).expect("resolved");
        assert_eq!(kept, [(app, ()), (latest, ())]);
        // Control: duplicates with the same sources are not conflicts.
        assert_eq!(conflicts, []);
    }

    #[test]
    fn a_bare_file_name_is_keyed_by_the_current_directory() {
        // A relative name resolves against the current directory, whatever
        // it is. Compare spellings with each other and with `.` resolved the
        // same way, not with `current_dir`, which is spelled differently on
        // Windows (no `\\?\` prefix).
        let key = |path: &str| sidecar_key(Path::new(path)).expect("resolved");
        let current = Path::new(".").canonicalize().expect("cwd");
        assert_eq!(key("app.js"), current.join("app.js"));
        assert_eq!(key("./app.js"), current.join("app.js"));
    }

    #[test]
    fn a_directory_that_cannot_be_resolved_is_an_error() {
        let directory = tempfile::tempdir().expect("tempdir");
        let missing = directory.path().join("missing").join("app.js");
        assert_eq!(
            sidecar_key(&missing).map_err(|err| err.kind()),
            Err(std::io::ErrorKind::NotFound)
        );
        let error = without_duplicates(vec![(missing.clone(), ())]).expect_err("refused");
        assert_eq!(error.0, missing);
        // Control: the same name in a directory that exists has a key.
        let present = directory.path().join("app.js");
        assert_eq!(
            sidecar_key(&present).expect("resolved"),
            directory
                .path()
                .canonicalize()
                .expect("canonical")
                .join("app.js")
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
