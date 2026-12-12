use std::path::{Path, PathBuf};
use std::str::FromStr;

use clap::{crate_name, crate_version, Arg, ArgAction, ArgMatches, Command};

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

            // Compressed files
            match extension {
                Some("gz") | Some("deflate") | Some("br") | Some("zst") => continue,
                _ => {}
            };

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

/// Compresses an asset using multiple compression algorithms
fn compress_asset(path: &PathBuf) -> Result<(), std::io::Error> {
    compress_asset_gzip(path)?;
    compress_asset_deflate(path)?;
    compress_asset_brotli(path)?;
    compress_asset_zstd(path)?;
    Ok(())
}

/// Where an asset's sidecars are written: the asset's own path with its
/// directory resolved. Two inputs with the same key would write the same
/// `.gz`, `.deflate`, `.br` and `.zst` files.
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
fn without_duplicates(paths: Vec<PathBuf>) -> Result<Vec<PathBuf>, (PathBuf, std::io::Error)> {
    let mut seen = std::collections::HashSet::new();
    let mut kept = Vec::with_capacity(paths.len());
    for path in paths {
        match sidecar_key(&path) {
            Ok(key) => {
                if seen.insert(key) {
                    kept.push(path);
                }
            }
            Err(err) => return Err((path, err)),
        }
    }
    Ok(kept)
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

    let mut paths = Vec::new();

    for assets_pathbuf in assets_pathbufs {
        paths.extend(match get_paths(&assets_pathbuf) {
            Ok(paths) => paths,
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

    // Overlapping arguments list an asset more than once. Two jobs for one
    // asset would truncate and write the same sidecars at the same time.
    let paths = match without_duplicates(paths) {
        Ok(paths) => paths,
        Err((path, err)) => {
            eprintln!(
                "Error resolving the directory of {}: {}",
                path.display(),
                err
            );
            std::process::exit(1);
        }
    };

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
        for path in paths {
            println!("Compressing asset at {}...", path.display());
            scope.spawn(move |_| {
                if let Err(err) = compress_asset(&path) {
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
        let app = directory.path().join("app.js");
        let other = directory.path().join("other.js");
        std::fs::write(&app, b"x").expect("write");
        std::fs::write(&other, b"x").expect("write");
        let mut paths = get_paths(&directory.path().to_path_buf()).expect("listed");
        paths.sort();
        // `dist dist/app.js`, `dist/./app.js` and `../dist/other.js` name
        // files the directory argument already listed.
        paths.push(app.clone());
        paths.push(directory.path().join(".").join("app.js"));
        paths.push(
            directory
                .path()
                .join("..")
                .join(directory.path().file_name().expect("name"))
                .join("other.js"),
        );
        assert_eq!(without_duplicates(paths).expect("resolved"), [app, other]);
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
            app.clone(),
            latest.clone(),
            public.join("app.js"),
            public.join("latest.js"),
        ];
        assert_eq!(without_duplicates(paths).expect("resolved"), [app, latest]);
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
        let error = without_duplicates(vec![missing.clone()]).expect_err("refused");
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
}
