//! Builds RFC 9842 dictionary-compressed deltas (`dcb` and `dcz`) of
//! versioned assets against their earlier versions.
//!
//! For `app.<new>.js`, every earlier `app.<old>.js` found next to it, or at
//! the same relative path under `--previous`, is a dictionary. Each delta
//! is written to `app.<new>.js.<sha256-hex of app.<old>.js>.dcz` (and
//! `.dcb`), which is where the static file module looks for it.

use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use ferron_compression_dictionary::{
    AssetKey, DictionaryCoding, DictionaryHash, VersionedName, brotli_window_log,
    sidecar_file_name, zstd_window_log,
};

/// Zstandard level for deltas. Deltas are built once, so spend the time.
const ZSTD_DELTA_LEVEL: i32 = 19;
/// Brotli quality for deltas. Qualities 0 and 1 ignore a custom dictionary.
const BROTLI_DELTA_QUALITY: i32 = 11;

/// Where to look for earlier versions of an asset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DictionarySources {
    /// Where the previous build is, when `--previous` was given.
    pub previous_build: Option<PreviousBuild>,
    /// How many dictionaries to build deltas against, newest first.
    pub max_dictionaries: usize,
}

/// A copy of the previous build, and the directory of the current build
/// that matches its root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreviousBuild {
    /// The directory the asset path was given relative to.
    pub current_root: PathBuf,
    /// The directory of the previous build that matches `current_root`.
    pub previous_root: PathBuf,
}

/// An earlier version of an asset, read into memory.
struct Dictionary {
    path: PathBuf,
    hash: DictionaryHash,
    content: Vec<u8>,
}

/// What happened to one delta.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DeltaOutcome {
    Written,
    /// Not smaller than the asset compressed without a dictionary, so a
    /// client gains nothing from it. Any older copy is removed.
    NotSmaller,
}

/// One delta that was considered.
#[derive(Debug)]
pub struct DeltaReport {
    pub dictionary: PathBuf,
    pub coding: DictionaryCoding,
    pub outcome: DeltaOutcome,
}

/// A problem with existing deltas, found by `--check`.
#[derive(Debug, PartialEq, Eq)]
pub enum CheckFinding {
    /// The asset has earlier versions but no delta against any of them.
    NoDeltas { asset: PathBuf },
    /// The delta is older than its asset, so it decodes to old content.
    Stale { delta: PathBuf },
    /// The hash in the delta's header does not match the hash in its name.
    HeaderMismatch { delta: PathBuf },
}

impl CheckFinding {
    /// Whether the finding means a deploy is wrong. A missing delta is not:
    /// the build skips deltas that are not smaller, or too large for one
    /// window.
    #[must_use]
    pub const fn is_problem(&self) -> bool {
        match self {
            Self::NoDeltas { .. } => false,
            Self::Stale { .. } | Self::HeaderMismatch { .. } => true,
        }
    }
}

impl fmt::Display for CheckFinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoDeltas { asset } => write!(
                formatter,
                "{}: note: earlier versions exist but no dictionary delta does; \
                 expected when every delta was larger than plain compression",
                asset.display()
            ),
            Self::Stale { delta } => write!(
                formatter,
                "{}: delta is older than its asset; rebuild it",
                delta.display()
            ),
            Self::HeaderMismatch { delta } => write!(
                formatter,
                "{}: the dictionary hash in the header does not match the file name",
                delta.display()
            ),
        }
    }
}

/// Builds `dcz` and `dcb` deltas of `asset` against its earlier versions.
///
/// `plain_sizes` are the sizes of the asset compressed without a dictionary,
/// with Zstandard and Brotli. A delta that is not smaller is not kept.
///
/// `indexes` must come from [`DirectoryIndexes::of_assets`] with this asset
/// and `sources` among its assets.
///
/// # Errors
///
/// Returns an I/O error naming the path that failed, or
/// [`DeltaError::NotIndexed`] if `indexes` lacks a directory.
pub fn build_deltas(
    asset: &Path,
    sources: &DictionarySources,
    plain_sizes: PlainSizes,
    indexes: &DirectoryIndexes,
) -> Result<Vec<DeltaReport>, DeltaError> {
    let Some(file_name) = asset.file_name().and_then(|name| name.to_str()) else {
        return Ok(Vec::new());
    };
    if VersionedName::parse(file_name).is_none() {
        return Ok(Vec::new());
    }
    let content = fs::read(asset).map_err(|source| PathError::new(asset, source))?;
    let content_hash = DictionaryHash::of_content(&content);
    let dictionaries = load_dictionaries(asset, file_name, sources, indexes)?;

    let mut reports = Vec::new();
    for dictionary in dictionaries
        .iter()
        .filter(|dictionary| dictionary.hash != content_hash)
    {
        for coding in DictionaryCoding::ALL {
            let delta = encode_delta(&content, dictionary, coding)
                .map_err(|source| PathError::new(&dictionary.path, source))?;
            let delta_path =
                asset.with_file_name(sidecar_file_name(file_name, &dictionary.hash, coding));
            let outcome = if delta.len() < plain_sizes.for_coding(coding) {
                write_atomically(&delta_path, &delta)?;
                DeltaOutcome::Written
            } else {
                remove_if_present(&delta_path)?;
                DeltaOutcome::NotSmaller
            };
            reports.push(DeltaReport {
                dictionary: dictionary.path.clone(),
                coding,
                outcome,
            });
        }
    }
    Ok(reports)
}

/// Sizes of the asset compressed without a dictionary.
#[derive(Clone, Copy, Debug)]
pub struct PlainSizes {
    pub zstd: usize,
    pub brotli: usize,
}

impl PlainSizes {
    const fn for_coding(self, coding: DictionaryCoding) -> usize {
        match coding {
            DictionaryCoding::Zstandard => self.zstd,
            DictionaryCoding::Brotli => self.brotli,
        }
    }
}

/// Checks the deltas of `asset` without writing anything. `indexes` is as
/// for [`build_deltas`].
///
/// # Errors
///
/// Returns an I/O error naming the path that failed, or
/// [`DeltaError::NotIndexed`] if `indexes` lacks a directory.
pub fn check_deltas(
    asset: &Path,
    sources: &DictionarySources,
    indexes: &DirectoryIndexes,
) -> Result<Vec<CheckFinding>, DeltaError> {
    let Some(file_name) = asset.file_name().and_then(|name| name.to_str()) else {
        return Ok(Vec::new());
    };
    if VersionedName::parse(file_name).is_none() {
        return Ok(Vec::new());
    }
    let asset_modified = modified(asset)?;
    let deltas = indexes
        .get(asset_directory(asset))?
        .deltas
        .get(file_name)
        .map_or(&[][..], Vec::as_slice);
    let mut findings = Vec::new();
    if deltas.is_empty() && !find_earlier_versions(asset, file_name, sources, indexes)?.is_empty() {
        findings.push(CheckFinding::NoDeltas {
            asset: asset.to_path_buf(),
        });
    }
    for delta in deltas {
        if modified(&delta.path)? < asset_modified {
            findings.push(CheckFinding::Stale {
                delta: delta.path.clone(),
            });
        }
        let header = read_prefix(&delta.path, delta.coding.header_len())?;
        if delta.coding.parse_header(&header) != Ok(delta.hash) {
            findings.push(CheckFinding::HeaderMismatch {
                delta: delta.path.clone(),
            });
        }
    }
    Ok(findings)
}

/// An I/O error and the path it happened on.
#[derive(Debug)]
pub struct PathError {
    pub path: PathBuf,
    pub source: io::Error,
}

impl PathError {
    fn new(path: &Path, source: io::Error) -> Self {
        Self {
            path: path.to_path_buf(),
            source,
        }
    }
}

impl fmt::Display for PathError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.path.display(), self.source)
    }
}

impl std::error::Error for PathError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

/// Why deltas could not be built or checked.
#[derive(Debug)]
pub enum DeltaError {
    Io(PathError),
    /// The [`DirectoryIndexes`] passed in did not list this directory, so
    /// the asset was not among the assets it was built from.
    NotIndexed {
        directory: PathBuf,
    },
}

impl From<PathError> for DeltaError {
    fn from(error: PathError) -> Self {
        Self::Io(error)
    }
}

impl fmt::Display for DeltaError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => error.fmt(formatter),
            Self::NotIndexed { directory } => write!(
                formatter,
                "{}: directory was not indexed",
                directory.display()
            ),
        }
    }
}

impl std::error::Error for DeltaError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::NotIndexed { .. } => None,
        }
    }
}

/// The directories that assets look in for earlier versions and deltas,
/// each listed once however many assets it holds.
#[derive(Debug, Default)]
pub struct DirectoryIndexes {
    by_directory: HashMap<PathBuf, DirectoryIndex>,
}

impl DirectoryIndexes {
    /// Lists every directory that a versioned asset among `assets` looks in:
    /// its own, and the matching directory of the previous build.
    ///
    /// # Errors
    ///
    /// Returns an I/O error naming the directory that could not be listed.
    /// A previous build need not have a directory; a missing one is empty.
    pub fn of_assets<'a>(
        assets: impl IntoIterator<Item = (&'a Path, &'a DictionarySources)>,
    ) -> Result<Self, PathError> {
        let mut by_directory = HashMap::new();
        for (asset, sources) in assets {
            let is_versioned = asset
                .file_name()
                .and_then(|name| name.to_str())
                .and_then(VersionedName::parse)
                .is_some();
            if !is_versioned {
                continue;
            }
            for (directory, role) in version_directories(asset, sources) {
                if let std::collections::hash_map::Entry::Vacant(slot) =
                    by_directory.entry(directory)
                {
                    let index = DirectoryIndex::read(slot.key(), role)?;
                    slot.insert(index);
                }
            }
        }
        Ok(Self { by_directory })
    }

    fn get(&self, directory: &Path) -> Result<&DirectoryIndex, DeltaError> {
        self.by_directory
            .get(directory)
            .ok_or_else(|| DeltaError::NotIndexed {
                directory: directory.to_path_buf(),
            })
    }
}

/// The versioned files and delta sidecars in one directory.
#[derive(Debug, Default)]
struct DirectoryIndex {
    /// Regular files with a version in their name, keyed by the asset they
    /// are a version of.
    versions: HashMap<AssetKey, Vec<VersionedFile>>,
    /// Delta sidecars, keyed by the file name of the asset they encode,
    /// sorted by path.
    deltas: HashMap<String, Vec<ExistingDelta>>,
}

#[derive(Debug)]
struct VersionedFile {
    version: String,
    path: PathBuf,
}

/// A delta sidecar, with the hash and coding from its name.
#[derive(Debug)]
struct ExistingDelta {
    path: PathBuf,
    hash: DictionaryHash,
    coding: DictionaryCoding,
}

impl DirectoryIndex {
    fn read(directory: &Path, role: VersionDirectory) -> Result<Self, PathError> {
        let entries = match fs::read_dir(directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => match role {
                VersionDirectory::Asset => return Err(PathError::new(directory, error)),
                VersionDirectory::PreviousBuild => return Ok(Self::default()),
            },
            Err(error) => return Err(PathError::new(directory, error)),
        };
        let mut index = Self::default();
        for entry in entries {
            let entry = entry.map_err(|source| PathError::new(directory, source))?;
            let path = entry.path();
            let is_file = entry
                .file_type()
                .map_err(|source| PathError::new(&path, source))?
                .is_file();
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            if let Some((asset_name, hash, coding)) = parse_delta_name(&name) {
                index
                    .deltas
                    .entry(asset_name.to_owned())
                    .or_default()
                    .push(ExistingDelta {
                        path: path.clone(),
                        hash,
                        coding,
                    });
            }
            if let Some(versioned) = VersionedName::parse(&name).filter(|_| is_file) {
                index
                    .versions
                    .entry(versioned.asset_key())
                    .or_default()
                    .push(VersionedFile {
                        version: versioned.version().to_owned(),
                        path,
                    });
            }
        }
        for deltas in index.deltas.values_mut() {
            deltas.sort_by(|left, right| left.path.cmp(&right.path));
        }
        Ok(index)
    }
}

/// Splits a delta sidecar name, `<asset>.<sha256 hex>.<dcz|dcb>`, into the
/// asset's file name, the hash and the coding.
fn parse_delta_name(name: &str) -> Option<(&str, DictionaryHash, DictionaryCoding)> {
    let (rest, token) = name.rsplit_once('.')?;
    let coding = DictionaryCoding::from_token(token)?;
    let (asset_name, hex) = rest.rsplit_once('.')?;
    let hash = hex.parse::<DictionaryHash>().ok()?;
    Some((asset_name, hash, coding))
}

/// Earlier versions of the asset, newest first, at most
/// `sources.max_dictionaries`, with duplicate content dropped.
fn load_dictionaries(
    asset: &Path,
    file_name: &str,
    sources: &DictionarySources,
    indexes: &DirectoryIndexes,
) -> Result<Vec<Dictionary>, DeltaError> {
    let mut dictionaries: Vec<Dictionary> = Vec::new();
    for path in find_earlier_versions(asset, file_name, sources, indexes)? {
        if dictionaries.len() == sources.max_dictionaries {
            break;
        }
        let content = fs::read(&path).map_err(|source| PathError::new(&path, source))?;
        let hash = DictionaryHash::of_content(&content);
        if dictionaries
            .iter()
            .all(|dictionary| dictionary.hash != hash)
        {
            dictionaries.push(Dictionary {
                path,
                hash,
                content,
            });
        }
    }
    Ok(dictionaries)
}

/// Paths of other versions of the asset, newest modification time first.
///
/// Next to the asset, only versions not newer than it count, so a rebuild
/// of an old version never uses a later one as its dictionary. Versions
/// with the same modification time count, since a checkout or a copy can
/// give every file the same time. Every version in the previous build
/// counts whatever its time: restoring that build from a cache or an
/// artifact store can give it a later time than the current one.
fn find_earlier_versions(
    asset: &Path,
    file_name: &str,
    sources: &DictionarySources,
    indexes: &DirectoryIndexes,
) -> Result<Vec<PathBuf>, DeltaError> {
    let Some(current) = VersionedName::parse(file_name) else {
        return Ok(Vec::new());
    };
    let asset_modified = modified(asset)?;
    let same_asset = current.asset_key();
    let mut candidates = Vec::new();
    for (directory, role) in version_directories(asset, sources) {
        let Some(versions) = indexes.get(&directory)?.versions.get(&same_asset) else {
            continue;
        };
        for other in versions {
            if other.version == current.version() {
                continue;
            }
            let candidate_modified = modified(&other.path)?;
            let counts = match role {
                VersionDirectory::Asset => candidate_modified <= asset_modified,
                VersionDirectory::PreviousBuild => true,
            };
            if counts {
                candidates.push((candidate_modified, other.path.clone()));
            }
        }
    }
    candidates.sort_by(|(left_time, left_path), (right_time, right_path)| {
        right_time
            .cmp(left_time)
            .then_with(|| left_path.cmp(right_path))
    });
    Ok(candidates.into_iter().map(|(_time, path)| path).collect())
}

/// The directories to look in for other versions of `asset`: its own, and
/// the matching directory of the previous build when there is one.
fn version_directories(
    asset: &Path,
    sources: &DictionarySources,
) -> Vec<(PathBuf, VersionDirectory)> {
    let directory = asset_directory(asset);
    let mut directories = vec![(directory.to_path_buf(), VersionDirectory::Asset)];
    if let Some(previous_build) = &sources.previous_build
        && let Ok(relative_directory) = directory.strip_prefix(&previous_build.current_root)
    {
        directories.push((
            previous_build.previous_root.join(relative_directory),
            VersionDirectory::PreviousBuild,
        ));
    }
    directories
}

/// A directory that [`find_earlier_versions`] looks in.
#[derive(Clone, Copy)]
enum VersionDirectory {
    /// The asset's own directory: only versions not newer than the asset.
    Asset,
    /// The matching directory of the previous build: every version.
    PreviousBuild,
}

/// The directory that holds `asset`. A bare file name such as
/// `app.3f9a1c2b.js` has an empty parent, which names the current directory.
#[must_use]
pub fn asset_directory(asset: &Path) -> &Path {
    match asset.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// Encodes `content` against `dictionary`, header included.
fn encode_delta(
    content: &[u8],
    dictionary: &Dictionary,
    coding: DictionaryCoding,
) -> io::Result<Vec<u8>> {
    let mut delta = coding.header(&dictionary.hash);
    let dictionary_len = byte_count(dictionary.content.len());
    let content_len = byte_count(content.len());
    match coding {
        DictionaryCoding::Zstandard => {
            let mut encoder = zstd::stream::write::Encoder::with_ref_prefix(
                &mut delta,
                ZSTD_DELTA_LEVEL,
                &dictionary.content,
            )?;
            encoder.window_log(zstd_window_log(dictionary_len, content_len))?;
            encoder.include_checksum(true)?;
            io::Write::write_all(&mut encoder, content)?;
            let _delta = encoder.finish()?;
        }
        DictionaryCoding::Brotli => {
            let params = brotli::enc::BrotliEncoderParams {
                quality: BROTLI_DELTA_QUALITY,
                lgwin: i32::from(brotli_window_log(dictionary_len, content_len)),
                ..brotli::enc::BrotliEncoderParams::default()
            };
            let mut input_buffer = [0_u8; 4096];
            let mut output_buffer = [0_u8; 4096];
            let mut no_metablock_callback =
                |_context: &mut brotli::interface::PredictionModeContextMap<
                    brotli::InputReferenceMut<'_>,
                >,
                 _commands: &mut [brotli::interface::StaticCommand],
                 _input: brotli::InputPair<'_>,
                 _allocator: &mut brotli::enc::StandardAlloc| ();
            // With a custom dictionary, brotli turns off its built-in
            // dictionary (`use_dictionary = false` in
            // `set_custom_dictionary_with_optional_precomputed_hasher`). That
            // keeps the output correct for decoders that attach the
            // dictionary as a compound dictionary, as RFC 9842 decoders do:
            // built-in dictionary distances would be counted differently on
            // the two sides once the dictionary and content fill the window.
            // Recheck this when upgrading brotli.
            brotli::enc::BrotliCompressCustomIoCustomDict(
                &mut brotli::IoReaderWrapper(&mut io::Cursor::new(content)),
                &mut brotli::IoWriterWrapper(&mut delta),
                &mut input_buffer,
                &mut output_buffer,
                &params,
                brotli::enc::StandardAlloc::default(),
                &mut no_metablock_callback,
                &dictionary.content,
                io::Error::new(io::ErrorKind::UnexpectedEof, "unexpected end of input"),
            )?;
        }
    }
    Ok(delta)
}

/// A length in bytes as a `u64`. Rust has no target whose `usize` is wider
/// than 64 bits, so the `u64::MAX` fallback is not reached on any target it
/// builds for.
fn byte_count(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX)
}

/// Writes to a temporary file in the same directory, then renames it, so a
/// server never reads a half-written delta.
///
/// Each call creates its own temporary file (`.tmp-<pid>-<attempt>`, the
/// first attempt number not already taken), so two workers writing the
/// same delta, as when overlapping inputs list one asset twice, never
/// rename each other's file away. The last rename wins, and both write the
/// same bytes.
fn write_atomically(path: &Path, content: &[u8]) -> Result<(), PathError> {
    use std::io::Write as _;

    let mut attempt = 0_u64;
    let (temporary, mut file) = loop {
        let mut temporary_name = path.as_os_str().to_owned();
        temporary_name.push(format!(".tmp-{}-{attempt}", std::process::id()));
        attempt += 1;
        let temporary = PathBuf::from(temporary_name);
        // `create_new` makes the file this call's alone: a name taken by
        // another worker, or left by an earlier run that had the same
        // process ID, moves on to the next attempt.
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)
        {
            Ok(file) => break (temporary, file),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(PathError::new(&temporary, error)),
        }
    };
    let written = file.write_all(content).and_then(|()| file.sync_all());
    drop(file);
    if let Err(source) = written {
        // The write error is the one reported. A temporary file left behind
        // is skipped by later runs, which ignore `.tmp-` files.
        let _write_error_is_reported = fs::remove_file(&temporary);
        return Err(PathError::new(&temporary, source));
    }
    fs::rename(&temporary, path).map_err(|source| {
        let _rename_error_is_reported = fs::remove_file(&temporary);
        PathError::new(path, source)
    })
}

fn remove_if_present(path: &Path) -> Result<(), PathError> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(PathError::new(path, error)),
        Ok(()) | Err(_) => Ok(()),
    }
}

fn modified(path: &Path) -> Result<SystemTime, PathError> {
    fs::metadata(path)
        .and_then(|metadata| metadata.modified())
        .map_err(|source| PathError::new(path, source))
}

fn read_prefix(path: &Path, len: usize) -> Result<Vec<u8>, PathError> {
    let file = fs::File::open(path).map_err(|source| PathError::new(path, source))?;
    let mut prefix = Vec::with_capacity(len);
    io::Read::read_to_end(&mut io::Read::take(file, byte_count(len)), &mut prefix)
        .map_err(|source| PathError::new(path, source))?;
    Ok(prefix)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_writers_of_one_delta_do_not_collide() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("app.3f9a1c2b.js.aa.dcz");
        for _ in 0..50 {
            std::thread::scope(|scope| {
                let writers: Vec<_> = (0..8)
                    .map(|_| scope.spawn(|| write_atomically(&path, b"delta")))
                    .collect();
                for writer in writers {
                    assert!(writer.join().expect("joined").is_ok());
                }
            });
        }
        assert_eq!(fs::read(&path).expect("read"), b"delta");
        let left: Vec<_> = fs::read_dir(directory.path())
            .expect("listed")
            .map(|entry| entry.expect("entry").file_name())
            .collect();
        assert_eq!(left, [path.file_name().expect("name")]);
    }

    const OLD_NAME: &str = "app.0c1d2e3f.js";
    const NEW_NAME: &str = "app.3f9a1c2b.js";
    /// Large enough that a delta which ignored the dictionary could not be
    /// small.
    const CONTENT_LEN: usize = 64 * 1024;

    /// Deterministic bytes that compress poorly without a dictionary.
    fn pseudo_random(len: usize, seed: u64) -> Vec<u8> {
        let mut state = seed;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state.to_le_bytes()[0]
            })
            .collect()
    }

    /// The new version: the old one with a few bytes changed in the middle.
    fn edited(old: &[u8]) -> Vec<u8> {
        let mut new = old.to_vec();
        new.splice(1000..1000, b"// a small edit\n".iter().copied());
        new
    }

    /// [`build_deltas`] with the directories it needs indexed as they are
    /// now.
    fn build(
        asset: &Path,
        sources: &DictionarySources,
        plain_sizes: PlainSizes,
    ) -> Result<Vec<DeltaReport>, DeltaError> {
        let indexes = DirectoryIndexes::of_assets([(asset, sources)])?;
        build_deltas(asset, sources, plain_sizes, &indexes)
    }

    /// [`check_deltas`] with the directories it needs indexed as they are
    /// now.
    fn check(asset: &Path, sources: &DictionarySources) -> Result<Vec<CheckFinding>, DeltaError> {
        let indexes = DirectoryIndexes::of_assets([(asset, sources)])?;
        check_deltas(asset, sources, &indexes)
    }

    fn sources() -> DictionarySources {
        DictionarySources {
            previous_build: None,
            max_dictionaries: 3,
        }
    }

    /// Plain sizes so large that every delta counts as smaller.
    const ANY_DELTA_IS_SMALLER: PlainSizes = PlainSizes {
        zstd: usize::MAX,
        brotli: usize::MAX,
    };

    fn decode(delta: &[u8], dictionary: &[u8], coding: DictionaryCoding) -> Vec<u8> {
        let body = delta
            .get(coding.header_len()..)
            .expect("delta has a header");
        let mut plain = Vec::new();
        match coding {
            DictionaryCoding::Zstandard => {
                let mut decoder = zstd::stream::read::Decoder::with_ref_prefix(
                    io::BufReader::new(body),
                    dictionary,
                )
                .expect("decoder");
                // RFC 9842 section 5: below 8 MB for any dictionary up to
                // 6.4 MB, as in every test here, and 2^22 is the largest
                // power of two below 8,000,000. Written by hand, not taken
                // from zstd_window_log, which these tests check.
                assert!(
                    dictionary.len() <= 6_400_000,
                    "limit only for small dictionaries"
                );
                decoder.window_log_max(22).expect("window limit");
                io::Read::read_to_end(&mut decoder, &mut plain).expect("valid zstd");
            }
            DictionaryCoding::Brotli => {
                brotli_decompressor::BrotliDecompressCustomDict(
                    &mut io::Cursor::new(body),
                    &mut plain,
                    &mut [0_u8; 4096],
                    &mut [0_u8; 4096],
                    dictionary.to_vec(),
                )
                .expect("valid brotli");
            }
        }
        plain
    }

    /// WBITS from the start of a Brotli stream (RFC 7932 section 9.1).
    fn brotli_window_bits(stream: &[u8]) -> u32 {
        let bits = u32::from(stream[0]) | (u32::from(stream[1]) << 8);
        if bits & 1 == 0 {
            return 16;
        }
        let next_three = (bits >> 1) & 0b111;
        if next_three != 0 {
            return 17 + next_three;
        }
        match (bits >> 4) & 0b111 {
            0 => 17,
            last_three => 8 + last_three,
        }
    }

    #[test]
    fn brotli_window_bits_reads_rfc_7932_headers() {
        // Byte values encoded independently from RFC 7932 section 9.1.
        assert_eq!(brotli_window_bits(&[0b0000_0000, 0]), 16);
        assert_eq!(brotli_window_bits(&[0b0000_1011, 0]), 22);
        assert_eq!(brotli_window_bits(&[0b0010_0001, 0]), 10);
        assert_eq!(brotli_window_bits(&[0b0000_0001, 0]), 17);
    }

    #[test]
    fn writes_decodable_deltas_against_an_earlier_sibling() {
        let directory = tempfile::tempdir().expect("tempdir");
        let old = pseudo_random(CONTENT_LEN, 1);
        let new = edited(&old);
        fs::write(directory.path().join(OLD_NAME), &old).expect("write old");
        let asset = directory.path().join(NEW_NAME);
        fs::write(&asset, &new).expect("write new");

        let reports = build(&asset, &sources(), ANY_DELTA_IS_SMALLER).expect("built");
        assert_eq!(reports.len(), 2);

        let old_hash = DictionaryHash::of_content(&old);
        for coding in DictionaryCoding::ALL {
            let delta_path = directory
                .path()
                .join(sidecar_file_name(NEW_NAME, &old_hash, coding));
            let delta = fs::read(&delta_path).expect("delta written");
            assert_eq!(coding.parse_header(&delta), Ok(old_hash), "{coding:?}");
            assert_eq!(decode(&delta, &old, coding), new, "{coding:?}");
            // Without the dictionary the content barely compresses, so a
            // small delta shows the dictionary was used.
            assert!(
                delta.len() < 1024,
                "{coding:?} delta is {} bytes",
                delta.len()
            );
        }
        // A 64 KiB dictionary plus 64 KiB of content needs a 2^18 window.
        let dcb = fs::read(directory.path().join(sidecar_file_name(
            NEW_NAME,
            &old_hash,
            DictionaryCoding::Brotli,
        )))
        .expect("dcb written");
        let stream = dcb
            .get(DictionaryCoding::Brotli.header_len()..)
            .expect("body");
        assert_eq!(brotli_window_bits(stream), 18);
    }

    #[test]
    fn hash_is_sha256_of_the_dictionary_bytes() {
        // FIPS 180-2 test vector for "abc".
        assert_eq!(
            DictionaryHash::of_content(b"abc").to_string(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn keeps_no_delta_that_is_not_smaller() {
        let directory = tempfile::tempdir().expect("tempdir");
        let old = pseudo_random(CONTENT_LEN, 1);
        fs::write(directory.path().join(OLD_NAME), &old).expect("write old");
        let asset = directory.path().join(NEW_NAME);
        fs::write(&asset, edited(&old)).expect("write new");
        // A stale delta from an earlier run must go too.
        let stale = directory.path().join(sidecar_file_name(
            NEW_NAME,
            &DictionaryHash::of_content(&old),
            DictionaryCoding::Zstandard,
        ));
        fs::write(&stale, b"old delta").expect("write stale");

        let tiny_plain = PlainSizes { zstd: 1, brotli: 1 };
        let reports = build(&asset, &sources(), tiny_plain).expect("built");

        assert_eq!(reports.len(), 2);
        assert!(
            reports
                .iter()
                .all(|report| report.outcome == DeltaOutcome::NotSmaller)
        );
        assert!(!stale.exists());
        let leftover = fs::read_dir(directory.path()).expect("list").count();
        assert_eq!(leftover, 2, "only the two assets remain");
    }

    #[test]
    fn skips_names_without_a_version_and_identical_versions() {
        let directory = tempfile::tempdir().expect("tempdir");
        let content = pseudo_random(CONTENT_LEN, 1);
        let plain = directory.path().join("app.js");
        fs::write(&plain, &content).expect("write");
        assert!(
            build(&plain, &sources(), ANY_DELTA_IS_SMALLER)
                .expect("built")
                .is_empty()
        );

        // Same bytes under another version: a delta against itself is
        // pointless.
        fs::write(directory.path().join(OLD_NAME), &content).expect("write old");
        let asset = directory.path().join(NEW_NAME);
        fs::write(&asset, &content).expect("write new");
        assert!(
            build(&asset, &sources(), ANY_DELTA_IS_SMALLER)
                .expect("built")
                .is_empty()
        );
    }

    /// A fixed modification time `offset_secs` after an arbitrary base, so
    /// tests that compare times do not read the clock.
    fn at(offset_secs: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000 + offset_secs)
    }

    #[test]
    fn uses_the_newest_versions_up_to_the_limit_and_ignores_other_assets() {
        let directory = tempfile::tempdir().expect("tempdir");
        let base = pseudo_random(CONTENT_LEN, 1);
        // Oldest to newest. Each has distinct content.
        let versions = ["app.0000aaaa.js", "app.1111bbbb.js", "app.2222cccc.js"];
        for (age, name) in versions.iter().rev().enumerate() {
            let path = directory.path().join(name);
            let mut content = base.clone();
            content.push(u8::try_from(age).expect("small"));
            fs::write(&path, &content).expect("write");
            let seconds = u64::try_from(age + 1).expect("small") * 60;
            set_modified(&path, at(1000 - seconds));
        }
        fs::write(directory.path().join("vendor.4444dddd.js"), &base).expect("write other");
        fs::write(directory.path().join("app.5555eeee.css"), &base).expect("write other");
        let asset = directory.path().join(NEW_NAME);
        fs::write(&asset, edited(&base)).expect("write new");
        set_modified(&asset, at(1000));

        let limited = DictionarySources {
            previous_build: None,
            max_dictionaries: 2,
        };
        let reports = build(&asset, &limited, ANY_DELTA_IS_SMALLER).expect("built");

        let mut dictionaries: Vec<String> = reports
            .iter()
            .filter_map(|report| report.dictionary.file_name())
            .filter_map(|name| name.to_str().map(str::to_owned))
            .collect();
        dictionaries.dedup();
        assert_eq!(dictionaries, ["app.2222cccc.js", "app.1111bbbb.js"]);
    }

    #[test]
    fn builds_once_per_distinct_dictionary() {
        let directory = tempfile::tempdir().expect("tempdir");
        let old = pseudo_random(CONTENT_LEN, 1);
        // Two earlier versions with the same bytes share a hash, so they
        // share a sidecar name and need one delta.
        fs::write(directory.path().join("app.0000aaaa.js"), &old).expect("write");
        fs::write(directory.path().join("app.1111bbbb.js"), &old).expect("write");
        let asset = directory.path().join(NEW_NAME);
        fs::write(&asset, edited(&old)).expect("write new");

        let reports = build(&asset, &sources(), ANY_DELTA_IS_SMALLER).expect("built");
        assert_eq!(reports.len(), 2, "one dcz and one dcb");
    }

    #[test]
    fn ignores_a_newer_version() {
        let directory = tempfile::tempdir().expect("tempdir");
        let old = pseudo_random(CONTENT_LEN, 1);
        let new = edited(&old);
        let old_path = directory.path().join(OLD_NAME);
        fs::write(&old_path, &old).expect("write old");
        fs::write(directory.path().join(NEW_NAME), &new).expect("write new");
        set_modified(&old_path, at(0));
        set_modified(&directory.path().join(NEW_NAME), at(60));

        // The old version is the asset now; the new one is newer than it.
        assert!(
            build(&old_path, &sources(), ANY_DELTA_IS_SMALLER)
                .expect("built")
                .is_empty()
        );
        // Control: the new version still builds against the old one.
        assert_eq!(
            build(
                &directory.path().join(NEW_NAME),
                &sources(),
                ANY_DELTA_IS_SMALLER
            )
            .expect("built")
            .len(),
            2
        );
    }

    fn set_modified(path: &Path, time: SystemTime) {
        fs::File::options()
            .write(true)
            .open(path)
            .expect("open")
            .set_modified(time)
            .expect("set mtime");
    }

    #[test]
    fn uses_the_previous_build_even_when_it_is_newer() {
        let current = tempfile::tempdir().expect("tempdir");
        let previous = tempfile::tempdir().expect("tempdir");
        let old = pseudo_random(CONTENT_LEN, 1);
        let asset = current.path().join(NEW_NAME);
        fs::write(&asset, edited(&old)).expect("write new");
        set_modified(&asset, at(0));
        let restored = previous.path().join(OLD_NAME);
        fs::write(&restored, &old).expect("write old");
        // The previous build was restored after the current one was built.
        set_modified(&restored, at(60));
        let with_previous = DictionarySources {
            previous_build: Some(PreviousBuild {
                current_root: current.path().to_path_buf(),
                previous_root: previous.path().to_path_buf(),
            }),
            max_dictionaries: 3,
        };
        let reports = build(&asset, &with_previous, ANY_DELTA_IS_SMALLER).expect("built");
        assert_eq!(reports.len(), 2);
        assert!(reports.iter().all(|report| report.dictionary == restored));

        // Control: the same newer file next to the asset is not used.
        let sibling = current.path().join(OLD_NAME);
        fs::copy(&restored, &sibling).expect("copy");
        set_modified(&sibling, at(60));
        assert!(
            build(&asset, &sources(), ANY_DELTA_IS_SMALLER)
                .expect("built")
                .is_empty()
        );
    }

    #[test]
    fn finds_earlier_versions_in_the_previous_build() {
        let current = tempfile::tempdir().expect("tempdir");
        let previous = tempfile::tempdir().expect("tempdir");
        fs::create_dir(current.path().join("js")).expect("mkdir");
        fs::create_dir(previous.path().join("js")).expect("mkdir");
        let old = pseudo_random(CONTENT_LEN, 1);
        fs::write(previous.path().join("js").join(OLD_NAME), &old).expect("write old");
        // Same name in another directory of the previous build: not used.
        fs::write(previous.path().join("app.ffff0000.js"), &old).expect("write other");
        let asset = current.path().join("js").join(NEW_NAME);
        fs::write(&asset, edited(&old)).expect("write new");

        let with_previous = DictionarySources {
            previous_build: Some(PreviousBuild {
                current_root: current.path().to_path_buf(),
                previous_root: previous.path().to_path_buf(),
            }),
            max_dictionaries: 3,
        };
        let reports = build(&asset, &with_previous, ANY_DELTA_IS_SMALLER).expect("built");
        assert_eq!(reports.len(), 2);
        assert!(
            reports
                .iter()
                .all(|report| report.dictionary == previous.path().join("js").join(OLD_NAME))
        );

        // Control: without --previous there is nothing to build against.
        assert!(
            build(&asset, &sources(), ANY_DELTA_IS_SMALLER)
                .expect("built")
                .is_empty()
        );
    }

    #[test]
    fn indexes_each_directory_once_and_only_for_versioned_assets() {
        let directory = tempfile::tempdir().expect("tempdir");
        let nested = directory.path().join("js");
        let unversioned = directory.path().join("plain");
        fs::create_dir(&nested).expect("mkdir");
        fs::create_dir(&unversioned).expect("mkdir");
        let assets = [
            directory.path().join("app.0000aaaa.js"),
            directory.path().join("app.1111bbbb.js"),
            directory.path().join("vendor.2222cccc.js"),
            nested.join("app.3333dddd.js"),
            unversioned.join("app.js"),
        ];
        let sources = sources();
        let indexes =
            DirectoryIndexes::of_assets(assets.iter().map(|asset| (asset.as_path(), &sources)))
                .expect("indexed");
        let mut listed_directories: Vec<&PathBuf> = indexes.by_directory.keys().collect();
        listed_directories.sort();
        assert_eq!(
            listed_directories,
            [&directory.path().to_path_buf(), &nested]
        );
    }

    #[test]
    fn refuses_an_asset_whose_directory_was_not_indexed() {
        let directory = tempfile::tempdir().expect("tempdir");
        let old = pseudo_random(CONTENT_LEN, 1);
        fs::write(directory.path().join(OLD_NAME), &old).expect("write old");
        let asset = directory.path().join(NEW_NAME);
        fs::write(&asset, edited(&old)).expect("write new");

        let empty = DirectoryIndexes::default();
        let refused = build_deltas(&asset, &sources(), ANY_DELTA_IS_SMALLER, &empty);
        assert!(
            matches!(
                &refused,
                Err(DeltaError::NotIndexed { directory: refused_directory })
                    if refused_directory.as_path() == directory.path()
            ),
            "{refused:?}"
        );
        // Control: the same asset with its directory indexed.
        assert_eq!(
            build(&asset, &sources(), ANY_DELTA_IS_SMALLER)
                .expect("built")
                .len(),
            2
        );
    }

    #[test]
    fn parses_delta_names_into_asset_hash_and_coding() {
        let hash = DictionaryHash::of_content(b"abc");
        let dcz = sidecar_file_name(NEW_NAME, &hash, DictionaryCoding::Zstandard);
        assert_eq!(
            parse_delta_name(&dcz),
            Some((NEW_NAME, hash, DictionaryCoding::Zstandard))
        );
        let dcb = sidecar_file_name(NEW_NAME, &hash, DictionaryCoding::Brotli);
        assert_eq!(
            parse_delta_name(&dcb),
            Some((NEW_NAME, hash, DictionaryCoding::Brotli))
        );
        // Not deltas: another sidecar, a short hash, no asset name.
        assert_eq!(parse_delta_name(&format!("{NEW_NAME}.br")), None);
        assert_eq!(parse_delta_name(&format!("{NEW_NAME}.abc.dcz")), None);
        assert_eq!(parse_delta_name(&format!("{hash}.dcz")), None);
    }

    #[test]
    fn check_reports_nothing_for_fresh_deltas() {
        let directory = tempfile::tempdir().expect("tempdir");
        let old = pseudo_random(CONTENT_LEN, 1);
        fs::write(directory.path().join(OLD_NAME), &old).expect("write old");
        let asset = directory.path().join(NEW_NAME);
        fs::write(&asset, edited(&old)).expect("write new");
        build(&asset, &sources(), ANY_DELTA_IS_SMALLER).expect("built");

        assert_eq!(check(&asset, &sources()).expect("checked"), []);
    }

    #[test]
    fn check_reports_an_asset_with_earlier_versions_and_no_deltas() {
        let directory = tempfile::tempdir().expect("tempdir");
        let old = pseudo_random(CONTENT_LEN, 1);
        fs::write(directory.path().join(OLD_NAME), &old).expect("write old");
        let asset = directory.path().join(NEW_NAME);
        fs::write(&asset, edited(&old)).expect("write new");

        let findings = check(&asset, &sources()).expect("checked");
        assert_eq!(findings, [CheckFinding::NoDeltas { asset }]);
        // A build skips deltas that are not smaller, so this is a note.
        assert!(!findings.iter().any(CheckFinding::is_problem));
    }

    #[test]
    fn check_reports_stale_and_mismatched_deltas() {
        let directory = tempfile::tempdir().expect("tempdir");
        let old = pseudo_random(CONTENT_LEN, 1);
        let old_path = directory.path().join(OLD_NAME);
        fs::write(&old_path, &old).expect("write old");
        set_modified(&old_path, at(0));
        let asset = directory.path().join(NEW_NAME);
        fs::write(&asset, edited(&old)).expect("write new");
        set_modified(&asset, at(10));
        build(&asset, &sources(), ANY_DELTA_IS_SMALLER).expect("built");
        let old_hash = DictionaryHash::of_content(&old);
        let dcz = directory.path().join(sidecar_file_name(
            NEW_NAME,
            &old_hash,
            DictionaryCoding::Zstandard,
        ));
        let dcb = directory.path().join(sidecar_file_name(
            NEW_NAME,
            &old_hash,
            DictionaryCoding::Brotli,
        ));

        // The deltas were built, then the asset changed.
        set_modified(&dcz, at(20));
        set_modified(&asset, at(60));
        // And the dcb delta is overwritten with another dictionary's header.
        let mut wrong = DictionaryCoding::Brotli.header(&DictionaryHash::of_content(b"other"));
        wrong.extend_from_slice(b"payload");
        fs::write(&dcb, wrong).expect("overwrite");
        set_modified(&dcb, at(60));

        let findings = check(&asset, &sources()).expect("checked");
        assert_eq!(
            findings,
            [
                CheckFinding::HeaderMismatch { delta: dcb },
                CheckFinding::Stale { delta: dcz },
            ]
        );
        assert!(findings.iter().all(CheckFinding::is_problem));
    }

    #[test]
    fn dcb_window_stays_at_24_bits_above_16_mib() {
        // RFC 7932 section 9.1 caps WBITS at 24, and RFC 9842 section 4
        // allows a `dcb` window of at most 16 MB. A dictionary plus content
        // of more than 2^24 bytes would need a larger window, so the stream
        // must still say 24 bits, not a large-window header. Zeros keep the
        // encoder fast.
        let old = pseudo_random(4096, 1);
        let new = vec![0_u8; (1 << 24) + 1];
        let dictionary = Dictionary {
            path: PathBuf::new(),
            hash: DictionaryHash::of_content(&old),
            content: old,
        };
        let delta = encode_delta(&new, &dictionary, DictionaryCoding::Brotli).expect("encoded");
        let stream = delta
            .get(DictionaryCoding::Brotli.header_len()..)
            .expect("stream");
        assert_eq!(brotli_window_bits(stream), 24);
        assert_eq!(
            decode(&delta, &dictionary.content, DictionaryCoding::Brotli),
            new
        );
    }

    /// Window size from a Zstandard frame header (RFC 8878 section
    /// 3.1.1.1.2). `None` for a single-segment frame, which has no window
    /// descriptor.
    fn zstd_window_size(frame: &[u8]) -> Option<u64> {
        let frame_header_descriptor = frame[4];
        if frame_header_descriptor & 0x20 != 0 {
            return None;
        }
        let window_descriptor = frame[5];
        let window_log = 10 + u32::from(window_descriptor >> 3);
        let window_base = 1_u64 << window_log;
        Some(window_base + (window_base / 8) * u64::from(window_descriptor & 0b111))
    }

    #[test]
    fn large_zstd_delta_window_stays_below_the_rfc_limit() {
        // 4 MiB + 4 MiB would get zstd's default 2^23 window at level 19,
        // which is not below 8 MB (RFC 9842 section 5).
        let old = pseudo_random(4 * 1024 * 1024, 1);
        let new = edited(&old);
        let dictionary = Dictionary {
            path: PathBuf::new(),
            hash: DictionaryHash::of_content(&old),
            content: old,
        };
        let delta = encode_delta(&new, &dictionary, DictionaryCoding::Zstandard).expect("encoded");
        let frame = delta
            .get(DictionaryCoding::Zstandard.header_len()..)
            .expect("frame");
        assert_eq!(zstd_window_size(frame), Some(1 << 22));
    }
}
