//! Serving RFC 9842 dictionary deltas that `ferron-precompress` wrote next to
//! a versioned asset.
//!
//! A delta is used only when every check passes; each failed check gives a
//! [`SkipReason`] for logs, and the response falls back to the ordinary
//! compression path.

use std::io;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use ferron_compression_dictionary::{
    read_offer, sidecar_file_name, DictionaryCoding, DictionaryHash, DictionaryOffer, OfferRefusal,
};
use ferron_http::file_descriptor::{ReusedFile, SymlinkMode};
use http::header::HeaderMap;

/// Why a request that offered a dictionary did not get a delta.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SkipReason {
    /// The request headers rule out a dictionary-compressed response.
    Offer(OfferRefusal),
    /// No sidecar exists for the offered hash.
    NoSidecar,
    /// Something other than a file has the sidecar's name.
    NotAFile,
    /// The sidecar exists but could not be opened or read, for example
    /// because of its permissions or a refused symbolic link.
    Unreadable,
    /// The sidecar is older than the asset.
    StaleSidecar,
    /// The asset's or the sidecar's modification time could not be read,
    /// so freshness cannot be checked.
    UnknownModificationTime,
    /// The asset's file name is not UTF-8, so no sidecar name can be built.
    AssetNameNotUtf8,
    /// The sidecar's header does not name the offered hash.
    HeaderMismatch,
}

impl SkipReason {
    /// The value written to access logs and spans.
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Offer(refusal) => refusal.as_str(),
            Self::NoSidecar => "no_sidecar",
            Self::NotAFile => "sidecar_not_a_file",
            Self::Unreadable => "unreadable_sidecar",
            Self::StaleSidecar => "stale_sidecar",
            Self::UnknownModificationTime => "unknown_modification_time",
            Self::AssetNameNotUtf8 => "asset_name_not_utf8",
            Self::HeaderMismatch => "header_mismatch",
        }
    }
}

/// Reads the request headers that decide whether a delta may be sent.
///
/// Returns `None` when the request has no `Available-Dictionary`, so there
/// is nothing to log. The static stage cannot see the response's
/// `Access-Control-Allow-Origin`, so a cross-origin `cors` request is
/// refused.
pub(super) fn delta_request(
    headers: &HeaderMap,
    encrypted: bool,
) -> Option<Result<DictionaryOffer, SkipReason>> {
    read_offer(headers, encrypted).map(|unchecked| {
        unchecked
            .and_then(|offer| offer.check_origin(None))
            .map_err(SkipReason::Offer)
    })
}

/// A validated sidecar, open and ready to stream.
pub(super) struct SelectedDelta {
    pub(super) file: ReusedFile,
    pub(super) path: PathBuf,
    pub(super) len: u64,
    pub(super) coding: DictionaryCoding,
    /// The dictionary the delta was built against.
    pub(super) hash: DictionaryHash,
}

/// Finds and checks the sidecar for `request`, trying codings in the
/// client's order.
///
/// A sidecar is used only if it is a regular file, was modified no earlier
/// than the asset, and starts with the header for the offered hash. When no
/// coding passes, the reason from the first sidecar that exists is
/// returned, so a stale or corrupt file shows in logs over a missing one.
#[expect(
    clippy::future_not_send,
    reason = "zincio files are thread-local; the static stage runs on one thread"
)]
pub(super) async fn open_delta(
    asset_path: &Path,
    root: &Path,
    symlink_mode: SymlinkMode,
    asset_modified: Option<SystemTime>,
    request: &DictionaryOffer,
) -> Result<SelectedDelta, SkipReason> {
    let Some(file_name) = asset_path.file_name() else {
        return Err(SkipReason::NoSidecar);
    };
    let Some(file_name) = file_name.to_str() else {
        return Err(SkipReason::AssetNameNotUtf8);
    };
    let mut reason = SkipReason::NoSidecar;
    for &coding in request.codings() {
        let path = asset_path.with_file_name(sidecar_file_name(file_name, request.hash(), coding));
        match open_sidecar(&path, root, symlink_mode, asset_modified, request, coding).await {
            Ok(file_and_len) => {
                let (file, len) = file_and_len;
                return Ok(SelectedDelta {
                    file,
                    path,
                    len,
                    coding,
                    hash: *request.hash(),
                });
            }
            Err(this_reason) => {
                if reason == SkipReason::NoSidecar {
                    reason = this_reason;
                }
            }
        }
    }
    Err(reason)
}

#[expect(
    clippy::future_not_send,
    reason = "zincio files are thread-local; the static stage runs on one thread"
)]
async fn open_sidecar(
    path: &Path,
    root: &Path,
    symlink_mode: SymlinkMode,
    asset_modified: Option<SystemTime>,
    request: &DictionaryOffer,
    coding: DictionaryCoding,
) -> Result<(ReusedFile, u64), SkipReason> {
    let file = ReusedFile::open_with_symlink_mode(path, root, symlink_mode)
        .await
        .map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                SkipReason::NoSidecar
            } else {
                SkipReason::Unreadable
            }
        })?;
    let metadata = file.metadata().map_err(|_| SkipReason::Unreadable)?;
    if !metadata.is_file() {
        return Err(SkipReason::NotAFile);
    }
    let (Some(sidecar_modified), Some(asset_modified)) = (metadata.modified().ok(), asset_modified)
    else {
        return Err(SkipReason::UnknownModificationTime);
    };
    if sidecar_modified < asset_modified {
        return Err(SkipReason::StaleSidecar);
    }
    let header = read_prefix(&file, coding.header_len()).await?;
    match coding.parse_header(&header) {
        Ok(hash) if hash == *request.hash() => Ok((file, metadata.len())),
        Ok(_) | Err(_) => Err(SkipReason::HeaderMismatch),
    }
}

/// Reads up to `len` bytes from the start of `file` with positional reads,
/// so the file cursor does not move. A file shorter than `len` gives a
/// shorter prefix, which the header check then refuses.
#[expect(
    clippy::future_not_send,
    reason = "zincio files are thread-local; the static stage runs on one thread"
)]
async fn read_prefix(file: &ReusedFile, len: usize) -> Result<Vec<u8>, SkipReason> {
    let mut prefix = Vec::with_capacity(len);
    while prefix.len() < len {
        let buffer = vec![0_u8; len - prefix.len()].into_boxed_slice();
        let offset = u64::try_from(prefix.len()).map_err(|_| SkipReason::Unreadable)?;
        match file.read_at(buffer, offset).await {
            (Ok(0), _) => break,
            (Ok(read), buffer) => {
                let Some(part) = buffer.get(..read) else {
                    return Err(SkipReason::Unreadable);
                };
                prefix.extend_from_slice(part);
            }
            (Err(_), _) => return Err(SkipReason::Unreadable),
        }
    }
    Ok(prefix)
}

#[cfg(test)]
mod tests {
    use std::rc::Rc;
    use std::time::Duration;

    use http::header::{HeaderName, HeaderValue};

    use super::*;

    /// RFC 9842 section 2.2 example value and its hash in hex.
    const RFC_OFFER: &str = ":pZGm1Av0IEBKARczz7exkNYsZb8LzaMrV7J32a2fFG4=:";
    const RFC_HEX: &str = "a591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e";

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        map
    }

    fn rfc_hash() -> DictionaryHash {
        RFC_HEX.parse().unwrap()
    }

    #[test]
    fn a_request_without_a_dictionary_is_not_logged() {
        assert_eq!(
            delta_request(&headers(&[("accept-encoding", "dcz")]), true),
            None
        );
    }

    #[test]
    fn a_same_origin_https_request_gets_a_delta_request() {
        let request = headers(&[
            ("available-dictionary", RFC_OFFER),
            ("accept-encoding", "gzip, br, zstd, dcb, dcz"),
            ("sec-fetch-site", "same-origin"),
            ("sec-fetch-mode", "cors"),
        ]);
        assert_eq!(
            delta_request(&request, true),
            Some(Ok(DictionaryOffer::new(
                rfc_hash(),
                vec![DictionaryCoding::Zstandard, DictionaryCoding::Brotli]
            )
            .unwrap()))
        );
    }

    #[test]
    fn a_cross_origin_cors_request_is_refused() {
        // The static stage passes no `Access-Control-Allow-Origin`, so RFC
        // 9842 section 9.3.3 refuses every cross-origin `cors` request.
        let request = headers(&[
            ("available-dictionary", RFC_OFFER),
            ("accept-encoding", "dcz"),
            ("sec-fetch-site", "cross-site"),
            ("sec-fetch-mode", "cors"),
            ("origin", "https://other.example"),
        ]);
        assert_eq!(
            delta_request(&request, true),
            Some(Err(SkipReason::Offer(OfferRefusal::CrossOrigin)))
        );
        assert_eq!(
            delta_request(&request, false),
            Some(Err(SkipReason::Offer(OfferRefusal::Insecure)))
        );
    }

    #[test]
    fn reasons_have_their_documented_log_values() {
        // The values are listed in docs/configuration/content/static-files.md.
        for (reason, value) in [
            (SkipReason::Offer(OfferRefusal::Insecure), "insecure"),
            (SkipReason::Offer(OfferRefusal::Malformed), "malformed"),
            (SkipReason::Offer(OfferRefusal::CrossOrigin), "cross_origin"),
            (
                SkipReason::Offer(OfferRefusal::EncodingNotAccepted),
                "encoding_not_accepted",
            ),
            (SkipReason::NoSidecar, "no_sidecar"),
            (SkipReason::NotAFile, "sidecar_not_a_file"),
            (SkipReason::Unreadable, "unreadable_sidecar"),
            (SkipReason::StaleSidecar, "stale_sidecar"),
            (
                SkipReason::UnknownModificationTime,
                "unknown_modification_time",
            ),
            (SkipReason::AssetNameNotUtf8, "asset_name_not_utf8"),
            (SkipReason::HeaderMismatch, "header_mismatch"),
        ] {
            assert_eq!(reason.as_str(), value);
        }
    }

    struct Fixture {
        dir: tempfile::TempDir,
        asset: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let asset = dir.path().join("app.3f9a1c2b.js");
            std::fs::write(&asset, b"console.log(2)").unwrap();
            Self { dir, asset }
        }

        fn sidecar(&self, coding: DictionaryCoding) -> PathBuf {
            self.dir
                .path()
                .join(sidecar_file_name("app.3f9a1c2b.js", &rfc_hash(), coding))
        }

        fn write_sidecar(&self, coding: DictionaryCoding, header_hash: &DictionaryHash) -> PathBuf {
            let path = self.sidecar(coding);
            let mut bytes = coding.header(header_hash);
            bytes.extend_from_slice(b"payload");
            std::fs::write(&path, bytes).unwrap();
            path
        }

        fn asset_modified(&self) -> Option<SystemTime> {
            std::fs::metadata(&self.asset).unwrap().modified().ok()
        }

        #[expect(clippy::future_not_send, reason = "zincio files are thread-local")]
        async fn open(
            &self,
            codings: &[DictionaryCoding],
        ) -> Result<(PathBuf, u64, DictionaryCoding), SkipReason> {
            self.open_with(codings, SymlinkMode::On).await
        }

        #[expect(clippy::future_not_send, reason = "zincio files are thread-local")]
        async fn open_with(
            &self,
            codings: &[DictionaryCoding],
            symlink_mode: SymlinkMode,
        ) -> Result<(PathBuf, u64, DictionaryCoding), SkipReason> {
            let request = DictionaryOffer::new(rfc_hash(), codings.to_vec()).unwrap();
            open_delta(
                &self.asset,
                self.dir.path(),
                symlink_mode,
                self.asset_modified(),
                &request,
            )
            .await
            .map(|delta| (delta.path, delta.len, delta.coding))
        }
    }

    /// Runs one test body in one runtime, with a fresh [`Fixture`].
    /// `ReusedFile` pools handles per thread, so a handle must not outlive
    /// the runtime that opened it. The pool keeps handles open until the
    /// runtime drops, so the fixture's directory is removed only after
    /// that.
    fn run<Test>(test: impl FnOnce(Rc<Fixture>) -> Test)
    where
        Test: std::future::Future<Output = ()> + 'static,
    {
        let fixture = Rc::new(Fixture::new());
        let runtime = zincio::RuntimeBuilder::new().build().unwrap();
        runtime.block_on(test(Rc::clone(&fixture)));
        drop(runtime);
        drop(fixture);
    }

    fn set_modified(path: &Path, time: SystemTime) {
        std::fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(time)
            .unwrap();
    }

    const ZSTANDARD: &[DictionaryCoding] = &[DictionaryCoding::Zstandard];
    const BROTLI_FIRST: &[DictionaryCoding] =
        &[DictionaryCoding::Brotli, DictionaryCoding::Zstandard];
    const ZSTANDARD_FIRST: &[DictionaryCoding] =
        &[DictionaryCoding::Zstandard, DictionaryCoding::Brotli];

    #[test]
    fn a_fresh_sidecar_with_the_offered_hash_is_selected() {
        run(|fixture| async move {
            let path = fixture.write_sidecar(DictionaryCoding::Zstandard, &rfc_hash());
            // 40-byte dcz header plus the 7-byte payload.
            assert_eq!(
                fixture.open(ZSTANDARD).await,
                Ok((path, 47, DictionaryCoding::Zstandard))
            );
        });
    }

    #[test]
    fn codings_are_tried_in_the_clients_order() {
        run(|fixture| async move {
            fixture.write_sidecar(DictionaryCoding::Zstandard, &rfc_hash());
            let brotli = fixture.write_sidecar(DictionaryCoding::Brotli, &rfc_hash());
            // 36-byte dcb header plus the 7-byte payload.
            assert_eq!(
                fixture.open(BROTLI_FIRST).await,
                Ok((brotli, 43, DictionaryCoding::Brotli))
            );
        });
    }

    #[test]
    fn a_missing_sidecar_falls_through_to_the_next_coding() {
        run(|fixture| async move {
            let brotli = fixture.write_sidecar(DictionaryCoding::Brotli, &rfc_hash());
            assert_eq!(
                fixture.open(ZSTANDARD_FIRST).await,
                Ok((brotli, 43, DictionaryCoding::Brotli))
            );
            assert_eq!(fixture.open(ZSTANDARD).await, Err(SkipReason::NoSidecar));
        });
    }

    #[test]
    fn an_older_sidecar_is_stale() {
        run(|fixture| async move {
            let path = fixture.write_sidecar(DictionaryCoding::Zstandard, &rfc_hash());
            let asset_time = fixture.asset_modified().unwrap();
            set_modified(&path, asset_time - Duration::from_secs(1));
            assert_eq!(fixture.open(ZSTANDARD).await, Err(SkipReason::StaleSidecar));
            // Control: the same timestamp as the asset is fresh.
            set_modified(&path, asset_time);
            assert!(fixture.open(ZSTANDARD).await.is_ok());
        });
    }

    #[test]
    fn a_header_for_another_hash_or_coding_is_refused() {
        run(|fixture| async move {
            let other: DictionaryHash = "00".repeat(32).parse().unwrap();
            fixture.write_sidecar(DictionaryCoding::Zstandard, &other);
            assert_eq!(
                fixture.open(ZSTANDARD).await,
                Err(SkipReason::HeaderMismatch)
            );
            // A dcb header in the dcz file name.
            let path = fixture.sidecar(DictionaryCoding::Zstandard);
            std::fs::write(&path, DictionaryCoding::Brotli.header(&rfc_hash())).unwrap();
            assert_eq!(
                fixture.open(ZSTANDARD).await,
                Err(SkipReason::HeaderMismatch)
            );
        });
    }

    #[test]
    fn every_truncated_header_is_refused() {
        run(|fixture| async move {
            let path = fixture.sidecar(DictionaryCoding::Zstandard);
            let header = DictionaryCoding::Zstandard.header(&rfc_hash());
            for len in 0..header.len() {
                std::fs::write(&path, header.get(..len).unwrap()).unwrap();
                assert_eq!(
                    fixture.open(ZSTANDARD).await,
                    Err(SkipReason::HeaderMismatch),
                    "{len}"
                );
            }
            std::fs::write(&path, &header).unwrap();
            assert!(fixture.open(ZSTANDARD).await.is_ok());
        });
    }

    #[test]
    fn every_flipped_header_byte_is_refused() {
        run(|fixture| async move {
            let path = fixture.sidecar(DictionaryCoding::Zstandard);
            let header = DictionaryCoding::Zstandard.header(&rfc_hash());
            for index in 0..header.len() {
                let mut flipped = header.clone();
                if let Some(byte) = flipped.get_mut(index) {
                    *byte ^= 0x01;
                }
                std::fs::write(&path, &flipped).unwrap();
                assert_eq!(
                    fixture.open(ZSTANDARD).await,
                    Err(SkipReason::HeaderMismatch),
                    "{index}"
                );
            }
        });
    }

    #[test]
    fn an_existing_bad_sidecar_is_reported_over_a_missing_one() {
        run(|fixture| async move {
            let other: DictionaryHash = "00".repeat(32).parse().unwrap();
            fixture.write_sidecar(DictionaryCoding::Brotli, &other);
            assert_eq!(
                fixture.open(ZSTANDARD_FIRST).await,
                Err(SkipReason::HeaderMismatch)
            );
        });
    }

    #[test]
    fn a_bad_sidecar_is_reported_when_a_later_coding_is_missing() {
        run(|fixture| async move {
            let other: DictionaryHash = "00".repeat(32).parse().unwrap();
            fixture.write_sidecar(DictionaryCoding::Zstandard, &other);
            assert_eq!(
                fixture.open(ZSTANDARD_FIRST).await,
                Err(SkipReason::HeaderMismatch)
            );
        });
    }

    #[test]
    fn an_unknown_asset_time_is_its_own_reason() {
        run(|fixture| async move {
            fixture.write_sidecar(DictionaryCoding::Zstandard, &rfc_hash());
            let request = DictionaryOffer::new(rfc_hash(), ZSTANDARD.to_vec()).unwrap();
            let opened = open_delta(
                &fixture.asset,
                fixture.dir.path(),
                SymlinkMode::On,
                None,
                &request,
            )
            .await;
            assert_eq!(opened.err(), Some(SkipReason::UnknownModificationTime));
            // Control: with the asset's time the same sidecar is used.
            assert!(fixture.open(ZSTANDARD).await.is_ok());
        });
    }

    #[cfg(unix)]
    #[test]
    fn a_non_utf8_asset_name_is_its_own_reason() {
        use std::os::unix::ffi::OsStrExt as _;

        run(|fixture| async move {
            let request = DictionaryOffer::new(rfc_hash(), ZSTANDARD.to_vec()).unwrap();
            let asset = fixture
                .dir
                .path()
                .join(std::ffi::OsStr::from_bytes(b"app.\xff.3f9a1c2b.js"));
            let opened = open_delta(
                &asset,
                fixture.dir.path(),
                SymlinkMode::On,
                fixture.asset_modified(),
                &request,
            )
            .await;
            assert_eq!(opened.err(), Some(SkipReason::AssetNameNotUtf8));
            // Control: a UTF-8 name with no sidecar is only missing one.
            let asset = fixture.dir.path().join("app.0c1d2e3f.js");
            let opened = open_delta(
                &asset,
                fixture.dir.path(),
                SymlinkMode::On,
                fixture.asset_modified(),
                &request,
            )
            .await;
            assert_eq!(opened.err(), Some(SkipReason::NoSidecar));
        });
    }

    #[test]
    fn a_directory_named_like_a_sidecar_is_not_a_sidecar() {
        run(|fixture| async move {
            std::fs::create_dir(fixture.sidecar(DictionaryCoding::Zstandard)).unwrap();
            assert_eq!(fixture.open(ZSTANDARD).await, Err(SkipReason::NotAFile));
        });
    }

    #[cfg(unix)]
    #[test]
    fn a_refused_symbolic_link_is_unreadable_not_missing() {
        run(|fixture| async move {
            let target = fixture.dir.path().join("elsewhere.dcz");
            let mut bytes = DictionaryCoding::Zstandard.header(&rfc_hash());
            bytes.extend_from_slice(b"payload");
            std::fs::write(&target, bytes).unwrap();
            let link = fixture.sidecar(DictionaryCoding::Zstandard);
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert_eq!(
                fixture.open_with(ZSTANDARD, SymlinkMode::On).await,
                Err(SkipReason::Unreadable)
            );
            // Control: the same link is served when links are allowed.
            assert_eq!(
                fixture
                    .open_with(ZSTANDARD, SymlinkMode::Off)
                    .await
                    .map(|(path, _, coding)| (path, coding)),
                Ok((link, DictionaryCoding::Zstandard))
            );
        });
    }
}
