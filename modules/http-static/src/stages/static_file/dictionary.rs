//! Serving RFC 9842 dictionary deltas that `ferron-precompress` wrote next to
//! a versioned asset.
//!
//! A delta is used only when every check passes; each failed check gives a
//! [`SkipReason`] for logs, and the response falls back to the ordinary
//! compression path.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use ferron_compression_dictionary::{
    accepted_dictionary_codings, sidecar_file_name, DictionaryCoding, DictionaryHash, FetchMetadata,
};
use ferron_http::file_descriptor::{ReusedFile, SymlinkMode};
use http::header::{self, HeaderMap, HeaderName, HeaderValue};

/// `Available-Dictionary` (RFC 9842 section 2.2).
pub(super) const AVAILABLE_DICTIONARY: HeaderName = HeaderName::from_static("available-dictionary");
/// `Use-As-Dictionary` (RFC 9842 section 2.1).
pub(super) const USE_AS_DICTIONARY: HeaderName = HeaderName::from_static("use-as-dictionary");
const SEC_FETCH_SITE: HeaderName = HeaderName::from_static("sec-fetch-site");
const SEC_FETCH_MODE: HeaderName = HeaderName::from_static("sec-fetch-mode");

/// Why a request that offered a dictionary did not get a delta.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SkipReason {
    /// The connection is not HTTPS (RFC 9842 section 8).
    Insecure,
    /// `Available-Dictionary` is absent from one line, repeated, or not a
    /// SHA-256 sf-binary.
    Malformed,
    /// RFC 9842 section 9.3.3 refuses the request.
    CrossOrigin,
    /// `Accept-Encoding` lists neither `dcb` nor `dcz` with a weight above 0.
    EncodingNotAccepted,
    /// No sidecar exists for the offered hash.
    NoSidecar,
    /// The sidecar is older than the asset, or a timestamp is unreadable.
    StaleSidecar,
    /// The sidecar's header does not name the offered hash.
    HeaderMismatch,
}

impl SkipReason {
    /// The value written to access logs and spans.
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Insecure => "insecure",
            Self::Malformed => "malformed",
            Self::CrossOrigin => "cross_origin",
            Self::EncodingNotAccepted => "encoding_not_accepted",
            Self::NoSidecar => "no_sidecar",
            Self::StaleSidecar => "stale_sidecar",
            Self::HeaderMismatch => "header_mismatch",
        }
    }
}

/// A request that may receive a delta.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct DeltaRequest {
    /// The dictionary the client holds.
    pub(super) hash: DictionaryHash,
    /// Accepted codings, best first. Never empty.
    pub(super) codings: Vec<DictionaryCoding>,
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
) -> Option<Result<DeltaRequest, SkipReason>> {
    let mut offered = headers.get_all(AVAILABLE_DICTIONARY).iter();
    let first = offered.next()?;
    Some(checked_delta_request(
        headers,
        encrypted,
        first.as_bytes(),
        offered.next().is_some(),
    ))
}

fn checked_delta_request(
    headers: &HeaderMap,
    encrypted: bool,
    offered: &[u8],
    repeated: bool,
) -> Result<DeltaRequest, SkipReason> {
    if !encrypted {
        return Err(SkipReason::Insecure);
    }
    if repeated {
        return Err(SkipReason::Malformed);
    }
    let hash =
        DictionaryHash::from_available_dictionary(offered).map_err(|_| SkipReason::Malformed)?;
    let metadata = FetchMetadata {
        sec_fetch_site: headers.get(SEC_FETCH_SITE).map(HeaderValue::as_bytes),
        sec_fetch_mode: headers.get(SEC_FETCH_MODE).map(HeaderValue::as_bytes),
        origin: headers.get(header::ORIGIN).map(HeaderValue::as_bytes),
    };
    if !metadata.allows_dictionary_compression(None) {
        return Err(SkipReason::CrossOrigin);
    }
    let accept_encoding = headers
        .get_all(header::ACCEPT_ENCODING)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect::<Vec<_>>()
        .join(",");
    let codings = accepted_dictionary_codings(&accept_encoding);
    if codings.is_empty() {
        return Err(SkipReason::EncodingNotAccepted);
    }
    Ok(DeltaRequest { hash, codings })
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
    request: &DeltaRequest,
) -> Result<SelectedDelta, SkipReason> {
    let Some(file_name) = asset_path.file_name().and_then(|name| name.to_str()) else {
        return Err(SkipReason::NoSidecar);
    };
    let mut reason = SkipReason::NoSidecar;
    for &coding in &request.codings {
        let path = asset_path.with_file_name(sidecar_file_name(file_name, &request.hash, coding));
        match open_sidecar(&path, root, symlink_mode, asset_modified, request, coding).await {
            Ok(file_and_len) => {
                let (file, len) = file_and_len;
                return Ok(SelectedDelta {
                    file,
                    path,
                    len,
                    coding,
                    hash: request.hash,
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
    request: &DeltaRequest,
    coding: DictionaryCoding,
) -> Result<(ReusedFile, u64), SkipReason> {
    let file = ReusedFile::open_with_symlink_mode(path, root, symlink_mode)
        .await
        .map_err(|_| SkipReason::NoSidecar)?;
    let metadata = file.metadata().map_err(|_| SkipReason::NoSidecar)?;
    if !metadata.is_file() {
        return Err(SkipReason::NoSidecar);
    }
    let fresh = match (metadata.modified().ok(), asset_modified) {
        (Some(sidecar_modified), Some(asset_modified)) => sidecar_modified >= asset_modified,
        (None, _) | (_, None) => false,
    };
    if !fresh {
        return Err(SkipReason::StaleSidecar);
    }
    let header = read_prefix(&file, coding.header_len()).await;
    match coding.parse_header(&header) {
        Ok(hash) if hash == request.hash => Ok((file, metadata.len())),
        Ok(_) | Err(_) => Err(SkipReason::HeaderMismatch),
    }
}

/// Reads up to `len` bytes from the start of `file` with positional reads,
/// so the file cursor does not move. A read error ends the prefix early,
/// which the header check then refuses.
#[expect(
    clippy::future_not_send,
    reason = "zincio files are thread-local; the static stage runs on one thread"
)]
async fn read_prefix(file: &ReusedFile, len: usize) -> Vec<u8> {
    let mut prefix = Vec::with_capacity(len);
    while prefix.len() < len {
        let buffer = vec![0_u8; len - prefix.len()].into_boxed_slice();
        let offset = u64::try_from(prefix.len()).unwrap_or(u64::MAX);
        match file.read_at(buffer, offset).await {
            (Ok(0) | Err(_), _) => break,
            (Ok(read), buffer) => prefix.extend_from_slice(buffer.get(..read).unwrap_or(&[])),
        }
    }
    prefix
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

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
            Some(Ok(DeltaRequest {
                hash: rfc_hash(),
                codings: vec![DictionaryCoding::Zstandard, DictionaryCoding::Brotli],
            }))
        );
    }

    #[test]
    fn accept_encoding_lines_are_combined() {
        let request = headers(&[
            ("available-dictionary", RFC_OFFER),
            ("accept-encoding", "gzip"),
            ("accept-encoding", "dcb"),
        ]);
        assert_eq!(
            delta_request(&request, true),
            Some(Ok(DeltaRequest {
                hash: rfc_hash(),
                codings: vec![DictionaryCoding::Brotli],
            }))
        );
    }

    #[test]
    fn each_refusal_has_its_reason() {
        let valid = [
            ("available-dictionary", RFC_OFFER),
            ("accept-encoding", "dcz"),
        ];
        assert_eq!(
            delta_request(&headers(&valid), false),
            Some(Err(SkipReason::Insecure))
        );
        let cases: [(&[(&str, &str)], SkipReason); 5] = [
            (
                &[
                    ("available-dictionary", RFC_OFFER),
                    ("available-dictionary", RFC_OFFER),
                    ("accept-encoding", "dcz"),
                ],
                SkipReason::Malformed,
            ),
            (
                &[
                    ("available-dictionary", ":AAAA:"),
                    ("accept-encoding", "dcz"),
                ],
                SkipReason::Malformed,
            ),
            (
                &[
                    ("available-dictionary", RFC_OFFER),
                    ("accept-encoding", "dcz"),
                    ("sec-fetch-site", "cross-site"),
                    ("sec-fetch-mode", "cors"),
                    ("origin", "https://other.example"),
                ],
                SkipReason::CrossOrigin,
            ),
            (
                &[
                    ("available-dictionary", RFC_OFFER),
                    ("accept-encoding", "dcz;q=0, br"),
                ],
                SkipReason::EncodingNotAccepted,
            ),
            (
                &[("available-dictionary", RFC_OFFER)],
                SkipReason::EncodingNotAccepted,
            ),
        ];
        for (request, reason) in cases {
            assert_eq!(
                delta_request(&headers(request), true),
                Some(Err(reason)),
                "{request:?}"
            );
        }
        assert!(matches!(delta_request(&headers(&valid), true), Some(Ok(_))));
    }

    #[test]
    fn reasons_have_distinct_log_values() {
        let reasons = [
            SkipReason::Insecure,
            SkipReason::Malformed,
            SkipReason::CrossOrigin,
            SkipReason::EncodingNotAccepted,
            SkipReason::NoSidecar,
            SkipReason::StaleSidecar,
            SkipReason::HeaderMismatch,
        ];
        let mut values: Vec<&str> = reasons.iter().map(|reason| reason.as_str()).collect();
        values.sort_unstable();
        values.dedup();
        assert_eq!(values.len(), 7);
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
            let request = DeltaRequest {
                hash: rfc_hash(),
                codings: codings.to_vec(),
            };
            open_delta(
                &self.asset,
                self.dir.path(),
                SymlinkMode::On,
                self.asset_modified(),
                &request,
            )
            .await
            .map(|delta| (delta.path, delta.len, delta.coding))
        }
    }

    /// Runs one test body in one runtime. `ReusedFile` pools handles per
    /// thread, so a handle must not outlive the runtime that opened it.
    fn run(test: impl std::future::Future<Output = ()> + 'static) {
        zincio::RuntimeBuilder::new()
            .build()
            .unwrap()
            .block_on(test);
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
        run(async {
            let fixture = Fixture::new();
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
        run(async {
            let fixture = Fixture::new();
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
        run(async {
            let fixture = Fixture::new();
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
        run(async {
            let fixture = Fixture::new();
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
        run(async {
            let fixture = Fixture::new();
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
        run(async {
            let fixture = Fixture::new();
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
        run(async {
            let fixture = Fixture::new();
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
        run(async {
            let fixture = Fixture::new();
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
        run(async {
            let fixture = Fixture::new();
            let other: DictionaryHash = "00".repeat(32).parse().unwrap();
            fixture.write_sidecar(DictionaryCoding::Zstandard, &other);
            assert_eq!(
                fixture.open(ZSTANDARD_FIRST).await,
                Err(SkipReason::HeaderMismatch)
            );
        });
    }

    #[test]
    fn an_unknown_asset_time_makes_every_sidecar_stale() {
        run(async {
            let fixture = Fixture::new();
            fixture.write_sidecar(DictionaryCoding::Zstandard, &rfc_hash());
            let request = DeltaRequest {
                hash: rfc_hash(),
                codings: ZSTANDARD.to_vec(),
            };
            let opened = open_delta(
                &fixture.asset,
                fixture.dir.path(),
                SymlinkMode::On,
                None,
                &request,
            )
            .await;
            assert_eq!(opened.err(), Some(SkipReason::StaleSidecar));
        });
    }

    #[test]
    fn a_directory_named_like_a_sidecar_is_not_a_sidecar() {
        run(async {
            let fixture = Fixture::new();
            std::fs::create_dir(fixture.sidecar(DictionaryCoding::Zstandard)).unwrap();
            assert_eq!(fixture.open(ZSTANDARD).await, Err(SkipReason::NoSidecar));
        });
    }
}
