//! Pieces of RFC 9842 (Compression Dictionary Transport) shared by
//! `ferron-precompress`, which builds dictionary-compressed sidecar files,
//! and the static file module, which serves them.
//!
//! Nothing here touches the filesystem or the network. Every function takes
//! bytes, text or headers the caller already has.

#![forbid(unsafe_code)]

mod coding;
mod hash;
mod negotiate;
mod offer;
mod pattern;
mod versioned;
mod window;

pub use coding::{DictionaryCoding, HeaderError};
pub use hash::{AvailableDictionaryError, DictionaryHash, HASH_LEN, HexError};
pub use negotiate::accepted_dictionary_codings;
pub use offer::{
    AVAILABLE_DICTIONARY, DictionaryOffer, OfferRefusal, USE_AS_DICTIONARY, UncheckedOffer,
    read_offer,
};
pub use pattern::{MatchPattern, PatternError};
pub use versioned::{AssetKey, VersionedName};
pub use window::{brotli_window_log, zstd_window_log};

/// Builds the sidecar file name for a delta of `file_name` against the
/// dictionary with `hash`, for example `app.3f9a1c2b.js.<hex>.dcz`.
///
/// The hash is in the name so the server can find the delta for an
/// `Available-Dictionary` value without hashing anything at request time.
#[must_use]
pub fn sidecar_file_name(
    file_name: &str,
    hash: &DictionaryHash,
    coding: DictionaryCoding,
) -> String {
    format!("{file_name}.{hash}.{}", coding.token())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sidecar_name_is_file_then_hex_hash_then_token() {
        let hash: DictionaryHash =
            "a591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e"
                .parse()
                .expect("valid hex");
        assert_eq!(
            sidecar_file_name("app.3f9a1c2b.js", &hash, DictionaryCoding::Zstandard),
            "app.3f9a1c2b.js.a591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e.dcz"
        );
        assert_eq!(
            sidecar_file_name("app.3f9a1c2b.js", &hash, DictionaryCoding::Brotli),
            "app.3f9a1c2b.js.a591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e.dcb"
        );
    }
}
