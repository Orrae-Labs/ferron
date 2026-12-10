//! The `dcb` and `dcz` content codings (RFC 9842 sections 4 and 5).

use crate::hash::{DictionaryHash, HASH_LEN};

/// `dcb` stream magic (RFC 9842 section 4).
const DCB_MAGIC: [u8; 4] = [0xff, 0x44, 0x43, 0x42];
/// `dcz` stream magic: a Zstandard skippable frame with a 32-byte payload
/// (RFC 9842 section 5).
const DCZ_MAGIC: [u8; 8] = [0x5e, 0x2a, 0x4d, 0x18, 0x20, 0x00, 0x00, 0x00];

/// A dictionary-aware content coding.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum DictionaryCoding {
    /// `dcb`: Dictionary-Compressed Brotli.
    Brotli,
    /// `dcz`: Dictionary-Compressed Zstandard.
    Zstandard,
}

/// Why the start of a `dcb` or `dcz` stream was refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HeaderError {
    /// Fewer bytes than the fixed header.
    Truncated { available: usize },
    /// The magic bytes do not match the coding.
    WrongMagic,
}

impl DictionaryCoding {
    /// Both codings, in the order the static file module prefers them when a
    /// client accepts both. Zstandard comes first, as `zstd` does for
    /// ordinary precompressed files.
    pub const PREFERENCE: [Self; 2] = [Self::Zstandard, Self::Brotli];

    /// The `Content-Encoding` token, also used as the sidecar extension.
    #[must_use]
    pub const fn token(self) -> &'static str {
        match self {
            Self::Brotli => "dcb",
            Self::Zstandard => "dcz",
        }
    }

    /// Parses a `Content-Encoding` token. Content codings are
    /// case-insensitive (RFC 9110 section 8.4.1).
    #[must_use]
    pub fn from_token(token: &str) -> Option<Self> {
        Self::PREFERENCE
            .into_iter()
            .find(|coding| coding.token().eq_ignore_ascii_case(token))
    }

    const fn magic(self) -> &'static [u8] {
        match self {
            Self::Brotli => &DCB_MAGIC,
            Self::Zstandard => &DCZ_MAGIC,
        }
    }

    /// Length of the fixed header: magic plus the 32-byte hash.
    #[must_use]
    pub const fn header_len(self) -> usize {
        self.magic().len() + HASH_LEN
    }

    /// The fixed header that starts every stream of this coding.
    #[must_use]
    pub fn header(self, hash: &DictionaryHash) -> Vec<u8> {
        [self.magic(), hash.as_bytes().as_slice()].concat()
    }

    /// Reads the dictionary hash from the start of a stream.
    ///
    /// Bytes after the header are ignored, so the caller can pass the first
    /// read of a file.
    ///
    /// # Errors
    ///
    /// Returns [`HeaderError::Truncated`] when `stream_start` is shorter than
    /// [`header_len`](Self::header_len), and [`HeaderError::WrongMagic`]
    /// when the magic does not match this coding.
    pub fn parse_header(self, stream_start: &[u8]) -> Result<DictionaryHash, HeaderError> {
        let magic = self.magic();
        let truncated = HeaderError::Truncated {
            available: stream_start.len(),
        };
        let (found_magic, rest) = stream_start
            .split_at_checked(magic.len())
            .ok_or(truncated)?;
        if found_magic != magic {
            return Err(HeaderError::WrongMagic);
        }
        let digest = rest.first_chunk::<HASH_LEN>().ok_or(truncated)?;
        Ok(DictionaryHash::from_digest(*digest))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: DictionaryHash = DictionaryHash::from_digest([0xab; HASH_LEN]);

    #[test]
    fn tokens_match_the_rfc() {
        assert_eq!(DictionaryCoding::Brotli.token(), "dcb");
        assert_eq!(DictionaryCoding::Zstandard.token(), "dcz");
        assert_eq!(
            DictionaryCoding::from_token("DCZ"),
            Some(DictionaryCoding::Zstandard)
        );
        assert_eq!(DictionaryCoding::from_token("zstd"), None);
    }

    #[test]
    fn headers_match_the_rfc_layout() {
        // RFC 9842 section 4: 4-byte magic, then the hash, 36 bytes.
        let dcb = DictionaryCoding::Brotli.header(&HASH);
        assert_eq!(dcb.len(), 36);
        assert_eq!(dcb.get(..4), Some([0xff, 0x44, 0x43, 0x42].as_slice()));
        assert_eq!(dcb.get(4..), Some([0xab; 32].as_slice()));
        // RFC 9842 section 5: 8-byte skippable-frame magic, then the hash,
        // 40 bytes.
        let dcz = DictionaryCoding::Zstandard.header(&HASH);
        assert_eq!(dcz.len(), 40);
        assert_eq!(
            dcz.get(..8),
            Some([0x5e, 0x2a, 0x4d, 0x18, 0x20, 0x00, 0x00, 0x00].as_slice())
        );
        assert_eq!(dcz.get(8..), Some([0xab; 32].as_slice()));
    }

    #[test]
    fn parse_header_reads_back_the_hash() {
        for coding in DictionaryCoding::PREFERENCE {
            let mut stream = coding.header(&HASH);
            stream.extend_from_slice(b"compressed payload");
            assert_eq!(coding.parse_header(&stream), Ok(HASH), "{coding:?}");
        }
    }

    #[test]
    fn parse_header_refuses_the_other_codings_magic() {
        let dcz = DictionaryCoding::Zstandard.header(&HASH);
        assert_eq!(
            DictionaryCoding::Brotli.parse_header(&dcz),
            Err(HeaderError::WrongMagic)
        );
        let dcb = DictionaryCoding::Brotli.header(&HASH);
        assert_eq!(
            DictionaryCoding::Zstandard.parse_header(&dcb),
            Err(HeaderError::WrongMagic)
        );
    }

    #[test]
    fn parse_header_refuses_every_truncation() {
        for coding in DictionaryCoding::PREFERENCE {
            let header = coding.header(&HASH);
            for available in 0..header.len() {
                let prefix = header.get(..available).expect("in range");
                assert_eq!(
                    coding.parse_header(prefix),
                    Err(HeaderError::Truncated { available }),
                    "{coding:?} with {available} bytes"
                );
            }
        }
    }
}
