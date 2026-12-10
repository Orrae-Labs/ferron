//! The SHA-256 hash that identifies a dictionary (RFC 9842 section 2.2).

use std::fmt;
use std::str::FromStr;

use base64::Engine as _;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};

/// Length of a SHA-256 digest in bytes.
pub const HASH_LEN: usize = 32;

/// Structured-field Byte Sequences use the standard base64 alphabet. RFC 8941
/// section 4.2.7 says parsers should not fail when `=` padding is missing.
const SF_BINARY: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// The SHA-256 digest of a dictionary's content.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct DictionaryHash([u8; HASH_LEN]);

/// Why an `Available-Dictionary` header value was refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AvailableDictionaryError {
    /// The value is not a single structured-field Byte Sequence
    /// (`:base64:`). Parameters after the closing colon are refused too.
    NotByteSequence,
    /// The text between the colons is not valid base64.
    InvalidBase64,
    /// The decoded bytes are not a 32-byte SHA-256 digest.
    WrongLength { decoded_len: usize },
}

/// Why a hexadecimal hash, as used in sidecar file names, was refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HexError {
    /// The text is not exactly 64 characters long.
    WrongLength { text_len: usize },
    /// The text has a character outside `0-9` and `a-f`. Uppercase is
    /// refused so that each hash has exactly one file name.
    NotLowercaseHex,
}

impl DictionaryHash {
    /// Wraps a SHA-256 digest the caller computed.
    #[must_use]
    pub const fn from_digest(digest: [u8; HASH_LEN]) -> Self {
        Self(digest)
    }

    /// Hashes dictionary content with SHA-256.
    #[must_use]
    pub fn of_content(content: &[u8]) -> Self {
        let digest = ring::digest::digest(&ring::digest::SHA256, content);
        let mut bytes = [0_u8; HASH_LEN];
        for (slot, byte) in bytes.iter_mut().zip(digest.as_ref()) {
            *slot = *byte;
        }
        Self(bytes)
    }

    /// The raw digest bytes, as written into `dcb` and `dcz` headers.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; HASH_LEN] {
        &self.0
    }

    /// Parses an `Available-Dictionary` request header value.
    ///
    /// Surrounding spaces are accepted, as RFC 8941 section 4.2 discards
    /// them. Anything else after the closing colon, including parameters,
    /// is refused: a client sends a bare Byte Sequence (RFC 9842 section
    /// 2.2), and refusing means the response falls back to a normal one.
    ///
    /// # Errors
    ///
    /// Returns an [`AvailableDictionaryError`] naming the first problem.
    pub fn from_available_dictionary(value: &[u8]) -> Result<Self, AvailableDictionaryError> {
        let trimmed = value.trim_ascii_matches_space();
        let inner = trimmed
            .strip_prefix(b":")
            .and_then(|rest| rest.strip_suffix(b":"))
            .ok_or(AvailableDictionaryError::NotByteSequence)?;
        if inner.contains(&b':') {
            return Err(AvailableDictionaryError::NotByteSequence);
        }
        let decoded = SF_BINARY
            .decode(inner)
            .map_err(|_decode_error| AvailableDictionaryError::InvalidBase64)?;
        let digest = <[u8; HASH_LEN]>::try_from(decoded.as_slice()).map_err(|_wrong_length| {
            AvailableDictionaryError::WrongLength {
                decoded_len: decoded.len(),
            }
        })?;
        Ok(Self(digest))
    }
}

/// Lowercase hexadecimal, as used in sidecar file names.
impl fmt::Display for DictionaryHash {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0
            .iter()
            .try_for_each(|byte| write!(formatter, "{byte:02x}"))
    }
}

impl FromStr for DictionaryHash {
    type Err = HexError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if text.len() != HASH_LEN * 2 {
            return Err(HexError::WrongLength {
                text_len: text.len(),
            });
        }
        let mut digest = [0_u8; HASH_LEN];
        // The length check above leaves no remainder.
        let (pairs, _no_remainder) = text.as_bytes().as_chunks::<2>();
        for (byte, [high, low]) in digest.iter_mut().zip(pairs) {
            *byte = (lowercase_hex_digit(*high)? << 4) | lowercase_hex_digit(*low)?;
        }
        Ok(Self(digest))
    }
}

const fn lowercase_hex_digit(character: u8) -> Result<u8, HexError> {
    match character {
        b'0'..=b'9' => Ok(character - b'0'),
        b'a'..=b'f' => Ok(character - b'a' + 10),
        _ => Err(HexError::NotLowercaseHex),
    }
}

/// RFC 8941 section 4.2 strips leading and trailing SP only, not every
/// ASCII whitespace byte.
trait TrimSpace {
    fn trim_ascii_matches_space(&self) -> &Self;
}

impl TrimSpace for [u8] {
    fn trim_ascii_matches_space(&self) -> &Self {
        let start = self.iter().position(|byte| *byte != b' ');
        let end = self.iter().rposition(|byte| *byte != b' ');
        match (start, end) {
            (Some(start), Some(end)) => self.get(start..=end).unwrap_or_default(),
            (None, _) | (_, None) => &[],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_hash_is_sha256() {
        // FIPS 180-2 appendix B.1 and the SHA-256 of the empty string.
        assert_eq!(
            DictionaryHash::of_content(b"abc").to_string(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            DictionaryHash::of_content(b"").to_string(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    /// The example value from RFC 9842 section 2.2.
    const RFC_EXAMPLE: &[u8] = b":pZGm1Av0IEBKARczz7exkNYsZb8LzaMrV7J32a2fFG4=:";
    /// The same digest in hex, decoded independently of this crate.
    const RFC_EXAMPLE_HEX: &str =
        "a591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e";

    #[test]
    fn parses_the_rfc_example() {
        let hash = DictionaryHash::from_available_dictionary(RFC_EXAMPLE).expect("valid");
        assert_eq!(hash.to_string(), RFC_EXAMPLE_HEX);
    }

    #[test]
    fn accepts_surrounding_spaces() {
        let padded = [b"  ".as_slice(), RFC_EXAMPLE, b" "].concat();
        assert_eq!(
            DictionaryHash::from_available_dictionary(&padded),
            DictionaryHash::from_available_dictionary(RFC_EXAMPLE)
        );
    }

    #[test]
    fn accepts_missing_padding() {
        let unpadded = b":pZGm1Av0IEBKARczz7exkNYsZb8LzaMrV7J32a2fFG4:";
        assert_eq!(
            DictionaryHash::from_available_dictionary(unpadded),
            DictionaryHash::from_available_dictionary(RFC_EXAMPLE)
        );
    }

    #[test]
    fn refuses_a_tab_around_the_value() {
        // RFC 8941 section 4.2 discards SP only.
        let tabbed = [b"\t".as_slice(), RFC_EXAMPLE].concat();
        assert_eq!(
            DictionaryHash::from_available_dictionary(&tabbed),
            Err(AvailableDictionaryError::NotByteSequence)
        );
    }

    #[test]
    fn refuses_a_value_without_colons() {
        assert_eq!(
            DictionaryHash::from_available_dictionary(
                b"pZGm1Av0IEBKARczz7exkNYsZb8LzaMrV7J32a2fFG4="
            ),
            Err(AvailableDictionaryError::NotByteSequence)
        );
    }

    #[test]
    fn refuses_parameters() {
        let with_parameter = [RFC_EXAMPLE, b";a=1".as_slice()].concat();
        assert_eq!(
            DictionaryHash::from_available_dictionary(&with_parameter),
            Err(AvailableDictionaryError::NotByteSequence)
        );
    }

    #[test]
    fn refuses_two_byte_sequences() {
        let two = [RFC_EXAMPLE, RFC_EXAMPLE].concat();
        assert_eq!(
            DictionaryHash::from_available_dictionary(&two),
            Err(AvailableDictionaryError::NotByteSequence)
        );
    }

    #[test]
    fn refuses_base64url() {
        // `-` and `_` are base64url, not the standard alphabet RFC 8941 uses.
        assert_eq!(
            DictionaryHash::from_available_dictionary(
                b":pZGm1Av0IEBKARczz7exkNYsZb8LzaMrV7J32a2fFG4-:"
            ),
            Err(AvailableDictionaryError::InvalidBase64)
        );
    }

    #[test]
    fn refuses_a_digest_of_the_wrong_length() {
        // 31 bytes of zeros.
        let short = b":AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==:";
        assert_eq!(
            DictionaryHash::from_available_dictionary(short),
            Err(AvailableDictionaryError::WrongLength { decoded_len: 31 })
        );
    }

    #[test]
    fn refuses_an_empty_value() {
        assert_eq!(
            DictionaryHash::from_available_dictionary(b""),
            Err(AvailableDictionaryError::NotByteSequence)
        );
        assert_eq!(
            DictionaryHash::from_available_dictionary(b"::"),
            Err(AvailableDictionaryError::WrongLength { decoded_len: 0 })
        );
    }

    /// §6: every prefix and every single-byte change of a valid value
    /// returns a typed result without panicking, and only the full,
    /// unchanged value yields the original hash.
    #[test]
    fn every_prefix_and_flipped_byte_is_handled() {
        let original = DictionaryHash::from_available_dictionary(RFC_EXAMPLE).expect("valid");
        for prefix_len in 0..RFC_EXAMPLE.len() {
            let prefix = RFC_EXAMPLE.get(..prefix_len).expect("in range");
            assert_ne!(
                DictionaryHash::from_available_dictionary(prefix),
                Ok(original),
                "prefix of {prefix_len} bytes"
            );
        }
        let mut accepted_changes = 0_usize;
        for index in 0..RFC_EXAMPLE.len() {
            for flip in [0x01_u8, 0x20, 0x80, 0xff] {
                let mut changed = RFC_EXAMPLE.to_vec();
                *changed.get_mut(index).expect("in range") ^= flip;
                if let Ok(hash) = DictionaryHash::from_available_dictionary(&changed) {
                    assert_ne!(hash, original, "byte {index} flipped by {flip:#04x}");
                    accepted_changes += 1;
                }
            }
        }
        // Some flips land on another standard-alphabet character and give a
        // different, still valid, digest. The count comes from an
        // independent check of the RFC 8941 rules (standard alphabet,
        // optional padding, zero trailing bits, 32 decoded bytes) over the
        // same 47 x 4 changes.
        assert_eq!(accepted_changes, 67);
    }

    #[test]
    fn hex_round_trips() {
        let hash: DictionaryHash = RFC_EXAMPLE_HEX.parse().expect("valid hex");
        assert_eq!(hash.to_string(), RFC_EXAMPLE_HEX);
        assert_eq!(
            Ok(hash),
            DictionaryHash::from_available_dictionary(RFC_EXAMPLE)
        );
    }

    #[test]
    fn hex_refuses_uppercase_and_wrong_length() {
        assert_eq!(
            RFC_EXAMPLE_HEX
                .to_ascii_uppercase()
                .parse::<DictionaryHash>(),
            Err(HexError::NotLowercaseHex)
        );
        assert_eq!(
            RFC_EXAMPLE_HEX
                .get(..63)
                .expect("in range")
                .parse::<DictionaryHash>(),
            Err(HexError::WrongLength { text_len: 63 })
        );
        assert_eq!(
            format!("{RFC_EXAMPLE_HEX}0").parse::<DictionaryHash>(),
            Err(HexError::WrongLength { text_len: 65 })
        );
    }
}
