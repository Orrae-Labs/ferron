//! Password hash parsing and verification for HTTP Basic Authentication.
//!
//! Supported hash formats:
//!
//! - Argon2: `$argon2id$v=<v>$m=<m>,t=<t>,p=<p>$<salt_b64>$<hash_b64>`
//!   (also `$argon2i$` and `$argon2d$`)
//! - PBKDF2: `$pbkdf2[-sha256|-sha384|-sha512]?$<iterations>$<salt_b64>$<derived_key_b64>`
//! - PBKDF2 (legacy PHC parameter form):
//!   `$pbkdf2[-sha256|-sha512]?$i=<iterations>[,l=<length>]$<salt_b64>$<derived_key_b64>`
//! - scrypt: `$scrypt$ln=<N_log>,r=<r>,p=<p>$<salt_b64>$<hash_b64>`
//!
//! Base64 salt and hash fields accept both padded and unpadded encodings.

use std::num::NonZeroU32;

use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD;

/// The scrypt memory limit passed to AWS-LC. A value of `0` selects AWS-LC's
/// built-in default limit of 32 MiB, which prevents hostile hashes from
/// exhausting server memory during verification.
#[cfg(not(feature = "fips"))]
const SCRYPT_MAX_MEM: usize = 0;

/// Upper bounds for Argon2 cost parameters accepted during verification.
/// These prevent a hostile hash from exhausting server memory or CPU.
#[cfg(not(feature = "fips"))]
const MAX_MEMORY_COST_KIB: u32 = 4 * 1024 * 1024;
#[cfg(not(feature = "fips"))]
const MAX_ITERATIONS: u32 = 32_768;
#[cfg(not(feature = "fips"))]
const MAX_THREADS: u32 = 512;
#[cfg(not(feature = "fips"))]
const MAX_SALT_LEN: usize = 1024;
#[cfg(not(feature = "fips"))]
const MAX_HASH_LEN: usize = 4096;

/// Verify a plaintext password against a stored password hash.
///
/// Returns `false` for unrecognized hash formats and malformed hashes.
/// This function never panics.
#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn verify_password(plain: &str, hash: &str) -> bool {
    if hash.starts_with("$argon2") {
        verify_argon2(plain, hash)
    } else if hash.starts_with("$pbkdf2") {
        verify_pbkdf2(plain, hash)
    } else if hash.starts_with("$scrypt$") {
        verify_scrypt(plain, hash)
    } else if hash.starts_with("$2") {
        verify_bcrypt(plain, hash)
    } else {
        false
    }
}

/// Verify a password against an Argon2 hash string.
#[cfg(not(feature = "fips"))]
#[inline]
fn verify_argon2(plain: &str, hash: &str) -> bool {
    let segments: Vec<&str> = hash.split('$').collect();
    // `$argon2id$v=<v>$m=<m>,t=<t>,p=<p>$<salt_b64>$<hash_b64>`
    let ["", algorithm, version, params, salt_b64, hash_b64] = segments.as_slice() else {
        return false;
    };

    let algorithm = match *algorithm {
        "argon2id" => argon2::Algorithm::Argon2id,
        "argon2i" => argon2::Algorithm::Argon2i,
        "argon2d" => argon2::Algorithm::Argon2d,
        _ => return false,
    };
    let Some(version) = parse_argon2_version(version) else {
        return false;
    };
    let Some((m_cost, t_cost, p_cost)) = parse_argon2_params(params) else {
        return false;
    };
    // Bound the cost parameters so a hostile hash cannot exhaust server
    // memory or CPU during verification.
    if m_cost > MAX_MEMORY_COST_KIB || t_cost > MAX_ITERATIONS || p_cost > MAX_THREADS {
        return false;
    }

    let salt = match decode_b64_ignore_padding(salt_b64) {
        Some(salt) if !salt.is_empty() && salt.len() <= MAX_SALT_LEN => salt,
        _ => return false,
    };
    let expected = match decode_b64_ignore_padding(hash_b64) {
        Some(hash) if !hash.is_empty() && hash.len() <= MAX_HASH_LEN => hash,
        _ => return false,
    };

    // `Params::new` and `hash_password_into` reject what the C reference rejects: too little
    // memory for the lane count, too short a salt or output, and zero passes or lanes.
    let Ok(params) = argon2::Params::new(m_cost, t_cost, p_cost, Some(expected.len())) else {
        return false;
    };
    let mut derived = vec![0u8; expected.len()];
    if argon2::Argon2::new(algorithm, version, params)
        .hash_password_into(plain.as_bytes(), &salt, &mut derived)
        .is_err()
    {
        return false;
    }

    aws_lc_rs::constant_time::verify_slices_are_equal(&derived, &expected).is_ok()
}

/// Parse an Argon2 version segment of the form `v=<version>`.
#[cfg(not(feature = "fips"))]
#[inline]
fn parse_argon2_version(segment: &str) -> Option<argon2::Version> {
    let value = segment.strip_prefix("v=")?;
    match value.parse::<u32>().ok()? {
        0x10 => Some(argon2::Version::V0x10),
        0x13 => Some(argon2::Version::V0x13),
        _ => None,
    }
}

/// Parse an Argon2 params segment of the form `m=<m>,t=<t>,p=<p>`.
#[cfg(not(feature = "fips"))]
#[inline]
fn parse_argon2_params(params: &str) -> Option<(u32, u32, u32)> {
    let mut m_cost = None;
    let mut t_cost = None;
    let mut p_cost = None;
    for pair in params.split(',') {
        let (key, value) = pair.split_once('=')?;
        match key {
            "m" => m_cost = Some(value.parse::<u32>().ok()?),
            "t" => t_cost = Some(value.parse::<u32>().ok()?),
            "p" => p_cost = Some(value.parse::<u32>().ok()?),
            _ => return None,
        }
    }
    Some((m_cost?, t_cost?, p_cost?))
}

/// STUB: Intentional FIPS stub for Argon2 verification that always denies it (Argon2 isn't FIPS-compliant).
/// The full implementation is the `#[cfg(not(feature = "fips"))]` variant above.
#[cfg(feature = "fips")]
#[inline]
const fn verify_argon2(_plain: &str, _hash: &str) -> bool {
    false
}

/// Verify a password against a PBKDF2 hash string.
#[inline]
fn verify_pbkdf2(plain: &str, hash: &str) -> bool {
    let segments: Vec<&str> = hash.split('$').collect();
    let ["", algorithm, params, salt_b64, derived_key_b64] = segments.as_slice() else {
        return false;
    };

    let Some(algorithm) = pbkdf2_algorithm(algorithm) else {
        return false;
    };

    // The params segment is either a bare iteration count (e.g. `600000`)
    // or the legacy PHC parameter form (e.g. `i=600000,l=32`).
    let Some((iterations, expected_length)) = parse_pbkdf2_params(params) else {
        return false;
    };

    let salt = match decode_b64_ignore_padding(salt_b64) {
        Some(salt) if !salt.is_empty() => salt,
        _ => return false,
    };
    let derived_key = match decode_b64_ignore_padding(derived_key_b64) {
        Some(key) if !key.is_empty() => key,
        _ => return false,
    };

    if expected_length.is_some_and(|len| u32::try_from(derived_key.len()) != Ok(len)) {
        return false;
    }

    aws_lc_rs::pbkdf2::verify(algorithm, iterations, &salt, plain.as_bytes(), &derived_key).is_ok()
}

/// Map a PBKDF2 hash identifier to an AWS-LC algorithm.
#[inline]
fn pbkdf2_algorithm(ident: &str) -> Option<aws_lc_rs::pbkdf2::Algorithm> {
    match ident {
        "pbkdf2" => Some(aws_lc_rs::pbkdf2::PBKDF2_HMAC_SHA1),
        "pbkdf2-sha256" => Some(aws_lc_rs::pbkdf2::PBKDF2_HMAC_SHA256),
        "pbkdf2-sha384" => Some(aws_lc_rs::pbkdf2::PBKDF2_HMAC_SHA384),
        "pbkdf2-sha512" => Some(aws_lc_rs::pbkdf2::PBKDF2_HMAC_SHA512),
        _ => None,
    }
}

/// Parse a PBKDF2 params segment.
///
/// Accepts a bare iteration count (`600000`) or the legacy PHC parameter
/// form (`i=600000[,l=32]`). Returns the iteration count and, when the `l`
/// parameter is present, the expected derived key length in bytes.
#[inline]
fn parse_pbkdf2_params(params: &str) -> Option<(NonZeroU32, Option<u32>)> {
    if let Ok(iterations) = params.parse::<u32>() {
        return NonZeroU32::new(iterations).map(|iterations| (iterations, None));
    }

    let mut iterations = None;
    let mut length = None;
    for pair in params.split(',') {
        let (key, value) = pair.split_once('=')?;
        match key {
            "i" => iterations = Some(value.parse::<u32>().ok()?),
            "l" => length = Some(value.parse::<u32>().ok()?),
            _ => return None,
        }
    }
    let iterations = NonZeroU32::new(iterations?)?;
    Some((iterations, length))
}

/// Verify a password against a scrypt hash string.
#[cfg(not(feature = "fips"))]
#[inline]
fn verify_scrypt(plain: &str, hash: &str) -> bool {
    let segments: Vec<&str> = hash.split('$').collect();
    let ["", "scrypt", params, salt_b64, hash_b64] = segments.as_slice() else {
        return false;
    };

    let Some((n_log, r, p)) = parse_scrypt_params(params) else {
        return false;
    };
    // AWS-LC requires 2 <= N <= 2^32 with N a power of two, so the log2
    // exponent must fit in 1..=32 to avoid an overflowing shift.
    if !(1..=32).contains(&n_log) || r == 0 || p == 0 {
        return false;
    }

    let salt = match decode_b64_ignore_padding(salt_b64) {
        Some(salt) if !salt.is_empty() => salt,
        _ => return false,
    };
    let expected = match decode_b64_ignore_padding(hash_b64) {
        Some(hash) if !hash.is_empty() => hash,
        _ => return false,
    };

    let mut derived = vec![0u8; expected.len()];
    // Had to use `aws-lc-sys` directly here, because `aws-lc-rs` doesn't expose
    // scrypt hashing functions
    //
    // SAFETY: `EVP_PBE_scrypt` reads `plain.len()` bytes from `plain` and `salt.len()` bytes
    // from `salt`, and writes exactly `derived.len()` bytes to `derived`. Each pointer comes from
    // a live slice paired with that slice's own length, and all three outlive the call. `N` is
    // `1 << n_log` with `n_log` checked to be in 1..=32 above, so the shift cannot overflow `u64`.
    // `ret` is `1` on success.
    #[expect(
        unsafe_code,
        reason = "`aws-lc-rs` does not expose scrypt, and no safe scrypt crate is in Cargo.lock, so this calls `aws-lc-sys` directly"
    )]
    let ret = unsafe {
        aws_lc_sys::EVP_PBE_scrypt(
            plain.as_ptr().cast(),
            plain.len(),
            salt.as_ptr(),
            salt.len(),
            1u64 << n_log,
            r,
            p,
            SCRYPT_MAX_MEM,
            derived.as_mut_ptr(),
            derived.len(),
        )
    };
    if ret != 1 {
        return false;
    }

    aws_lc_rs::constant_time::verify_slices_are_equal(&derived, &expected).is_ok()
}

/// Parse a scrypt params segment of the form `ln=<N_log>,r=<r>,p=<p>`.
#[cfg(not(feature = "fips"))]
#[inline]
fn parse_scrypt_params(params: &str) -> Option<(u64, u64, u64)> {
    let mut n_log = None;
    let mut r = None;
    let mut p = None;
    for pair in params.split(',') {
        let (key, value) = pair.split_once('=')?;
        match key {
            "ln" => n_log = Some(value.parse::<u64>().ok()?),
            "r" => r = Some(value.parse::<u64>().ok()?),
            "p" => p = Some(value.parse::<u64>().ok()?),
            _ => return None,
        }
    }
    Some((n_log?, r?, p?))
}

/// STUB: Intentional FIPS stub for scrypt verification that always denies it (scrypt isn't FIPS-compliant).
/// The full implementation is the `#[cfg(not(feature = "fips"))]` variant above.
#[cfg(feature = "fips")]
#[inline]
const fn verify_scrypt(_plain: &str, _hash: &str) -> bool {
    false
}

/// Verify a password against a bcrypt hash string.
#[cfg(not(feature = "fips"))]
#[inline]
fn verify_bcrypt(plain: &str, hash: &str) -> bool {
    bcrypt::verify(plain, hash).unwrap_or(false)
}

/// STUB: Intentional FIPS stub for bcrypt verification that always denies it (bcrypt isn't FIPS-compliant).
/// The full implementation is the `#[cfg(not(feature = "fips"))]` variant above.
#[cfg(feature = "fips")]
#[inline]
const fn verify_bcrypt(_plain: &str, _hash: &str) -> bool {
    false
}

/// Decode a base64 value accepting both padded and unpadded encodings.
#[inline]
fn decode_b64_ignore_padding(input: &str) -> Option<Vec<u8>> {
    STANDARD_NO_PAD.decode(input.trim_end_matches('=')).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(not(feature = "fips"))]
    use base64::engine::general_purpose::STANDARD;
    use base64::engine::general_purpose::STANDARD_NO_PAD as B64;

    const PASSWORD: &str = "test";

    #[cfg(not(feature = "fips"))]
    const ARGON2ID_HASH_1: &str = "$argon2id$v=19$m=19456,t=2,p=1$\
        p4ZwOkPffNeVtgmOBgr/ZA$bPiMPdlq3NoWLe0ogU4XBTc/PjXAHAEDuYXSka2xKtU";
    #[cfg(not(feature = "fips"))]
    const ARGON2ID_HASH_2: &str = "$argon2id$v=19$m=19456,t=2,p=1$\
        ZiPoEVmYo3b2r6Y2oZ8+JA$23gV15+t9eGAkldj1mkCEJXmwkxR9uoq65B4bG29I34";
    #[cfg(not(feature = "fips"))]
    const SCRYPT_HASH: &str = "$scrypt$ln=14,r=8,p=1$\
        M1J2e6IxMyKOibSPlT0NKw==$K2jSRWWk89vtjk0207snEFx7Opbfi08uhqg8AZWIObw=";
    const PBKDF2_SHA256_HASH: &str = "$pbkdf2-sha256$600000$\
        q/OlsSBToMqk35bOAlik5w==$2hVHUFyEgG0urpqr2/JjQaMbLvlFUncpwoqRx0j1Kbk=";
    #[cfg(not(feature = "fips"))]
    const BCRYPT_HASH: &str = "$2a$10$\
        pB25l7z4Jx53TWwB7kzCeeKsGmNJ/ewTst8GdmBISV02ZnKZKiMBW";

    /// Re-encode the salt and hash segments (indices 4 and 5) with base64
    /// padding.
    #[cfg(not(feature = "fips"))]
    #[inline]
    fn with_padded_segments(hash: &str) -> String {
        let segments: Vec<&str> = hash.split('$').collect();
        let mut normalized = String::with_capacity(hash.len() + 4);
        for (index, segment) in segments.iter().enumerate() {
            if index > 0 {
                normalized.push('$');
            }
            if index == 4 || index == 5 {
                normalized.push_str(&STANDARD.encode(B64.decode(segment).unwrap()));
            } else {
                normalized.push_str(segment);
            }
        }
        normalized
    }

    /// Strip base64 padding from the salt and hash segments (indices 4 and 5).
    #[inline]
    fn with_unpadded_segments(hash: &str) -> String {
        let segments: Vec<&str> = hash.split('$').collect();
        let mut normalized = String::with_capacity(hash.len());
        for (index, segment) in segments.iter().enumerate() {
            if index > 0 {
                normalized.push('$');
            }
            if index == 4 || index == 5 {
                normalized.push_str(segment.trim_end_matches('='));
            } else {
                normalized.push_str(segment);
            }
        }
        normalized
    }

    #[inline]
    fn verify(plain: &str, hash: &str) -> bool {
        verify_password(plain, hash)
    }

    #[cfg(not(feature = "fips"))]
    #[test]
    fn verifies_argon2id() {
        assert!(verify(PASSWORD, ARGON2ID_HASH_1));
        assert!(verify(PASSWORD, ARGON2ID_HASH_2));
        assert!(!verify("wrong", ARGON2ID_HASH_1));
    }

    #[cfg(not(feature = "fips"))]
    #[test]
    fn verifies_argon2id_with_padded_base64() {
        let padded = with_padded_segments(ARGON2ID_HASH_1);
        assert!(padded.split('$').nth(4).unwrap().ends_with("=="));
        assert!(verify(PASSWORD, &padded));
    }

    #[cfg(not(feature = "fips"))]
    #[test]
    fn verifies_scrypt() {
        assert!(verify(PASSWORD, SCRYPT_HASH));
        assert!(!verify("wrong", SCRYPT_HASH));
    }

    #[cfg(not(feature = "fips"))]
    #[test]
    fn verifies_scrypt_with_unpadded_base64() {
        let unpadded = with_unpadded_segments(SCRYPT_HASH);
        assert!(!unpadded.split('$').nth(4).unwrap().contains('='));
        assert!(verify(PASSWORD, &unpadded));
    }

    #[cfg(not(feature = "fips"))]
    #[test]
    fn verifies_bcrypt() {
        assert!(verify(PASSWORD, BCRYPT_HASH));
        assert!(!verify("wrong", BCRYPT_HASH));
    }

    #[test]
    fn verifies_pbkdf2_sha256() {
        assert!(verify(PASSWORD, PBKDF2_SHA256_HASH));
        assert!(!verify("wrong", PBKDF2_SHA256_HASH));
    }

    #[test]
    fn verifies_pbkdf2_sha256_with_unpadded_base64() {
        let unpadded = with_unpadded_segments(PBKDF2_SHA256_HASH);
        assert!(!unpadded.split('$').nth(4).unwrap().contains('='));
        assert!(verify(PASSWORD, &unpadded));
    }

    #[test]
    fn verifies_pbkdf2_legacy_phc_params() {
        let legacy = "$pbkdf2-sha256$i=600000,l=32$\
            q/OlsSBToMqk35bOAlik5w==$2hVHUFyEgG0urpqr2/JjQaMbLvlFUncpwoqRx0j1Kbk=";
        assert!(verify(PASSWORD, legacy));

        let no_length = "$pbkdf2-sha256$i=600000$\
            q/OlsSBToMqk35bOAlik5w==$2hVHUFyEgG0urpqr2/JjQaMbLvlFUncpwoqRx0j1Kbk=";
        assert!(verify(PASSWORD, no_length));
    }

    #[test]
    fn verifies_roundtripped_pbkdf2_variants() {
        let salt = b"salt for pbkdf2 roundtrip";
        for (ident, algorithm) in [
            #[cfg(not(feature = "fips"))]
            ("pbkdf2", aws_lc_rs::pbkdf2::PBKDF2_HMAC_SHA1),
            ("pbkdf2-sha256", aws_lc_rs::pbkdf2::PBKDF2_HMAC_SHA256),
            ("pbkdf2-sha384", aws_lc_rs::pbkdf2::PBKDF2_HMAC_SHA384),
            ("pbkdf2-sha512", aws_lc_rs::pbkdf2::PBKDF2_HMAC_SHA512),
        ] {
            let mut derived = [0u8; 32];
            aws_lc_rs::pbkdf2::derive(
                algorithm,
                NonZeroU32::new(1000).unwrap(),
                salt,
                PASSWORD.as_bytes(),
                &mut derived,
            );
            let hash = format!("${ident}$1000${}${}", B64.encode(salt), B64.encode(derived));
            assert!(verify(PASSWORD, &hash), "failed for {ident}");
            assert!(!verify("wrong", &hash), "failed for {ident}");
        }
    }

    /// Encode an Argon2 hash as a PHC string.
    #[cfg(not(feature = "fips"))]
    #[inline]
    fn argon2_phc_string(
        algorithm: argon2::Algorithm,
        version: argon2::Version,
        m_cost: u32,
        t_cost: u32,
        p_cost: u32,
        salt: &[u8],
        hash: &[u8],
    ) -> String {
        let ident = match algorithm {
            argon2::Algorithm::Argon2id => "argon2id",
            argon2::Algorithm::Argon2i => "argon2i",
            argon2::Algorithm::Argon2d => "argon2d",
        };
        let version = match version {
            argon2::Version::V0x10 => 16,
            argon2::Version::V0x13 => 19,
        };
        format!(
            "${ident}$v={version}$m={m_cost},t={t_cost},p={p_cost}${}${}",
            B64.encode(salt),
            B64.encode(hash)
        )
    }

    #[cfg(not(feature = "fips"))]
    #[test]
    fn verifies_roundtripped_argon2_variants() {
        let salt = b"argon2 roundtrip salt";
        let version = argon2::Version::default();
        for (algorithm, ident) in [
            (argon2::Algorithm::Argon2id, "argon2id"),
            (argon2::Algorithm::Argon2i, "argon2i"),
            (argon2::Algorithm::Argon2d, "argon2d"),
        ] {
            let argon2 = argon2::Argon2::new(
                algorithm,
                version,
                argon2::Params::new(19_456, 2, 1, Some(64)).unwrap(),
            );
            let mut derived = vec![0u8; 64];
            argon2
                .hash_password_into(PASSWORD.as_bytes(), salt, &mut derived)
                .unwrap();
            let hash = argon2_phc_string(algorithm, version, 19_456, 2, 1, salt, &derived);
            assert!(verify(PASSWORD, &hash), "failed for {ident}");
            assert!(!verify("wrong", &hash), "failed for {ident}");
        }
    }

    #[cfg(not(feature = "fips"))]
    #[test]
    fn verifies_roundtripped_argon2_v16() {
        let salt = b"argon2 v16 roundtrip";
        let algorithm = argon2::Algorithm::Argon2id;
        let version = argon2::Version::V0x10;
        let argon2 = argon2::Argon2::new(
            algorithm,
            version,
            argon2::Params::new(19_456, 2, 1, Some(64)).unwrap(),
        );
        let mut derived = vec![0u8; 64];
        argon2
            .hash_password_into(PASSWORD.as_bytes(), salt, &mut derived)
            .unwrap();
        let hash = argon2_phc_string(algorithm, version, 19_456, 2, 1, salt, &derived);
        assert!(verify(PASSWORD, &hash));
        assert!(!verify("wrong", &hash));
    }

    #[test]
    fn rejects_argon2_hashes_with_invalid_parameters() {
        let salt_b64 = STANDARD_NO_PAD.encode(b"0123456789abcdef");
        let short_salt_b64 = STANDARD_NO_PAD.encode(b"short");
        let hash_b64 = STANDARD_NO_PAD.encode([0u8; 32]);
        for hash in [
            format!("$argon2id$v=19$m=19456,t=2,p=1${short_salt_b64}${hash_b64}"),
            format!("$argon2id$v=19$m=19456,t=0,p=1${salt_b64}${hash_b64}"),
            format!("$argon2id$v=19$m=19456,t=2,p=0${salt_b64}${hash_b64}"),
            format!("$argon2id$v=19$m=4,t=2,p=1${salt_b64}${hash_b64}"),
            format!("$argon2id$v=18$m=19456,t=2,p=1${salt_b64}${hash_b64}"),
        ] {
            assert!(!verify("password", &hash), "{hash}");
        }
    }

    #[test]
    fn rejects_malformed_hashes() {
        let cases = [
            "plaintext",                                                            // not hashed
            "$argon2id$v=19$m=19456,t=2,p=1",                                       // missing field
            "$argon2id$v=19$m=19456,t=2,p=1$abc",                                   // missing field
            "$argon2x$v=19$m=19456,t=2,p=1$abc$def",                                // wrong variant
            "$argon2id$v=18$m=19456,t=2,p=1$c2FsdA$aGFzaA==",                       // wrong version
            "$argon2id$v=19$m=19456,t=2$c2FsdA$aGFzaA==",                           // missing field
            "$argon2id$v=19$m=19456,t=2,p=1$x$aGFzaA==",                            // invalid hash
            "$argon2id$v=19$m=99999999999,t=2,p=1$c2FsdA$aGFzaA==", // extreme parameters!
            "$argon2id$v=19$m=8388608,t=99999999,p=1$c2FsdA$aGFzaA==", // extreme parameters!
            "$argon2id$v=19$m=8388608,t=2,p=999$c2FsdA$aGFzaA==",   // extreme parameters!
            "$pbkdf2-sha256$600000$!!!$!!!",                        // "!!!"
            "$pbkdf2-sha256$0$c2FsdA$2hVHUFyEgG0urpqr2/JjQaMbLvlFUncpwoqRx0j1Kbk=", // 0 iters
            "$pbkdf2-sha256$99999999999$c2FsdA$2hVHUFyEgG0urpqr2/JjQaMbLvlFUncpwoqRx0j1Kbk=", // extreme parameters!
            "$pbkdf2-sha256$x=1$c2FsdA$2hVHUFyEgG0urpqr2/JjQaMbLvlFUncpwoqRx0j1Kbk=", // malformed parameters
            "$pbkdf2-sha256$i=600000,l=16$\
                q/OlsSBToMqk35bOAlik5w==$2hVHUFyEgG0urpqr2/JjQaMbLvlFUncpwoqRx0j1Kbk=",
            "$pbkdf2-sha256$600000$$2hVHUFyEgG0urpqr2/JjQaMbLvlFUncpwoqRx0j1Kbk=", // "$$"
            "$pbkdf2-sha256$600000$c2FsdA$",                                       // missing field
            "$pbkdf2-md5$600000$c2FsdA$ZGVyaXZlZA==", // broken algorithm (MD5)
            "$scrypt$ln=0,r=8,p=1$M1J2e6IxMyKOibSPlT0NKw==$K2jSRWWk89vtjk0207snEFx7Opbfi08uhqg8AZWIObw=", // ln = 0
            "$scrypt$ln=100,r=8,p=1$M1J2e6IxMyKOibSPlT0NKw==$K2jSRWWk89vtjk0207snEFx7Opbfi08uhqg8AZWIObw=", // wrong ln
            "$scrypt$ln=14,r=0,p=1$M1J2e6IxMyKOibSPlT0NKw==$K2jSRWWk89vtjk0207snEFx7Opbfi08uhqg8AZWIObw=", // r = 0
            "$scrypt$ln=14,r=8,p=0$M1J2e6IxMyKOibSPlT0NKw==$K2jSRWWk89vtjk0207snEFx7Opbfi08uhqg8AZWIObw=", // p = 0
            "$scrypt$ln=14,r=8$M1J2e6IxMyKOibSPlT0NKw==$K2jSRWWk89vtjk0207snEFx7Opbfi08uhqg8AZWIObw=", // missing parameter
            "$scrypt$ln=14,r=8,p=1$$K2jSRWWk89vtjk0207snEFx7Opbfi08uhqg8AZWIObw=", // "$$"
            "$scrypt$ln=14,r=8,p=1$M1J2e6IxMyKOibSPlT0NKw==$",                     // missing field
            "$scrypt$ln=14,r=8,p=1,extra=1$M1J2e6IxMyKOibSPlT0NKw==$K2jSRWWk89vtjk0207snEFx7Opbfi08uhqg8AZWIObw=", // extra parameter
            "$2f$10$pB25l7z4Jx53TWwB7kzCeeKsGmNJ/ewTst8GdmBISV02ZnKZKiMBW", // wrong version
            "$2a$15$pB25l7z4Jx53TWwB7kzCeeKsGmNJ/ewTst8GdmBISV02ZnKZKiMBW", // wrong rounds
            "$2b$10$sdfgkohsdfhjksdfhjkwersfhjkrtsdfghjkm", // bazgraniny... randomly smashed on a keyboard
        ];
        for hash in cases {
            assert!(!verify(PASSWORD, hash), "should reject {hash}");
        }
    }

    #[test]
    fn rejects_unknown_prefixes() {
        assert!(!verify(PASSWORD, ""));
        assert!(!verify(PASSWORD, "$unknown$v=1$m=1$c2FsdA$aGFzaA=="));
        assert!(!verify(PASSWORD, "{SHA}2jmj7l5rSw0yVb/vlWAYkK/YBwk="));
    }

    #[test]
    fn fake_hash_is_verifiable() {
        let fake = crate::stage::FAKE_HASH;
        // The stage relies on this hash to always fail for the probe
        // password without panicking.
        assert!(!verify("test", fake));
    }
}
