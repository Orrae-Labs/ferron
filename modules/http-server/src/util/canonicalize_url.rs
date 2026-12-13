use std::borrow::Cow;
use std::fmt;

use smallvec::SmallVec;

/// Authoritative semantic path for routing, ACLs, cache keys, and scope checks.
#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(
    not(feature = "fuzz"),
    expect(
        unreachable_pub,
        reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
    )
)]
pub struct CanonicalizedPath<'a> {
    /// Authoritative semantic path for routing, ACLs, cache keys, and scope checks.
    ///
    /// For `"*"` input: exactly `"*"`
    /// For `"/"` paths:
    /// - Unreserved characters decoded
    /// - Reserved characters preserved as encoded
    /// - Dot-segments resolved
    /// - Root escape rejected
    /// - Trailing slash preserved
    pub routing: Cow<'a, str>,

    /// Wire-safe serialization for upstream HTTP request line or `:path`.
    ///
    /// For `"*"` input: exactly `"*"`
    /// For `"/"` paths:
    /// - Derived from the same canonical segment structure as `routing`
    /// - Reserved characters remain encoded
    /// - Hex digits uppercased for determinism
    /// - Trailing slash preserved
    ///
    /// Do not parse this value for security decisions.
    pub forwarding: Cow<'a, str>,

    /// Untouched client input for audit logging, HMAC verification, and debugging.
    /// Never use for routing, ACLs, or cache keys.
    pub original: Cow<'a, str>,
}

/// Errors that can occur during path canonicalization.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    not(feature = "fuzz"),
    expect(
        unreachable_pub,
        reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
    )
)]
pub enum CanonicalizationError {
    /// Input does not start with `/` or contains invalid characters.
    MalformedPath,
    /// Malformed percent-encoding such as `%`, `%G`, `%2`, or incomplete triplets.
    MalformedPercent,
    /// Input contains invalid percent-encoded UTF-8 sequences that cannot be processed.
    InvalidUtf8,
    /// Dot-segment resolution would escape above root (e.g., `/../admin`).
    RootEscape,
    /// Input contains a null byte (`\0`) in some form that cannot be handled.
    NullByte,
    /// Excessive nested encoding such as `%25xx` that would create a second decoding layer.
    ExcessiveEncoding,
}

impl fmt::Display for CanonicalizationError {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedPath => write!(f, "malformed request path"),
            Self::MalformedPercent => write!(f, "malformed percent-encoding"),
            Self::InvalidUtf8 => write!(f, "invalid UTF-8 in percent-encoding"),
            Self::RootEscape => write!(f, "path escapes above root"),
            Self::NullByte => write!(f, "null byte in input"),
            Self::ExcessiveEncoding => write!(f, "excessive nested encoding"),
        }
    }
}

impl std::error::Error for CanonicalizationError {}

/// Hex digit value of an ASCII byte, or `None` if the byte is not a hex digit.
#[inline]
const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// True if the byte is an unreserved character per RFC 3986.
#[inline]
const fn is_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

/// Uppercases an ASCII hex digit. Only `a`-`f` need conversion because
/// `0`-`9` and `A`-`F` sort below `a`.
#[inline]
const fn up(h: u8) -> u8 {
    if h >= b'a' {
        h - 32
    } else {
        h
    }
}

/// Pops the last segment from a `/`-joined buffer built by pushing
/// `'/' + segment` per kept segment. An empty buffer means `..` escapes
/// above root.
#[inline]
fn pop_segment(buf: &mut SmallVec<[u8; 128]>) -> Result<(), CanonicalizationError> {
    memchr::memrchr(b'/', buf).map_or(Err(CanonicalizationError::RootEscape), |idx| {
        buf.truncate(idx);
        Ok(())
    })
}

/// Splits `s` at its first `%`: the bytes before it and the bytes after it.
/// `None` if `s` holds no `%`.
#[inline]
fn split_at_percent(s: &[u8]) -> Option<(&[u8], &[u8])> {
    let pos = memchr::memchr(b'%', s)?;
    let (before, from_percent) = s.split_at_checked(pos)?;
    Some((before, from_percent.get(1..)?))
}

/// One validated `%XX` escape.
struct Escape {
    /// The decoded byte.
    value: u8,
    /// First hex digit, as written by the client.
    high: u8,
    /// Second hex digit, as written by the client.
    low: u8,
}

/// Validates and decodes the escape whose `%` was just consumed: `after` is
/// the input that follows the `%`. Returns the escape and the rest of the
/// input after its two hex digits.
///
/// # Errors
///
/// - [`CanonicalizationError::MalformedPercent`] if fewer than two bytes
///   follow or either is not a hex digit.
/// - [`CanonicalizationError::ExcessiveEncoding`] for `%25` followed by two
///   hex digits, which would decode to `%xx` on a second pass.
/// - [`CanonicalizationError::NullByte`] for `%00`.
#[inline]
const fn decode_escape(after: &[u8]) -> Result<(Escape, &[u8]), CanonicalizationError> {
    let [high, low, tail @ ..] = after else {
        return Err(CanonicalizationError::MalformedPercent);
    };
    let (Some(high_val), Some(low_val)) = (hex_val(*high), hex_val(*low)) else {
        return Err(CanonicalizationError::MalformedPercent);
    };
    // Excessive encoding: `%25` followed by two hex digits would
    // decode to `%xx` on a second pass, which is dangerous.
    if *high == b'2'
        && *low == b'5'
        && matches!(tail, [n1, n2, ..] if hex_val(*n1).is_some() && hex_val(*n2).is_some())
    {
        return Err(CanonicalizationError::ExcessiveEncoding);
    }
    // Null byte encoding (`%00`).
    if *high == b'0' && *low == b'0' {
        return Err(CanonicalizationError::NullByte);
    }
    Ok((
        Escape {
            value: (high_val << 4) | low_val,
            high: *high,
            low: *low,
        },
        tail,
    ))
}

/// Canonicalizes a raw HTTP request target path.
///
/// Supports:
/// - Absolute paths beginning with `/`
/// - The special asterisk form `*` used for server-wide OPTIONS requests
///
/// # Errors
///
/// - [`CanonicalizationError::MalformedPath`] if the path is not `*`, does
///   not start with `/`, or contains a control byte or DEL.
/// - [`CanonicalizationError::MalformedPercent`],
///   [`CanonicalizationError::ExcessiveEncoding`] or
///   [`CanonicalizationError::NullByte`] for a bad `%` escape.
/// - [`CanonicalizationError::RootEscape`] if a `..` segment would climb
///   above the root.
/// - [`CanonicalizationError::InvalidUtf8`] if decoding yields invalid UTF-8.
#[cfg_attr(
    not(feature = "fuzz"),
    expect(
        unreachable_pub,
        reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
    )
)]
pub fn canonicalize_path(raw_path: &str) -> Result<CanonicalizedPath<'_>, CanonicalizationError> {
    if raw_path == "*" {
        return Ok(CanonicalizedPath {
            routing: Cow::Borrowed("*"),
            forwarding: Cow::Borrowed("*"),
            original: Cow::Borrowed(raw_path),
        });
    }

    let bytes = raw_path.as_bytes();
    if !raw_path.starts_with('/') {
        return Err(CanonicalizationError::MalformedPath);
    }

    // First scan: reject control bytes and detect whether the resolving
    // paths are needed at all. Static file traffic is dominated by clean
    // ASCII paths, so this one pass decides between a memcpy fast path
    // and the resolving/decoding paths below. Control rejection comes
    // first so it beats any percent-encoding error later in the path.
    // `needs_resolve` is a conservative proxy: `//` means empty segments,
    // `/.` means a possible `.`/`..` segment (also matches dotfiles such as
    // `/.well-known`, which the resolving path still handles correctly).
    let mut has_percent = false;
    let mut needs_resolve = false;
    let mut prev = 0u8;
    for &b in bytes {
        if b < 0x20 || b == 0x7F {
            return Err(CanonicalizationError::MalformedPath);
        }
        if b == b'%' {
            has_percent = true;
        } else if prev == b'/' && (b == b'/' || b == b'.') {
            needs_resolve = true;
        }
        prev = b;
    }

    if has_percent {
        validate_escapes(bytes)?;
        return decode_and_resolve(raw_path);
    }

    // Fast path: no encoding, no dot-segments, no duplicate slashes.
    // Both outputs equal the input, so just copy it.
    if !needs_resolve {
        return Ok(CanonicalizedPath {
            routing: Cow::Borrowed(raw_path),
            forwarding: Cow::Borrowed(raw_path),
            original: Cow::Borrowed(raw_path),
        });
    }

    resolve_unencoded(raw_path)
}

/// Medium path: no percent-encoding, only dot-segment / duplicate slash
/// resolution. Routing and forwarding stay identical, so build once and
/// clone. No per-segment allocations: segments are appended straight into
/// the output buffer, `..` pops via `memrchr`.
///
/// # Errors
///
/// [`CanonicalizationError::RootEscape`] if a `..` segment would climb
/// above the root.
fn resolve_unencoded(raw_path: &str) -> Result<CanonicalizedPath<'_>, CanonicalizationError> {
    let mut routing: SmallVec<[u8; 128]> = SmallVec::with_capacity(raw_path.len());
    for seg in raw_path.split('/').skip(1) {
        match seg {
            "" | "." => {}
            ".." => pop_segment(&mut routing)?,
            _ => {
                routing.push(b'/');
                routing.extend_from_slice(seg.as_bytes());
            }
        }
    }
    let trailing_slash = raw_path.ends_with('/') && raw_path != "/";
    if routing.is_empty() || trailing_slash {
        routing.push(b'/');
    }
    let routing =
        String::from_utf8(routing.into_vec()).map_err(|_| CanonicalizationError::InvalidUtf8)?;
    let forwarding = routing.clone();
    Ok(CanonicalizedPath {
        routing: Cow::Owned(routing),
        forwarding: Cow::Owned(forwarding),
        original: Cow::Borrowed(raw_path),
    })
}

/// Validates every `%` escape in the whole path. Runs over the whole path
/// first (rather than per segment) without changing behavior: `/` is never
/// a hex digit, so triplets and `%25xx` patterns cannot span segments.
/// Validating up front preserves the original error precedence
/// (malformed/double encoding beats `RootEscape`).
///
/// # Errors
///
/// The errors of [`decode_escape`] for the first bad escape.
fn validate_escapes(bytes: &[u8]) -> Result<(), CanonicalizationError> {
    let mut rest = bytes;
    while let Some((_, after)) = split_at_percent(rest) {
        let (_, tail) = decode_escape(after)?;
        rest = tail;
    }
    Ok(())
}

/// Slow path: percent-encoding present and already validated by
/// [`validate_escapes`]. Decoding and dot-segment resolution happen in a
/// single pass over each segment, decoding directly into the two output
/// buffers (no per-segment `String` allocations, no separate decode/resolve
/// passes, no double dot resolution). The checks in the decode loop
/// re-verify defensively.
/// The routing and forwarding views resolve independently: an encoded
/// dot such as `%2E` is a dot-segment for routing but opaque data for
/// forwarding.
///
/// # Errors
///
/// The errors of [`decode_escape`], [`CanonicalizationError::RootEscape`]
/// if a `..` segment would climb above the root, and
/// [`CanonicalizationError::InvalidUtf8`] if decoding yields invalid UTF-8.
fn decode_and_resolve(raw_path: &str) -> Result<CanonicalizedPath<'_>, CanonicalizationError> {
    let mut routing: SmallVec<[u8; 128]> = SmallVec::with_capacity(raw_path.len());
    let mut forwarding: SmallVec<[u8; 128]> = SmallVec::with_capacity(raw_path.len());
    for seg in raw_path.split('/').skip(1) {
        let sb = seg.as_bytes();
        if !sb.contains(&b'%') {
            match seg {
                "" | "." => {}
                ".." => {
                    pop_segment(&mut routing)?;
                    pop_segment(&mut forwarding)?;
                }
                _ => {
                    routing.push(b'/');
                    routing.extend_from_slice(sb);
                    forwarding.push(b'/');
                    forwarding.extend_from_slice(sb);
                }
            }
            continue;
        }
        decode_segment(sb, &mut routing, &mut forwarding)?;
    }

    // Track trailing slash: present if path ends with `/` and is not just `"/"`.
    let trailing_slash = raw_path.ends_with('/') && raw_path != "/";
    if routing.is_empty() || trailing_slash {
        routing.push(b'/');
    }
    if forwarding.is_empty() || trailing_slash {
        forwarding.push(b'/');
    }

    Ok(CanonicalizedPath {
        routing: Cow::Owned(
            String::from_utf8(routing.into_vec())
                .map_err(|_| CanonicalizationError::InvalidUtf8)?,
        ),
        forwarding: Cow::Owned(
            String::from_utf8(forwarding.into_vec())
                .map_err(|_| CanonicalizationError::InvalidUtf8)?,
        ),
        original: Cow::Borrowed(raw_path),
    })
}

/// Appends one segment that holds at least one `%` escape to both views.
///
/// The segment is tentatively appended as `'/' + decoded` to both buffers,
/// then each view's dot rule is applied by truncating back to the mark when
/// the decoded segment is `.`/`..`.
///
/// # Errors
///
/// The errors of [`decode_escape`], and [`CanonicalizationError::RootEscape`]
/// if the decoded segment is `..` at the root.
fn decode_segment(
    sb: &[u8],
    routing: &mut SmallVec<[u8; 128]>,
    forwarding: &mut SmallVec<[u8; 128]>,
) -> Result<(), CanonicalizationError> {
    let r_mark = routing.len();
    routing.push(b'/');
    forwarding.push(b'/');
    // Raw runs (bytes with no `%`) are copied whole, so multi-byte UTF-8 is
    // never split.
    let mut rest = sb;
    while let Some((run, after)) = split_at_percent(rest) {
        routing.extend_from_slice(run);
        forwarding.extend_from_slice(run);
        let (escape, tail) = decode_escape(after)?;
        let value = escape.value;
        let slash = value == b'/' || value == b'\\'; // Also, "\" for Windows
        let u1 = up(escape.high);
        let u2 = up(escape.low);
        if is_unreserved(value) || slash {
            // Decode unreserved characters for routing; forwarding
            // keeps the encoding but uppercased.
            //
            // Also, decode slashes to avoid routing bypasses
            if !(slash && (routing.last() == Some(&b'/') || routing.last() == Some(&b'\\'))) {
                // Avoid duplicate slashes in routing (e.g., `/` or `\\`).
                routing.push(value);
            }
        } else {
            // Reserved characters stay encoded in both views.
            routing.push(b'%');
            routing.push(u1);
            routing.push(u2);
        }
        forwarding.push(b'%');
        forwarding.push(u1);
        forwarding.push(u2);
        rest = tail;
    }
    routing.extend_from_slice(rest);
    forwarding.extend_from_slice(rest);

    // Per-view dot rules on the just-decoded segment. The forwarding
    // view of an encoded segment always contains `%`, so it can never
    // be `.`/`..`/empty and is kept as appended.
    // `r_mark + 1` skips the `'/'` just pushed (ASCII boundary).
    match routing.get(r_mark + 1..) {
        Some(b".") => routing.truncate(r_mark),
        Some(b"..") => {
            routing.truncate(r_mark);
            pop_segment(routing)?;
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_asterisk_form() {
        let result = canonicalize_path("*").unwrap();
        assert_eq!(result.routing, "*");
        assert_eq!(result.forwarding, "*");
        assert_eq!(result.original, "*");
    }

    #[test]
    fn test_double_asterisk_rejected() {
        assert!(matches!(
            canonicalize_path("**"),
            Err(CanonicalizationError::MalformedPath)
        ));
    }

    #[test]
    fn test_asterisk_with_space_rejected() {
        assert!(matches!(
            canonicalize_path("* "),
            Err(CanonicalizationError::MalformedPath)
        ));
        assert!(matches!(
            canonicalize_path(" *"),
            Err(CanonicalizationError::MalformedPath)
        ));
    }

    #[test]
    fn test_root_path() {
        let result = canonicalize_path("/").unwrap();
        assert_eq!(result.routing, "/");
        assert_eq!(result.forwarding, "/");
        assert_eq!(result.original, "/");
    }

    #[test]
    fn test_simple_path() {
        let result = canonicalize_path("/api/v2").unwrap();
        assert_eq!(result.routing, "/api/v2");
        assert_eq!(result.forwarding, "/api/v2");
        assert_eq!(result.original, "/api/v2");
    }

    #[test]
    fn test_trailing_slash_preserved() {
        let result = canonicalize_path("/users/").unwrap();
        assert_eq!(result.routing, "/users/");
        assert_eq!(result.forwarding, "/users/");
        assert_eq!(result.original, "/users/");
    }

    #[test]
    fn test_percent_encoded_reserved() {
        let result = canonicalize_path("/api%2Fv2").unwrap();
        assert_eq!(result.routing, "/api/v2");
        assert_eq!(result.forwarding, "/api%2Fv2");
    }

    #[test]
    fn test_percent_encoded_unreserved_decoded() {
        let result = canonicalize_path("/%41pi").unwrap();
        assert_eq!(result.routing, "/Api");
        assert_eq!(result.forwarding, "/%41pi");
    }

    #[test]
    fn test_hex_uppercased() {
        let result = canonicalize_path("/%2f").unwrap();
        assert_eq!(result.routing, "/");
        assert_eq!(result.forwarding, "/%2F");
    }

    #[test]
    fn test_malformed_percent_incomplete() {
        assert!(matches!(
            canonicalize_path("/%2"),
            Err(CanonicalizationError::MalformedPercent)
        ));
    }

    #[test]
    fn test_malformed_percent_no_hex() {
        assert!(matches!(
            canonicalize_path("/%GH"),
            Err(CanonicalizationError::MalformedPercent)
        ));
    }

    #[test]
    fn test_null_byte_rejected() {
        assert!(matches!(
            canonicalize_path("/path\u{0000}to"),
            Err(CanonicalizationError::MalformedPath)
        ));
    }

    #[test]
    fn test_control_char_rejected() {
        assert!(matches!(
            canonicalize_path("/path\u{0001}to"),
            Err(CanonicalizationError::MalformedPath)
        ));
    }

    #[test]
    fn test_del_rejected() {
        assert!(matches!(
            canonicalize_path("/path\u{007F}to"),
            Err(CanonicalizationError::MalformedPath)
        ));
    }

    #[test]
    fn test_relative_path_rejected() {
        assert!(matches!(
            canonicalize_path("relative/path"),
            Err(CanonicalizationError::MalformedPath)
        ));
    }

    #[test]
    fn test_path_with_query_still_processed() {
        let result = canonicalize_path("/path?query=1").unwrap();
        assert_eq!(result.routing, "/path?query=1");
        assert_eq!(result.original, "/path?query=1");
    }

    #[test]
    fn test_original_preserved() {
        let result = canonicalize_path("/a/../b/").unwrap();
        assert_eq!(result.routing, "/b/");
        assert_eq!(result.forwarding, "/b/");
        assert_eq!(result.original, "/a/../b/");
    }

    #[test]
    fn test_trailing_slash_with_dot_segments() {
        let result = canonicalize_path("/a/b/../c/").unwrap();
        assert_eq!(result.routing, "/a/c/");
        assert_eq!(result.forwarding, "/a/c/");
    }

    #[test]
    fn test_utf8() {
        let result = canonicalize_path("/wziąść").unwrap();
        assert_eq!(result.routing, "/wziąść");
        assert_eq!(result.forwarding, "/wziąść");
        assert_eq!(result.original, "/wziąść");
    }

    #[test]
    fn test_utf8_encoded() {
        // wzi%C4%85%C5%9B%C4%87 -> wziąść
        let result = canonicalize_path("/wzi%C4%85%C5%9B%C4%87").unwrap();
        assert_eq!(result.routing, "/wzi%C4%85%C5%9B%C4%87");
        assert_eq!(result.forwarding, "/wzi%C4%85%C5%9B%C4%87");
        assert_eq!(result.original, "/wzi%C4%85%C5%9B%C4%87");
    }
}
