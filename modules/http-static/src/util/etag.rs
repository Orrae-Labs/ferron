//! `ETag` construction, parsing, and validation utilities.

use std::time::SystemTime;

use ferron_http::entity_tag::{EntityTagCondition, InvalidEntityTagList};
use http::header::{self, HeaderValue};

use crate::util::compression::COMP_SUFFIXES;

/// Build a header map with `ETag` and Vary headers.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn build_etag_header_map(
    etag: Option<&str>,
    vary: Option<HeaderValue>,
    content_type: Option<&str>,
    cache_control: Option<&str>,
) -> http::HeaderMap {
    let mut header_map = http::HeaderMap::new();
    if let Some(etag) =
        etag.and_then(|e| HeaderValue::from_str(&construct_etag(e, None, true)).ok())
    {
        header_map.insert(header::ETAG, etag);
    }
    if let Some(v) = vary {
        header_map.insert(header::VARY, v);
    }
    if let Some(content_type) = content_type.and_then(|ct| HeaderValue::from_str(ct).ok()) {
        header_map.insert(header::CONTENT_TYPE, content_type);
    }
    if let Some(cache_control) = cache_control.and_then(|cc| HeaderValue::from_str(cc).ok()) {
        header_map.insert(header::CACHE_CONTROL, cache_control);
    }
    header_map
}

/// Build a header map with Last-Modified and Vary headers.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn build_last_modified_header_map(
    last_modified: Option<&SystemTime>,
    vary: Option<HeaderValue>,
    content_type: Option<&str>,
    cache_control: Option<&str>,
) -> http::HeaderMap {
    let mut header_map = http::HeaderMap::new();
    // An HTTP date is always a valid header value, so `ok()` drops nothing.
    if let Some(mdate) =
        last_modified.and_then(|mdate| HeaderValue::from_str(&httpdate::fmt_http_date(*mdate)).ok())
    {
        header_map.insert(header::LAST_MODIFIED, mdate);
    }
    if let Some(v) = vary {
        header_map.insert(header::VARY, v);
    }
    if let Some(content_type) = content_type.and_then(|ct| HeaderValue::from_str(ct).ok()) {
        header_map.insert(header::CONTENT_TYPE, content_type);
    }
    if let Some(cache_control) = cache_control.and_then(|cc| HeaderValue::from_str(cc).ok()) {
        header_map.insert(header::CACHE_CONTROL, cache_control);
    }
    header_map
}

/// Split an `ETag` request header into individual `ETags`.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn split_etag_request(etag: &str) -> Vec<String> {
    let mut is_quote = false;
    let mut result = Vec::new();
    let mut current = String::new();
    let mut chars = etag.chars();

    while let Some(c) = chars.next() {
        if c == '"' {
            is_quote = !is_quote;
        } else if c == ',' && !is_quote {
            let trimmed = current.trim().to_owned();
            if !trimmed.is_empty() {
                result.push(trimmed);
            }
            current.clear();
        } else if c == '\\' && is_quote {
            if let Some(next) = chars.next() {
                current.push(next);
            }
        } else {
            current.push(c);
        }
    }
    let trimmed = current.trim().to_owned();
    if !trimmed.is_empty() {
        result.push(trimmed);
    }
    result
}

/// Extract `ETag` inner value, optionally handling weak `ETags`.
///
/// Returns `(etag_value, compression_suffix, is_weak)`.
fn extract_etag_inner(input: &str, weak: bool) -> Option<(String, Option<String>, bool)> {
    let (is_weak, trimmed_raw) = if weak {
        input
            .strip_prefix("W/")
            .map_or((false, input), |s| (true, s))
    } else {
        (false, input)
    };

    let trimmed = trimmed_raw.trim_matches('"').trim();
    if trimmed.is_empty() {
        return None;
    }

    // Detect compression suffix at the end (e.g. "abc-precompress-br" -> base="abc", suffix="br")
    for &sfx in COMP_SUFFIXES {
        let combined = format!("-{sfx}");
        if trimmed.ends_with(&combined) {
            let mut base = trimmed[..trimmed.len() - combined.len()].to_string();
            // Remove optional "-precompress" marker if present
            if base.ends_with("-precompress") {
                base.truncate(base.len() - "-precompress".len());
            }
            // Trim any leftover '-'
            if base.ends_with('-') {
                base.pop();
            }
            return Some((base, Some(sfx.to_string()), is_weak));
        }
    }

    // No compression suffix found, return full trimmed value as ETag
    Some((trimmed.to_string(), None, is_weak))
}

/// Construct an `ETag` string.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn construct_etag(etag: &str, suffix: Option<&str>, weak: bool) -> String {
    let inner = suffix.map_or_else(|| etag.to_string(), |s| format!("{etag}-{s}"));
    if weak {
        format!("W/\"{inner}\"")
    } else {
        format!("\"{inner}\"")
    }
}

/// Check if an `If-None-Match` header value matches an `ETag`.
///
/// Returns the weak `ETag` a 304 response carries, with the compression
/// suffix of the matched tag if it had one, or `None` if nothing matches.
#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn not_modified_etag(header: &str, etag: &str) -> Option<String> {
    if header == "*" {
        return Some(construct_etag(etag, None, true));
    }

    for tag in split_etag_request(header) {
        if let Some((extracted, suffix_opt, _)) = extract_etag_inner(&tag, true) {
            if extracted == etag {
                // RFC 7232 mandates that clients MUST NOT use weak validators
                // for range requests
                //
                // And Ferron's static file serving only emits weak ETags...
                let suffix = suffix_opt.filter(|suffix| COMP_SUFFIXES.contains(&suffix.as_str()));
                return Some(construct_etag(etag, suffix.as_deref(), true));
            }
        }
    }

    None
}

/// Whether the `If-None-Match` field lines name the representation whose
/// opaque tag is `opaque`: a listed entity tag matches by weak comparison
/// (RFC 9110 sections 8.8.3.2 and 13.1.2), and `*` matches any current
/// representation. The lines are parsed as one `#entity-tag` list with
/// [`ferron_http::entity_tag`]; a field that is not a valid list matches
/// nothing.
#[expect(
    clippy::redundant_pub_crate,
    reason = "used by the static file stage, a sibling module; `pub` would trip unreachable_pub"
)]
pub(crate) fn if_none_match_lists<'a>(
    lines: impl IntoIterator<Item = &'a HeaderValue>,
    opaque: &str,
) -> bool {
    match EntityTagCondition::parse_lines(lines) {
        Ok(Some(condition)) => condition.matches_weak(Some(opaque.as_bytes())),
        Ok(None) | Err(InvalidEntityTagList) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(values: &[&'static [u8]]) -> Vec<HeaderValue> {
        values
            .iter()
            .map(|value| HeaderValue::from_bytes(value).unwrap())
            .collect()
    }

    #[test]
    fn if_none_match_lists_uses_weak_comparison_across_lines() {
        let tag = "abc-precompress-dcb-00ff";
        assert!(if_none_match_lists(
            &lines(&[b"W/\"abc-precompress-dcb-00ff\""]),
            tag
        ));
        assert!(if_none_match_lists(
            &lines(&[b"\"abc-precompress-dcb-00ff\""]),
            tag
        ));
        assert!(if_none_match_lists(
            &lines(&[b"\"x\"", b" , W/\"y,z\",  W/\"abc-precompress-dcb-00ff\" ,"]),
            tag
        ));
        assert!(!if_none_match_lists(
            &lines(&[b"W/\"abc-precompress-dcz-00ff\""]),
            tag
        ));
        assert!(!if_none_match_lists(&lines(&[b"W/\"abc\""]), tag));
        assert!(!if_none_match_lists(&lines(&[]), tag));
        assert!(if_none_match_lists(&lines(&[b"*"]), tag));
    }

    #[test]
    fn if_none_match_lists_ignores_an_invalid_field() {
        let tag = "abc";
        // Control: the valid line alone matches.
        assert!(if_none_match_lists(&lines(&[b"W/\"abc\""]), tag));
        for bad in [
            &b"W/\"abc\", *"[..],
            b"W/\"abc\" W/\"def\"",
            b"abc",
            b"W/\"abc",
            b"w/\"abc\"",
            b"W/\"a\\\"bc\"",
        ] {
            assert!(!if_none_match_lists(&lines(&[bad]), tag), "{bad:?}");
            assert!(
                !if_none_match_lists(&lines(&[b"W/\"abc\"", bad]), tag),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn not_modified_etag_keeps_the_matched_compression_suffix() {
        assert_eq!(
            not_modified_etag("W/\"abc-precompress-br\"", "abc").as_deref(),
            Some("W/\"abc-br\"")
        );
        assert_eq!(
            not_modified_etag("\"x\", W/\"abc\"", "abc").as_deref(),
            Some("W/\"abc\"")
        );
        assert_eq!(not_modified_etag("*", "abc").as_deref(), Some("W/\"abc\""));
        assert_eq!(not_modified_etag("W/\"abd\"", "abc"), None);
    }

    #[test]
    fn split_etag_multiple() {
        let tags = split_etag_request("\"abc\", \"def\", \"ghi\"");
        assert_eq!(tags, vec!["abc", "def", "ghi"]);
    }

    #[test]
    fn split_etag_weak() {
        // Note: split_etag_request strips quotes from individual tokens
        let tags = split_etag_request("W/\"abc\", \"def\"");
        assert_eq!(tags, vec!["W/abc", "def"]);
    }

    #[test]
    fn split_etag_with_escaped_quotes() {
        let tags = split_etag_request("\"ab\\\"c\"");
        assert_eq!(tags, vec!["ab\"c"]);
    }

    #[test]
    fn split_etag_empty() {
        let tags = split_etag_request("");
        assert_eq!(tags, [] as [String; 0]);
    }

    #[test]
    fn split_etag_trailing_comma() {
        let tags = split_etag_request("\"abc\",");
        assert_eq!(tags, vec!["abc"]);
    }

    #[test]
    fn extract_etag_strong() {
        let result = extract_etag_inner("\"abc123\"", true);
        assert_eq!(result, Some(("abc123".to_string(), None, false)));
    }

    #[test]
    fn extract_etag_weak() {
        let result = extract_etag_inner("W/\"abc123\"", true);
        assert_eq!(result, Some(("abc123".to_string(), None, true)));
    }

    #[test]
    fn extract_etag_with_compression_suffix() {
        let result = extract_etag_inner("\"abc123-br\"", true);
        assert_eq!(
            result,
            Some(("abc123".to_string(), Some("br".to_string()), false))
        );
    }

    #[test]
    fn extract_etag_with_precompress_and_suffix() {
        let result = extract_etag_inner("\"abc-precompress-br\"", true);
        assert_eq!(
            result,
            Some(("abc".to_string(), Some("br".to_string()), false))
        );
    }

    #[test]
    fn extract_etag_no_weak_prefix() {
        let result = extract_etag_inner("\"abc\"", false);
        assert_eq!(result, Some(("abc".to_string(), None, false)));
    }

    #[test]
    fn roundtrip_split_etag() {
        let original = "\"abc123-deflate\"";
        if let Some((etag, suffix, weak)) = extract_etag_inner(original, true) {
            let reconstructed = construct_etag(&etag, suffix.as_deref(), weak);
            assert_eq!(reconstructed, original);
        } else {
            panic!("extract_etag_inner returned None");
        }
    }

    #[test]
    fn configured_values_that_cannot_be_headers_are_skipped() {
        let map = build_etag_header_map(
            Some("etag"),
            Some(HeaderValue::from_static("Accept-Encoding")),
            Some("text/plain\r\nX-Injected: yes"),
            Some("public\u{1}"),
        );
        assert!(!map.contains_key(header::CONTENT_TYPE));
        assert!(!map.contains_key(header::CACHE_CONTROL));
        assert!(map.contains_key(header::ETAG));
        assert!(map.contains_key(header::VARY));
    }

    #[test]
    fn configured_values_that_are_valid_headers_are_kept() {
        let map = build_etag_header_map(
            Some("etag"),
            None,
            Some("text/plain"),
            Some("public, max-age=60"),
        );
        assert_eq!(map.get(header::CONTENT_TYPE).unwrap(), "text/plain");
        assert_eq!(
            map.get(header::CACHE_CONTROL).unwrap(),
            "public, max-age=60"
        );
    }

    #[test]
    fn last_modified_map_skips_unusable_values() {
        let map = build_last_modified_header_map(
            Some(&SystemTime::UNIX_EPOCH),
            None,
            Some("text/plain\nX-Injected: yes"),
            Some("no-cache\n"),
        );
        assert!(!map.contains_key(header::CONTENT_TYPE));
        assert!(!map.contains_key(header::CACHE_CONTROL));
        assert!(map.contains_key(header::LAST_MODIFIED));
    }
}
