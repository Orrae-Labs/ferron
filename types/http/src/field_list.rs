//! The list rule shared by many HTTP fields (RFC 9110 section 5.6.1).
//!
//! `#element` means elements separated by commas, with optional whitespace
//! (`OWS`, section 5.6.3) around them. Recipients must accept and ignore
//! empty elements (section 5.6.1.2).
//!
//! This module splits lists whose elements cannot contain a quoted string,
//! such as `Connection` (`#connection-option`, a token) and `Vary`
//! (`#( "*" / field-name )`). In those, a comma always separates elements
//! and a `"` is just an invalid byte in its own element: treating it as the
//! start of a quoted string would let one malformed element hide every
//! element after it. Fields whose elements can hold quoted strings need
//! their own grammar, such as [`crate::cache_control`] and
//! [`crate::entity_tag`].
//!
//! Values are read as bytes, so `obs-text` in one element does not make the
//! other elements of the line unreadable.

/// The tokens of every line in `values`, in order.
///
/// A field sent as several lines means the same as one line that joins
/// them with commas (RFC 9110 section 5.3). Each element is trimmed of
/// `OWS`; empty elements and elements that are not a `token` are dropped,
/// so every item returned is a token.
pub fn token_list_of_lines<'a>(
    values: impl IntoIterator<Item = &'a http::HeaderValue>,
) -> Vec<&'a [u8]> {
    values
        .into_iter()
        .flat_map(|value| token_list(value.as_bytes()))
        .collect()
}

/// Every non-empty element of every line, trimmed of `OWS`, including
/// elements that are not tokens.
///
/// [`token_list_of_lines`] drops those elements. A caller that must not
/// ignore an element it cannot understand, such as `Vary`, uses this and
/// decides what an invalid element means.
pub fn elements_of_lines<'a>(
    values: impl IntoIterator<Item = &'a http::HeaderValue>,
) -> Vec<&'a [u8]> {
    values
        .into_iter()
        .flat_map(|value| {
            value
                .as_bytes()
                .split(|&byte| byte == b',')
                .map(trim_ows)
                .filter(|element| !element.is_empty())
        })
        .collect()
}

/// The tokens of one line, split on every comma and trimmed of `OWS`.
fn token_list(value: &[u8]) -> Vec<&[u8]> {
    value
        .split(|&byte| byte == b',')
        .map(trim_ows)
        .filter(|element| is_token(element))
        .collect()
}

/// `value` without leading and trailing `OWS` (SP and HTAB, RFC 9110
/// section 5.6.3).
#[must_use]
pub(crate) const fn trim_ows(value: &[u8]) -> &[u8] {
    let mut value = value;
    while let [b' ' | b'\t', rest @ ..] = value {
        value = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = value {
        value = rest;
    }
    value
}

/// Whether `value` is a `token` (`1*tchar`, RFC 9110 section 5.6.2).
fn is_token(value: &[u8]) -> bool {
    !value.is_empty() && value.iter().copied().all(is_tchar)
}

/// `tchar` (RFC 9110 section 5.6.2).
#[must_use]
pub(crate) const fn is_tchar(byte: u8) -> bool {
    matches!(
        byte,
        b'!' | b'#'
            | b'$'
            | b'%'
            | b'&'
            | b'\''
            | b'*'
            | b'+'
            | b'-'
            | b'.'
            | b'^'
            | b'_'
            | b'`'
            | b'|'
            | b'~'
    ) || byte.is_ascii_alphanumeric()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elements_are_split_on_commas_and_trimmed() {
        assert_eq!(token_list(b" a ,\tb,c\t"), [&b"a"[..], b"b", b"c"]);
    }

    #[test]
    fn empty_elements_are_dropped() {
        assert_eq!(token_list(b",, a , ,b,"), [&b"a"[..], b"b"]);
        assert_eq!(token_list(b""), Vec::<&[u8]>::new());
        assert_eq!(token_list(b" , \t, "), Vec::<&[u8]>::new());
    }

    #[test]
    fn a_quote_does_not_hide_later_elements() {
        // `"b` and `d"` are not tokens and are dropped; `c` is still read.
        assert_eq!(token_list(br#"a, "b, c, d""#), [&b"a"[..], b"c"]);
        assert_eq!(token_list(br#"x"y, z"#), [&b"z"[..]]);
    }

    #[test]
    fn obs_text_does_not_hide_other_elements() {
        assert_eq!(token_list(b"caf\xe9, b"), [&b"b"[..]]);
    }

    #[test]
    fn elements_that_are_not_tokens_are_dropped() {
        assert_eq!(
            token_list(b"Accept-Encoding, a b, a/b, a=b, x!#$%&'*+-.^_`|~9"),
            [&b"Accept-Encoding"[..], b"x!#$%&'*+-.^_`|~9"]
        );
    }

    #[test]
    fn every_line_is_read() {
        let mut headers = http::HeaderMap::new();
        headers.append(http::header::VARY, "a, b".parse().unwrap());
        headers.append(http::header::VARY, "c".parse().unwrap());
        assert_eq!(
            token_list_of_lines(headers.get_all(http::header::VARY)),
            [&b"a"[..], b"b", b"c"]
        );
    }

    #[test]
    fn elements_of_lines_keeps_values_that_are_not_tokens() {
        let mut headers = http::HeaderMap::new();
        headers.append(
            http::header::VARY,
            http::HeaderValue::from_bytes(b"Accept-Encoding, a b, *").unwrap(),
        );
        assert_eq!(
            elements_of_lines(headers.get_all(http::header::VARY)),
            [&b"Accept-Encoding"[..], b"a b", b"*"]
        );
    }

    #[test]
    fn tokens_are_tchar_only() {
        assert!(is_token(b"Accept-Encoding"));
        assert!(is_token(b"x!#$%&'*+-.^_`|~9"));
        for invalid in [
            &b""[..],
            b"a b",
            b"a,b",
            b"\"a\"",
            b"a/b",
            b"caf\xe9",
            b"a=b",
        ] {
            assert!(!is_token(invalid), "{invalid:?}");
        }
    }

    #[test]
    fn ows_is_space_and_tab_only() {
        assert_eq!(trim_ows(b" \tx \t"), b"x");
        assert_eq!(trim_ows(b"\x0bx\x0c"), b"\x0bx\x0c");
        assert_eq!(trim_ows(b"  "), b"");
    }
}
