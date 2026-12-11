//! The list rule shared by many HTTP fields (RFC 9110 section 5.6.1):
//! `#element` means elements separated by commas, with optional whitespace
//! (`OWS`, section 5.6.3) around them. Recipients must accept and ignore
//! empty elements (section 5.6.1.2). A comma inside a quoted string
//! (section 5.6.4) does not separate elements.
//!
//! Values are read as bytes, so `obs-text` in one element does not make the
//! other elements of the line unreadable.

/// The non-empty elements of every line in `values`, in order, each trimmed
/// of `OWS`. A field sent as several lines means the same as one line that
/// joins them with commas (RFC 9110 section 5.3).
pub fn elements_of_lines<'a>(
    values: impl IntoIterator<Item = &'a http::HeaderValue>,
) -> Vec<&'a [u8]> {
    values
        .into_iter()
        .flat_map(|value| elements(value.as_bytes()))
        .collect()
}

/// The non-empty elements of one field line, each trimmed of `OWS`.
///
/// Quoted strings are skipped over with their quoted-pairs (`\x`), so a
/// comma or an escaped quote inside one stays in its element. An
/// unterminated quoted string runs to the end of the line.
pub fn elements(value: &[u8]) -> Vec<&[u8]> {
    let mut elements = Vec::new();
    let mut start = 0;
    let mut in_quotes = false;
    let mut index = 0;
    while index < value.len() {
        match value[index] {
            b'\\' if in_quotes => index += 1,
            b'"' => in_quotes = !in_quotes,
            b',' if !in_quotes => {
                elements.push(&value[start..index]);
                start = index + 1;
            }
            _ => {}
        }
        index += 1;
    }
    elements.push(&value[start..]);
    elements
        .into_iter()
        .map(trim_ows)
        .filter(|element| !element.is_empty())
        .collect()
}

/// `value` without leading and trailing `OWS` (SP and HTAB, RFC 9110
/// section 5.6.3).
pub fn trim_ows(value: &[u8]) -> &[u8] {
    let is_ows = |byte: &u8| *byte == b' ' || *byte == b'\t';
    let start = value
        .iter()
        .position(|byte| !is_ows(byte))
        .unwrap_or(value.len());
    let end = value
        .iter()
        .rposition(|byte| !is_ows(byte))
        .map_or(start, |end| end + 1);
    &value[start..end]
}

/// Whether `value` is a `token` (`1*tchar`, RFC 9110 section 5.6.2).
pub fn is_token(value: &[u8]) -> bool {
    !value.is_empty() && value.iter().copied().all(is_tchar)
}

/// `tchar` (RFC 9110 section 5.6.2).
pub const fn is_tchar(byte: u8) -> bool {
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
        assert_eq!(elements(b" a ,\tb,c\t"), [&b"a"[..], b"b", b"c"]);
    }

    #[test]
    fn empty_elements_are_dropped() {
        assert_eq!(elements(b",, a , ,b,"), [&b"a"[..], b"b"]);
        assert!(elements(b"").is_empty());
        assert!(elements(b" , \t, ").is_empty());
    }

    #[test]
    fn commas_and_escaped_quotes_inside_quoted_strings_stay() {
        assert_eq!(
            elements(br#"a="x, y", b="p\", q", c"#),
            [&br#"a="x, y""#[..], br#"b="p\", q""#, b"c"]
        );
    }

    #[test]
    fn an_unterminated_quoted_string_runs_to_the_end() {
        assert_eq!(elements(br#"a, b="x, c"#), [&b"a"[..], br#"b="x, c"#]);
    }

    #[test]
    fn obs_text_does_not_hide_other_elements() {
        assert_eq!(elements(b"caf\xe9, b"), [&b"caf\xe9"[..], b"b"]);
    }

    #[test]
    fn every_line_is_read() {
        let mut headers = http::HeaderMap::new();
        headers.append(http::header::VARY, "a, b".parse().unwrap());
        headers.append(http::header::VARY, "c".parse().unwrap());
        assert_eq!(
            elements_of_lines(headers.get_all(http::header::VARY)),
            [&b"a"[..], b"b", b"c"]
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
