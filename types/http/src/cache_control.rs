//! A parser for `Cache-Control` field values (RFC 9111 section 5.2).
//!
//! ```text
//! Cache-Control   = #cache-directive
//! cache-directive = token [ "=" ( token / quoted-string ) ]
//! ```
//!
//! The list rule, `token` and `quoted-string` come from RFC 9110 sections
//! 5.6.1, 5.6.2 and 5.6.4. The value is read as bytes: `obs-text` (0x80 to
//! 0xFF) is valid inside a quoted string and must not make the rest of the
//! line unreadable.
//!
//! Recipients must accept empty list elements (RFC 9110 section 5.6.1.2).
//! An element that does not match `cache-directive` is skipped up to the
//! next comma outside a quoted string, and the elements around it are still
//! read. The result records that an element was skipped, so a caller can
//! refuse to act on a field it could only partly read.

use std::borrow::Cow;

use crate::field_list::is_tchar;

/// One directive of a `Cache-Control` field line.
#[derive(Debug, PartialEq, Eq)]
pub struct Directive<'a> {
    /// The directive name as sent. Names are case-insensitive (RFC 9111
    /// section 5.2), so compare with [`Directive::is`].
    name: &'a [u8],
    /// The argument: a token as sent, or a quoted string with its
    /// quoted-pairs (`\x`) unescaped.
    argument: Option<Cow<'a, [u8]>>,
}

/// The directives of a `Cache-Control` field, whether any element was
/// malformed and skipped, and whether part of a line could not be read.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CacheControl<'a> {
    directives: Vec<Directive<'a>>,
    has_malformed_element: bool,
    has_unread_rest: bool,
}

impl<'a> CacheControl<'a> {
    /// Reads every field line in `values`, in order.
    ///
    /// A field that is sent as several lines means the same as one line that
    /// joins them with commas (RFC 9110 section 5.3), so every line must be
    /// read.
    pub fn parse_lines(values: impl IntoIterator<Item = &'a http::HeaderValue>) -> Self {
        let mut field = Self::default();
        for value in values {
            field.read_line(value.as_bytes());
        }
        field
    }

    /// The well-formed directives, in order.
    #[must_use]
    pub fn directives(&self) -> &[Directive<'a>] {
        &self.directives
    }

    /// Whether an element did not match `cache-directive` and was skipped.
    /// What it meant is unknown: it may have been a directive the caller
    /// would have had to honor.
    #[must_use]
    pub const fn has_malformed_element(&self) -> bool {
        self.has_malformed_element
    }

    /// Whether a malformed element opened a quoted string that the line
    /// never closed, so the rest of that line was skipped with it. Any
    /// directive there, such as `private` or `no-store`, was not read.
    #[must_use]
    pub const fn has_unread_rest(&self) -> bool {
        self.has_unread_rest
    }

    /// Reads the directives of one field line.
    fn read_line(&mut self, value: &'a [u8]) {
        let mut parser = Parser { value, at: 0 };
        loop {
            parser.skip_ows();
            if parser.at_end() {
                break;
            }
            if parser.peek() == Some(b',') {
                // An empty list element.
                parser.at += 1;
                continue;
            }
            let start = parser.at;
            if let Some(directive) = parser.directive() {
                parser.skip_ows();
                match parser.peek() {
                    None => {
                        self.directives.push(directive);
                        break;
                    }
                    Some(b',') => {
                        parser.at += 1;
                        self.directives.push(directive);
                    }
                    Some(_) => self.skip_malformed_element(&mut parser, start),
                }
            } else {
                self.skip_malformed_element(&mut parser, start);
            }
        }
    }
}

impl CacheControl<'_> {
    fn skip_malformed_element(&mut self, parser: &mut Parser<'_>, start: usize) {
        parser.at = start;
        if !parser.skip_malformed_element() {
            self.has_unread_rest = true;
        }
        self.has_malformed_element = true;
    }
}

impl Directive<'_> {
    /// Whether this directive is `name`, compared case-insensitively.
    #[must_use]
    pub const fn is(&self, name: &str) -> bool {
        self.name.eq_ignore_ascii_case(name.as_bytes())
    }

    /// The argument, a token as sent or a quoted string with quoted-pairs
    /// unescaped. `None` when the directive was sent without `=`.
    #[must_use]
    pub fn argument(&self) -> Option<&[u8]> {
        self.argument.as_deref()
    }

    /// The argument as `delta-seconds` (RFC 9111 section 1.2.2), from either
    /// the token or the quoted-string form. `None` when there is no argument
    /// or it is not `1*DIGIT`. A value too large to represent becomes
    /// 2147483648 (2^31).
    #[must_use]
    pub fn delta_seconds(&self) -> Option<u64> {
        delta_seconds(self.argument()?)
    }
}

/// The value of a `delta-seconds` argument (RFC 9111 section 1.2.2):
/// `1*DIGIT`, so no sign, space or fraction. A value too large to
/// represent becomes 2147483648 (2^31), as that section requires.
#[must_use]
pub fn delta_seconds(argument: &[u8]) -> Option<u64> {
    const CAP: u64 = 2_147_483_648;
    if argument.is_empty() || !argument.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut seconds: u64 = 0;
    for digit in argument {
        seconds = seconds
            .checked_mul(10)
            .and_then(|value| value.checked_add(u64::from(*digit - b'0')))
            .map_or(CAP, |value| value.min(CAP));
    }
    Some(seconds)
}

/// The field names of a `#field-name` list.
///
/// Such a list is the argument of a qualified `no-cache` or `private`
/// (RFC 9111 sections 5.2.2.4 and 5.2.2.7). A field name is a token (RFC 9110 section 5.1). Empty elements
/// and `OWS` are accepted; elements that are not tokens are skipped.
#[must_use]
pub fn field_names(argument: &[u8]) -> Vec<&[u8]> {
    argument
        .split(|&byte| byte == b',')
        .map(crate::field_list::trim_ows)
        .filter(|name| !name.is_empty() && name.iter().copied().all(is_tchar))
        .collect()
}

struct Parser<'a> {
    value: &'a [u8],
    at: usize,
}

impl<'a> Parser<'a> {
    const fn at_end(&self) -> bool {
        self.at >= self.value.len()
    }

    fn peek(&self) -> Option<u8> {
        self.value.get(self.at).copied()
    }

    /// `OWS = *( SP / HTAB )` (RFC 9110 section 5.6.3).
    fn skip_ows(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.at += 1;
        }
    }

    /// `token = 1*tchar` (RFC 9110 section 5.6.2).
    fn token(&mut self) -> Option<&'a [u8]> {
        let start = self.at;
        while self.peek().is_some_and(is_tchar) {
            self.at += 1;
        }
        self.value
            .get(start..self.at)
            .filter(|token| !token.is_empty())
    }

    /// `quoted-string = DQUOTE *( qdtext / quoted-pair ) DQUOTE`
    /// (RFC 9110 section 5.6.4). Returns the content with quoted-pairs
    /// unescaped, borrowed when there are none.
    fn quoted_string(&mut self) -> Option<Cow<'a, [u8]>> {
        if self.peek() != Some(b'"') {
            return None;
        }
        self.at += 1;
        let start = self.at;
        let mut unescaped: Option<Vec<u8>> = None;
        loop {
            let byte = self.peek()?;
            match byte {
                b'"' => {
                    let content = match unescaped {
                        Some(owned) => Cow::Owned(owned),
                        None => Cow::Borrowed(self.value.get(start..self.at)?),
                    };
                    self.at += 1;
                    return Some(content);
                }
                b'\\' => {
                    let escaped = *self.value.get(self.at + 1)?;
                    // quoted-pair = "\" ( HTAB / SP / VCHAR / obs-text )
                    if !(escaped == b'\t' || escaped == b' ' || is_vchar_or_obs_text(escaped)) {
                        return None;
                    }
                    let before_escape = self.value.get(start..self.at)?;
                    unescaped
                        .get_or_insert_with(|| before_escape.to_vec())
                        .push(escaped);
                    self.at += 2;
                }
                // qdtext = HTAB / SP / %x21 / %x23-5B / %x5D-7E / obs-text
                b'\t' | b' ' | 0x21 | 0x23..=0x5B | 0x5D..=0x7E | 0x80..=0xFF => {
                    if let Some(owned) = &mut unescaped {
                        owned.push(byte);
                    }
                    self.at += 1;
                }
                _ => return None,
            }
        }
    }

    /// `cache-directive = token [ "=" ( token / quoted-string ) ]`. No
    /// whitespace is allowed around `=`.
    fn directive(&mut self) -> Option<Directive<'a>> {
        let name = self.token()?;
        if self.peek() != Some(b'=') {
            return Some(Directive {
                name,
                argument: None,
            });
        }
        self.at += 1;
        let argument = if self.peek() == Some(b'"') {
            self.quoted_string()?
        } else {
            Cow::Borrowed(self.token()?)
        };
        Some(Directive {
            name,
            argument: Some(argument),
        })
    }

    /// Moves past the next comma that is not inside a quoted string, or to
    /// the end of the value.
    ///
    /// A quoted string can only start right after `=`, where an argument
    /// goes. A `"` anywhere else in a malformed element is an invalid byte,
    /// not the start of a string, so it cannot hide the directives after
    /// it: in `x"y, no-store`, `no-store` is still read.
    /// Skips to the end of the element, and returns whether it ended outside
    /// a quoted string.
    fn skip_malformed_element(&mut self) -> bool {
        let mut in_quotes = false;
        let mut previous = None;
        while let Some(byte) = self.peek() {
            self.at += 1;
            match byte {
                b'\\' if in_quotes => self.at += 1,
                b'"' if in_quotes => in_quotes = false,
                b'"' if previous == Some(b'=') => in_quotes = true,
                b',' if !in_quotes => return true,
                _ => {}
            }
            previous = Some(byte);
        }
        !in_quotes
    }
}

/// `VCHAR / obs-text` (RFC 5234 appendix B.1, RFC 9110 section 5.5).
const fn is_vchar_or_obs_text(byte: u8) -> bool {
    matches!(byte, 0x21..=0x7E | 0x80..=0xFF)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(value: &[u8]) -> CacheControl<'_> {
        let mut field = CacheControl::default();
        field.read_line(value);
        field
    }

    fn names(value: &[u8]) -> Vec<String> {
        parse(value)
            .directives()
            .iter()
            .map(|directive| String::from_utf8_lossy(directive.name).into_owned())
            .collect()
    }

    fn argument(value: &[u8], name: &str) -> Option<Vec<u8>> {
        parse(value)
            .directives
            .into_iter()
            .find(|directive| directive.is(name))
            .and_then(|directive| directive.argument.map(Cow::into_owned))
    }

    #[test]
    fn directives_with_and_without_arguments() {
        let value = b"public, max-age=60, no-transform";
        assert_eq!(names(value), ["public", "max-age", "no-transform"]);
        assert!(!parse(value).has_malformed_element());
        assert_eq!(
            argument(b"public, max-age=60", "max-age"),
            Some(b"60".to_vec())
        );
        assert_eq!(argument(b"public", "public"), None);
    }

    #[test]
    fn names_compare_case_insensitively() {
        assert!(parse(b"No-Transform").directives()[0].is("no-transform"));
        assert!(!parse(b"no-transformed").directives()[0].is("no-transform"));
    }

    #[test]
    fn whitespace_and_empty_elements_are_accepted() {
        // RFC 9110 section 5.6.1.2: `, ,` and OWS around elements.
        let value = b" ,\tpublic ,, ,no-transform\t, ";
        assert_eq!(names(value), ["public", "no-transform"]);
        assert!(!parse(value).has_malformed_element());
        assert_eq!(names(b""), Vec::<String>::new());
        assert_eq!(names(b" , "), Vec::<String>::new());
        assert!(!parse(b" , ").has_malformed_element());
    }

    #[test]
    fn a_comma_inside_a_quoted_string_does_not_end_the_directive() {
        let value = br#"private="no-transform, x", no-store"#;
        assert_eq!(names(value), ["private", "no-store"]);
        assert_eq!(
            argument(value, "private"),
            Some(b"no-transform, x".to_vec())
        );
    }

    #[test]
    fn quoted_pairs_are_unescaped() {
        let value = br#"no-cache="a\"b, \\c", no-transform"#;
        assert_eq!(names(value), ["no-cache", "no-transform"]);
        assert_eq!(argument(value, "no-cache"), Some(br#"a"b, \c"#.to_vec()));
    }

    #[test]
    fn obs_text_is_read_as_bytes() {
        let value = b"private=\"caf\xe9\", no-transform";
        assert_eq!(names(value), ["private", "no-transform"]);
        assert_eq!(argument(value, "private"), Some(b"caf\xe9".to_vec()));
    }

    #[test]
    fn the_qdtext_edges_are_accepted() {
        // RFC 9110 section 5.6.4: `qdtext = HTAB / SP / %x21 / %x23-5B /
        // %x5D-7E / obs-text`, and obs-text is %x80-FF.
        let content = b"\t !#[]~\x80\xff";
        let mut value = b"private=\"".to_vec();
        value.extend_from_slice(content);
        value.extend_from_slice(b"\"");
        assert_eq!(argument(&value, "private"), Some(content.to_vec()));
        assert!(!parse(&value).has_malformed_element());
    }

    #[test]
    fn bytes_just_outside_qdtext_are_refused() {
        // 0x7F (DEL) and a control byte sit next to qdtext ranges.
        for byte in [0x7F_u8, 0x01] {
            let value = [b'p', b'=', b'"', b'a', byte, b'"'];
            let field = parse(&value);
            assert!(field.directives().is_empty(), "{byte:#04x}");
            assert!(field.has_malformed_element(), "{byte:#04x}");
        }
    }

    #[test]
    fn the_quoted_pair_edges_are_accepted() {
        // RFC 9110 section 5.6.4: `quoted-pair = "\" ( HTAB / SP / VCHAR /
        // obs-text )`.
        let value = b"p=\"\\\t\\ \\!\\~\\\x80\\\xff\"";
        assert_eq!(argument(value, "p"), Some(b"\t !~\x80\xff".to_vec()));
    }

    #[test]
    fn a_quoted_pair_of_a_control_byte_is_refused() {
        for byte in [0x7F_u8, 0x01] {
            let value = [b'p', b'=', b'"', b'\\', byte, b'"'];
            let field = parse(&value);
            assert!(field.directives().is_empty(), "{byte:#04x}");
            assert!(field.has_malformed_element(), "{byte:#04x}");
        }
    }

    #[test]
    fn a_malformed_element_is_skipped_reported_and_the_rest_still_read() {
        for value in [
            &b"max-age = 60, no-transform"[..],
            b"max-age=, no-transform",
            b"=60, no-transform",
            b"max age, no-transform",
            b"private=\"x\"y, no-transform",
            b"private=\"a,b\"c, no-transform",
            b"bad\x01, no-transform",
            b"private=\"a\x01\", no-transform",
            // A stray quote outside an argument does not open a string.
            b"x\"y, no-transform",
            b"\"x, no-transform",
            b"x=a\"b, no-transform",
        ] {
            let shown = String::from_utf8_lossy(value);
            assert_eq!(names(value), ["no-transform"], "{shown}");
            assert!(parse(value).has_malformed_element(), "{shown}");
        }
    }

    #[test]
    fn an_unterminated_quoted_string_runs_to_the_end_of_the_line() {
        // Everything after the opening quote is inside the string, so the
        // `no-transform` there is not a directive, and the field reports
        // that it could not read all of it.
        for value in [
            &br#"public, private="x, no-transform"#[..],
            br#"public, private="x\"#,
        ] {
            assert_eq!(names(value), ["public"]);
            assert!(parse(value).has_malformed_element());
            assert!(parse(value).has_unread_rest());
        }
        // A malformed element that ends before the next comma, or a closed
        // quoted string, leaves the rest of the line read.
        for value in [&b"max-age = 60, private"[..], br#"ext ="x", private"#] {
            assert_eq!(names(value), ["private"]);
            assert!(!parse(value).has_unread_rest());
        }
    }

    #[test]
    fn every_field_line_is_read() {
        let mut headers = http::HeaderMap::new();
        headers.append(http::header::CACHE_CONTROL, "max-age=60".parse().unwrap());
        headers.append(
            http::header::CACHE_CONTROL,
            "no-store, x y".parse().unwrap(),
        );
        let field = CacheControl::parse_lines(headers.get_all(http::header::CACHE_CONTROL));
        let names: Vec<_> = field
            .directives()
            .iter()
            .map(|directive| directive.name)
            .collect();
        assert_eq!(names, [&b"max-age"[..], b"no-store"]);
        assert!(field.has_malformed_element());
    }
}
