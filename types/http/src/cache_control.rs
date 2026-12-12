//! A parser for `Cache-Control` field values (RFC 9111 section 5.2).
//!
//! It also reads `Pragma`. RFC 9111 section 5.4 deprecates that field and no
//! longer gives it a grammar; its one directive in use, `no-cache`, has the
//! form of a cache directive, so the same parser reads it.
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
//! read.

use std::borrow::Cow;

use crate::field_list::is_tchar;

/// One directive of a `Cache-Control` field line.
#[derive(Debug, PartialEq, Eq)]
pub struct Directive<'a> {
    /// The directive name as sent. Names are case-insensitive (RFC 9111
    /// section 5.2), so compare with [`Directive::is`].
    pub name: &'a [u8],
    /// The argument: a token as sent, or a quoted string with its
    /// quoted-pairs (`\x`) unescaped.
    pub argument: Option<Cow<'a, [u8]>>,
}

impl Directive<'_> {
    /// Whether this directive is `name`, compared case-insensitively.
    #[must_use]
    pub const fn is(&self, name: &str) -> bool {
        self.name.eq_ignore_ascii_case(name.as_bytes())
    }

    /// The argument as `delta-seconds`, from either the token or the
    /// quoted-string form: RFC 9111 section 5.2 asks recipients to accept
    /// both.
    #[must_use]
    pub fn delta_seconds(&self) -> Option<u64> {
        delta_seconds(self.argument.as_deref()?)
    }
}

/// The well-formed directives of every field line in `values`, in order.
///
/// A field that is sent as several lines means the same as one line that
/// joins them with commas (RFC 9110 section 5.3), so every line must be read.
pub fn parse_lines<'a>(
    values: impl IntoIterator<Item = &'a http::HeaderValue>,
) -> Vec<Directive<'a>> {
    values
        .into_iter()
        .flat_map(|value| parse(value.as_bytes()))
        .collect()
}

/// The value of a `delta-seconds` argument (RFC 9111 section 1.2.2):
/// `1*DIGIT`, so no sign, space or fraction. A value too large to
/// represent becomes 2147483648 (2^31), as that section requires.
pub fn delta_seconds(argument: &[u8]) -> Option<u64> {
    const CAP: u64 = 2_147_483_648;
    if argument.is_empty() || !argument.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut seconds: u64 = 0;
    for digit in argument {
        seconds = seconds
            .checked_mul(10)
            .and_then(|value| value.checked_add(u64::from(digit - b'0')))
            .map_or(CAP, |value| value.min(CAP));
    }
    Some(seconds)
}

/// The field names of a `#field-name` list.
///
/// Such a list is the argument of a qualified `no-cache` or `private`
/// (RFC 9111 sections 5.2.2.4 and 5.2.2.7). A field name is a token
/// (RFC 9110 section 5.1). Empty elements and OWS are accepted; elements
/// that are not tokens are skipped.
pub fn field_names(argument: &[u8]) -> Vec<&[u8]> {
    argument
        .split(|&byte| byte == b',')
        .map(crate::field_list::trim_ows)
        .filter(|name| !name.is_empty() && name.iter().copied().all(is_tchar))
        .collect()
}

/// The well-formed directives of one field line, in order.
#[must_use]
pub fn parse(value: &[u8]) -> Vec<Directive<'_>> {
    let mut parser = Parser { value, at: 0 };
    let mut directives = Vec::new();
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
                    directives.push(directive);
                    break;
                }
                Some(b',') => {
                    parser.at += 1;
                    directives.push(directive);
                }
                Some(_) => {
                    parser.at = start;
                    parser.skip_malformed_element();
                }
            }
        } else {
            parser.at = start;
            parser.skip_malformed_element();
        }
    }
    directives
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
    fn skip_malformed_element(&mut self) {
        let mut in_quotes = false;
        let mut previous = None;
        while let Some(byte) = self.peek() {
            self.at += 1;
            match byte {
                b'\\' if in_quotes => self.at += 1,
                b'"' if in_quotes => in_quotes = false,
                b'"' if previous == Some(b'=') => in_quotes = true,
                b',' if !in_quotes => return,
                _ => {}
            }
            previous = Some(byte);
        }
    }
}

/// `VCHAR / obs-text` (RFC 5234 appendix B.1, RFC 9110 section 5.5).
const fn is_vchar_or_obs_text(byte: u8) -> bool {
    matches!(byte, 0x21..=0x7E | 0x80..=0xFF)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(value: &[u8]) -> Vec<String> {
        parse(value)
            .iter()
            .map(|directive| String::from_utf8_lossy(directive.name).into_owned())
            .collect()
    }

    fn argument(value: &[u8], name: &str) -> Option<Vec<u8>> {
        parse(value)
            .into_iter()
            .find(|directive| directive.is(name))
            .and_then(|directive| directive.argument.map(Cow::into_owned))
    }

    #[test]
    fn directives_with_and_without_arguments() {
        assert_eq!(
            names(b"public, max-age=60, no-transform"),
            ["public", "max-age", "no-transform"]
        );
        assert_eq!(
            argument(b"public, max-age=60", "max-age"),
            Some(b"60".to_vec())
        );
        assert_eq!(argument(b"public", "public"), None);
    }

    #[test]
    fn names_compare_case_insensitively() {
        assert!(parse(b"No-Transform")[0].is("no-transform"));
        assert!(!parse(b"no-transformed")[0].is("no-transform"));
    }

    #[test]
    fn whitespace_and_empty_elements_are_accepted() {
        // RFC 9110 section 5.6.1.2: `, ,` and OWS around elements.
        assert_eq!(
            names(b" ,\tpublic ,, ,no-transform\t, "),
            ["public", "no-transform"]
        );
        assert_eq!(names(b""), Vec::<String>::new());
        assert_eq!(names(b" , "), Vec::<String>::new());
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
    fn a_malformed_element_is_skipped_and_the_rest_still_read() {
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
            assert_eq!(
                names(value),
                ["no-transform"],
                "{}",
                String::from_utf8_lossy(value)
            );
        }
    }

    #[test]
    fn an_unterminated_quoted_string_runs_to_the_end_of_the_line() {
        // Everything after the opening quote is inside the string, so the
        // `no-transform` there is not a directive.
        assert_eq!(names(br#"public, private="x, no-transform"#), ["public"]);
        assert_eq!(names(br#"public, private="x\"#), ["public"]);
    }

    #[test]
    fn delta_seconds_is_digits_only_and_capped() {
        assert_eq!(delta_seconds(b"0"), Some(0));
        assert_eq!(delta_seconds(b"0060"), Some(60));
        assert_eq!(delta_seconds(b"2147483647"), Some(2_147_483_647));
        assert_eq!(delta_seconds(b"2147483649"), Some(2_147_483_648));
        assert_eq!(
            delta_seconds(b"99999999999999999999999"),
            Some(2_147_483_648)
        );
        for invalid in [&b""[..], b"+60", b"-1", b" 60", b"60 ", b"6.0", b"0x10"] {
            assert_eq!(delta_seconds(invalid), None, "{invalid:?}");
        }
    }

    #[test]
    fn a_quoted_delta_seconds_is_accepted() {
        let directives = parse(br#"max-age="60", s-maxage=30"#);
        assert_eq!(directives[0].delta_seconds(), Some(60));
        assert_eq!(directives[1].delta_seconds(), Some(30));
        assert_eq!(parse(b"max-age")[0].delta_seconds(), None);
    }

    #[test]
    fn field_name_lists_accept_ows_and_empty_elements() {
        assert_eq!(
            field_names(b" Set-Cookie ,, X-Foo,\tbad name, "),
            [&b"Set-Cookie"[..], b"X-Foo"]
        );
        assert_eq!(field_names(b""), Vec::<&[u8]>::new());
    }

    #[test]
    fn every_field_line_is_read() {
        let mut headers = http::HeaderMap::new();
        headers.append(http::header::CACHE_CONTROL, "max-age=60".parse().unwrap());
        headers.append(http::header::CACHE_CONTROL, "no-store".parse().unwrap());
        let directives = parse_lines(headers.get_all(http::header::CACHE_CONTROL));
        let names: Vec<_> = directives.iter().map(|directive| directive.name).collect();
        assert_eq!(names, [&b"max-age"[..], b"no-store"]);
    }
}
