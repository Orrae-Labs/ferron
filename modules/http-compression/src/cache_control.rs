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
//! read.

use std::borrow::Cow;

/// One directive of a `Cache-Control` field line.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Directive<'a> {
    /// The directive name as sent. Names are case-insensitive (RFC 9111
    /// section 5.2), so compare with [`Directive::is`].
    pub(crate) name: &'a [u8],
    /// The argument: a token as sent, or a quoted string with its
    /// quoted-pairs (`\x`) unescaped.
    pub(crate) argument: Option<Cow<'a, [u8]>>,
}

impl Directive<'_> {
    /// Whether this directive is `name`, compared case-insensitively.
    pub(crate) fn is(&self, name: &str) -> bool {
        self.name.eq_ignore_ascii_case(name.as_bytes())
    }
}

/// The well-formed directives of one `Cache-Control` field line, in order.
pub(crate) fn parse(value: &[u8]) -> Vec<Directive<'_>> {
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
        match parser.directive() {
            Some(directive) => {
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
            }
            None => {
                parser.at = start;
                parser.skip_malformed_element();
            }
        }
    }
    directives
}

struct Parser<'a> {
    value: &'a [u8],
    at: usize,
}

impl<'a> Parser<'a> {
    fn at_end(&self) -> bool {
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
        (self.at > start).then(|| &self.value[start..self.at])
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
                        None => Cow::Borrowed(&self.value[start..self.at]),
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
                    unescaped
                        .get_or_insert_with(|| self.value[start..self.at].to_vec())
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
    /// it: in `x"y, no-transform`, `no-transform` is still read.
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

/// `tchar` (RFC 9110 section 5.6.2).
const fn is_tchar(byte: u8) -> bool {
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
        assert!(names(b"").is_empty());
        assert!(names(b" , ").is_empty());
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
}
