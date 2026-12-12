//! Entity tags (RFC 9110 section 8.8.3) and the `If-None-Match` field
//! (section 13.1.2).
//!
//! ```text
//! entity-tag = [ weak ] opaque-tag
//! weak       = %s"W/"
//! opaque-tag = DQUOTE *etagc DQUOTE
//! etagc      = %x21 / %x23-7E / obs-text
//! If-None-Match = "*" / #entity-tag
//! ```
//!
//! An opaque tag can hold a comma, and a backslash in it is an ordinary
//! character, not an escape, so an `If-None-Match` list is not split with
//! the quoted-string rules.

use std::fmt;

/// An entity tag that matched the grammar. Only [`EntityTag::parse`] builds
/// one, so every value holds a valid opaque tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntityTag<'a> {
    weak: bool,
    opaque: &'a [u8],
}

impl<'a> EntityTag<'a> {
    /// Parses a field value that holds exactly one entity tag, such as
    /// `ETag`, allowing `OWS` around it.
    #[must_use]
    pub fn parse(value: &'a [u8]) -> Option<Self> {
        let (tag, rest) = Self::parse_prefix(crate::field_list::trim_ows(value))?;
        rest.is_empty().then_some(tag)
    }

    /// Parses an entity tag at the start of `value` and returns it with the
    /// bytes after it.
    fn parse_prefix(value: &'a [u8]) -> Option<(Self, &'a [u8])> {
        let (weak, value) = value
            .strip_prefix(b"W/")
            .map_or((false, value), |rest| (true, rest));
        let value = value.strip_prefix(b"\"")?;
        let end = value.iter().position(|&byte| !is_etagc(byte))?;
        let (opaque, after) = value.split_at_checked(end)?;
        let after = after.strip_prefix(b"\"")?;
        Some((Self { weak, opaque }, after))
    }

    /// Whether the tag has the `W/` prefix (case-sensitive).
    #[must_use]
    pub const fn is_weak(&self) -> bool {
        self.weak
    }

    /// The opaque tag without its quotes.
    #[must_use]
    pub const fn opaque(&self) -> &'a [u8] {
        self.opaque
    }
}

/// `etagc` (RFC 9110 section 8.8.3).
#[must_use]
pub const fn is_etagc(byte: u8) -> bool {
    matches!(byte, 0x21 | 0x23..=0x7E | 0x80..=0xFF)
}

/// A parsed `If-None-Match` field.
#[derive(Debug, PartialEq, Eq)]
pub enum EntityTagCondition<'a> {
    /// `*`: any current representation.
    Any,
    /// A list of entity tags.
    Tags(Vec<EntityTag<'a>>),
}

/// A field value that is neither `*` nor a list of entity tags, for example
/// an unquoted tag, or `*` combined with tags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidEntityTagList;

impl fmt::Display for InvalidEntityTagList {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("the field is neither \"*\" nor a list of entity tags")
    }
}

impl std::error::Error for InvalidEntityTagList {}

impl<'a> EntityTagCondition<'a> {
    /// Parses every line of the field. `Ok(None)` means the field is
    /// absent. A list of only empty elements is valid (`#` allows zero
    /// elements, RFC 9110 section 5.6.1) and holds no tags, so it matches
    /// nothing.
    ///
    /// # Errors
    ///
    /// [`InvalidEntityTagList`] when the value is not `"*" / #entity-tag`.
    pub fn parse_lines(
        values: impl IntoIterator<Item = &'a http::HeaderValue>,
    ) -> Result<Option<Self>, InvalidEntityTagList> {
        let mut values = values.into_iter();
        let Some(first) = values.next() else {
            return Ok(None);
        };
        let second = values.next();
        // `*` is valid only as the whole field value: one line holding `*`
        // and nothing else. A second line makes a list (RFC 9110 section 5.3
        // joins lines with a comma), and a list may only hold entity tags.
        if second.is_none() && crate::field_list::trim_ows(first.as_bytes()) == b"*" {
            return Ok(Some(Self::Any));
        }
        let mut tags = Vec::new();
        for value in std::iter::once(first).chain(second).chain(values) {
            read_list_line(value.as_bytes(), &mut tags)?;
        }
        Ok(Some(Self::Tags(tags)))
    }

    /// Whether the condition matches a current representation whose opaque
    /// tag is `current`, by weak comparison (RFC 9110 sections 8.8.3.2 and
    /// 13.1.2): only the opaque tags are compared, whether or not either
    /// tag is weak. `current` is `None` when the representation has no
    /// entity tag; `*` still matches it.
    #[must_use]
    pub fn matches_weak(&self, current: Option<&[u8]>) -> bool {
        match self {
            Self::Any => true,
            Self::Tags(tags) => {
                current.is_some_and(|current| tags.iter().any(|tag| tag.opaque == current))
            }
        }
    }
}

/// Appends the entity tags of one line of an `#entity-tag` list to `tags`.
fn read_list_line<'a>(
    line: &'a [u8],
    tags: &mut Vec<EntityTag<'a>>,
) -> Result<(), InvalidEntityTagList> {
    let mut rest = line;
    loop {
        rest = crate::field_list::trim_ows(rest);
        match rest.split_first() {
            None => return Ok(()),
            Some((b',', tail)) => rest = tail,
            Some(_) => {
                let (tag, after) = EntityTag::parse_prefix(rest).ok_or(InvalidEntityTagList)?;
                tags.push(tag);
                rest = crate::field_list::trim_ows(after);
                match rest.split_first() {
                    None => return Ok(()),
                    Some((b',', tail)) => rest = tail,
                    Some(_) => return Err(InvalidEntityTagList),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header_values(lines: &[&[u8]]) -> Vec<http::HeaderValue> {
        lines
            .iter()
            .map(|line| http::HeaderValue::from_bytes(line).unwrap())
            .collect()
    }

    fn tag(value: &'static [u8]) -> EntityTag<'static> {
        EntityTag::parse(value).unwrap()
    }

    #[test]
    fn tags_parse_strictly() {
        assert!(!tag(b"\"v1\"").is_weak());
        assert_eq!(tag(b"\"v1\"").opaque(), b"v1");
        assert!(tag(b" W/\"v1\" ").is_weak());
        assert_eq!(tag(b" W/\"v1\" ").opaque(), b"v1");
        assert_eq!(tag(b"\"\"").opaque(), b"");
        assert_eq!(tag(b"\"a,b\\c\xe9\"").opaque(), b"a,b\\c\xe9");
        for invalid in [
            &b"v1"[..],
            b"w/\"v1\"",
            b"\"v1",
            b"\"v 1\"",
            b"\"v1\"x",
            b"W/ \"v1\"",
            b"\"v1\", \"v2\"",
        ] {
            assert_eq!(EntityTag::parse(invalid), None, "{invalid:?}");
        }
    }

    #[test]
    fn the_etagc_edges_are_accepted() {
        // RFC 9110 section 8.8.3: `%x21 / %x23-7E / obs-text`, and obs-text
        // is %x80-FF (section 5.5).
        assert_eq!(tag(b"\"!#~\x80\xff\"").opaque(), b"!#~\x80\xff");
    }

    #[test]
    fn bytes_just_outside_etagc_are_refused() {
        for byte in [0x20_u8, 0x22, 0x7F] {
            let value = [b'"', b'a', byte, b'"'];
            assert_eq!(EntityTag::parse(&value), None, "{byte:#04x}");
        }
        // Control: the same tag with an etagc byte in that place.
        assert!(EntityTag::parse(b"\"a!\"").is_some());
    }

    #[test]
    fn weak_comparison_ignores_the_weak_prefix() {
        // RFC 9110 section 8.8.3.2, table 3, weak comparison column.
        let matches = |line: &[u8], current: &[u8]| {
            EntityTagCondition::parse_lines(&header_values(&[line]))
                .unwrap()
                .unwrap()
                .matches_weak(Some(current))
        };
        assert!(matches(b"W/\"1\"", b"1"));
        assert!(!matches(b"W/\"1\"", b"2"));
        assert!(matches(b"\"1\"", b"1"));
    }

    #[test]
    fn a_comma_inside_an_opaque_tag_is_part_of_it() {
        let values = header_values(&[b"\"a,b\", W/\"c\""]);
        let parsed = EntityTagCondition::parse_lines(&values).unwrap().unwrap();
        assert!(parsed.matches_weak(Some(b"a,b")));
        assert!(!parsed.matches_weak(Some(b"a")));
        assert!(parsed.matches_weak(Some(b"c")));
    }

    #[test]
    fn a_backslash_is_not_an_escape() {
        let values = header_values(&[b"\"a\\\", \"b\""]);
        let parsed = EntityTagCondition::parse_lines(&values).unwrap();
        assert_eq!(
            parsed,
            Some(EntityTagCondition::Tags(vec![
                tag(b"\"a\\\""),
                tag(b"\"b\"")
            ]))
        );
    }

    #[test]
    fn every_line_and_empty_elements_are_read() {
        let values = header_values(&[b" , \"a\" ,", b"\"b\""]);
        let parsed = EntityTagCondition::parse_lines(&values).unwrap().unwrap();
        assert!(parsed.matches_weak(Some(b"a")));
        assert!(parsed.matches_weak(Some(b"b")));
    }

    #[test]
    fn star_matches_any_representation() {
        assert_eq!(
            EntityTagCondition::parse_lines(&header_values(&[b" * "])),
            Ok(Some(EntityTagCondition::Any))
        );
        assert!(EntityTagCondition::Any.matches_weak(None));
    }

    #[test]
    fn an_absent_field_is_not_an_invalid_one() {
        assert_eq!(
            EntityTagCondition::parse_lines(std::iter::empty::<&http::HeaderValue>()),
            Ok(None)
        );
    }

    #[test]
    fn invalid_fields_are_errors() {
        let cases: [&[&[u8]]; 12] = [
            &[b"v1"],
            &[b"\"a\" \"b\""],
            &[b"*, \"a\""],
            &[b"*", b"\"a\""],
            &[b"*, *"],
            &[b"*", b"*"],
            &[b"*,", b" * "],
            &[b"*,"],
            &[b"*", b""],
            &[b"**"],
            &[b"\"a"],
            &[b"\"a\"; x"],
        ];
        for lines in cases {
            assert_eq!(
                EntityTagCondition::parse_lines(&header_values(lines)),
                Err(InvalidEntityTagList),
                "{lines:?}"
            );
        }
    }

    #[test]
    fn a_list_of_empty_elements_holds_no_tags() {
        let values = header_values(&[b", ,", b""]);
        let parsed = EntityTagCondition::parse_lines(&values).unwrap().unwrap();
        assert_eq!(parsed, EntityTagCondition::Tags(Vec::new()));
        assert!(!parsed.matches_weak(Some(b"a")));
    }

    #[test]
    fn tags_do_not_match_a_representation_without_one() {
        assert!(
            !EntityTagCondition::parse_lines(&header_values(&[b"\"a\""]))
                .unwrap()
                .unwrap()
                .matches_weak(None)
        );
    }
}
