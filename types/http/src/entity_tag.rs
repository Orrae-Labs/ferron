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

/// A parsed entity tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntityTag<'a> {
    /// Whether the tag has the `W/` prefix (case-sensitive).
    pub weak: bool,
    /// The opaque tag without its quotes.
    pub opaque: &'a [u8],
}

impl<'a> EntityTag<'a> {
    /// Parses a field value that holds exactly one entity tag, such as
    /// `ETag`, allowing `OWS` around it.
    pub fn parse(value: &'a [u8]) -> Option<Self> {
        let (tag, rest) = Self::parse_prefix(crate::field_list::trim_ows(value))?;
        rest.is_empty().then_some(tag)
    }

    /// Parses an entity tag at the start of `value` and returns it with the
    /// bytes after it.
    fn parse_prefix(value: &'a [u8]) -> Option<(Self, &'a [u8])> {
        let (weak, value) = match value.strip_prefix(b"W/") {
            Some(rest) => (true, rest),
            None => (false, value),
        };
        let value = value.strip_prefix(b"\"")?;
        let end = value.iter().position(|&byte| !is_etagc(byte))?;
        if value[end] != b'"' {
            return None;
        }
        Some((
            Self {
                weak,
                opaque: &value[..end],
            },
            &value[end + 1..],
        ))
    }

    /// Weak comparison (RFC 9110 section 8.8.3.2): the opaque tags match,
    /// whether or not either tag is weak.
    pub fn weak_eq(&self, other: &EntityTag<'_>) -> bool {
        self.opaque == other.opaque
    }

    /// Strong comparison (RFC 9110 section 8.8.3.2): neither tag is weak
    /// and the opaque tags match.
    pub fn strong_eq(&self, other: &EntityTag<'_>) -> bool {
        !self.weak && !other.weak && self.opaque == other.opaque
    }
}

/// `etagc` (RFC 9110 section 8.8.3).
const fn is_etagc(byte: u8) -> bool {
    matches!(byte, 0x21 | 0x23..=0x7E | 0x80..=0xFF)
}

/// A parsed `If-None-Match` (or `If-Match`) field.
#[derive(Debug, PartialEq, Eq)]
pub enum EntityTagCondition<'a> {
    /// `*`: any current representation.
    Any,
    /// A list of entity tags.
    Tags(Vec<EntityTag<'a>>),
}

impl<'a> EntityTagCondition<'a> {
    /// Parses every line of the field. Returns `None` when the field is
    /// absent or its value is not `"*" / #entity-tag`, for example an
    /// unquoted tag, or `*` combined with tags. A list of only empty
    /// elements is valid (`#` allows zero elements, RFC 9110 section 5.6.1)
    /// and holds no tags, so it matches nothing.
    pub fn parse_lines(values: impl IntoIterator<Item = &'a http::HeaderValue>) -> Option<Self> {
        let mut tags = Vec::new();
        let mut stars = 0_usize;
        let mut commas = 0_usize;
        let mut lines = 0_usize;
        for value in values {
            lines += 1;
            let mut rest = value.as_bytes();
            loop {
                rest = crate::field_list::trim_ows(rest);
                if rest.is_empty() {
                    break;
                }
                if let Some(after) = rest.strip_prefix(b",") {
                    commas += 1;
                    rest = after;
                    continue;
                }
                let after = if let Some(after) = rest.strip_prefix(b"*") {
                    stars += 1;
                    after
                } else {
                    let (tag, after) = EntityTag::parse_prefix(rest)?;
                    tags.push(tag);
                    after
                };
                rest = crate::field_list::trim_ows(after);
                match rest.first() {
                    None => break,
                    Some(b',') => {
                        commas += 1;
                        rest = &rest[1..];
                    }
                    Some(_) => return None,
                }
            }
        }
        // `"*" / #entity-tag`: `*` is valid only as the whole field value:
        // one line holding `*` and nothing else. Two `*`s, a comma next to a
        // `*`, or a second line (RFC 9110 section 5.3 joins lines with a
        // comma) make a list, and a list may only hold entity tags.
        if stars > 0 {
            return (stars == 1 && tags.is_empty() && commas == 0 && lines == 1)
                .then_some(Self::Any);
        }
        (lines > 0).then_some(Self::Tags(tags))
    }

    /// Whether the condition matches a current representation whose entity
    /// tag is `current`, using weak comparison, as `If-None-Match` does
    /// (RFC 9110 section 13.1.2). `current` is `None` when the
    /// representation has no valid entity tag; `*` still matches it.
    pub fn matches_weak(&self, current: Option<&EntityTag<'_>>) -> bool {
        match self {
            Self::Any => true,
            Self::Tags(tags) => {
                current.is_some_and(|current| tags.iter().any(|tag| tag.weak_eq(current)))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn condition(lines: &[&[u8]]) -> Option<EntityTagCondition<'static>> {
        let values: Vec<http::HeaderValue> = lines
            .iter()
            .map(|line| http::HeaderValue::from_bytes(line).unwrap())
            .collect();
        let values: &'static [http::HeaderValue] = Box::leak(values.into_boxed_slice());
        EntityTagCondition::parse_lines(values)
    }

    fn tag(value: &'static [u8]) -> EntityTag<'static> {
        EntityTag::parse(value).unwrap()
    }

    #[test]
    fn tags_parse_strictly() {
        assert_eq!(
            tag(b"\"v1\""),
            EntityTag {
                weak: false,
                opaque: b"v1"
            }
        );
        assert_eq!(
            tag(b" W/\"v1\" "),
            EntityTag {
                weak: true,
                opaque: b"v1"
            }
        );
        assert_eq!(tag(b"\"\"").opaque, b"");
        assert_eq!(tag(b"\"a,b\\c\xe9\"").opaque, b"a,b\\c\xe9");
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
    fn weak_and_strong_comparison() {
        // RFC 9110 section 8.8.3.2, table 3.
        assert!(tag(b"W/\"1\"").weak_eq(&tag(b"W/\"1\"")));
        assert!(!tag(b"W/\"1\"").strong_eq(&tag(b"W/\"1\"")));
        assert!(!tag(b"W/\"1\"").weak_eq(&tag(b"W/\"2\"")));
        assert!(tag(b"W/\"1\"").weak_eq(&tag(b"\"1\"")));
        assert!(!tag(b"W/\"1\"").strong_eq(&tag(b"\"1\"")));
        assert!(tag(b"\"1\"").strong_eq(&tag(b"\"1\"")));
    }

    #[test]
    fn a_comma_inside_an_opaque_tag_is_part_of_it() {
        let parsed = condition(&[b"\"a,b\", W/\"c\""]).unwrap();
        assert!(parsed.matches_weak(Some(&tag(b"\"a,b\""))));
        assert!(!parsed.matches_weak(Some(&tag(b"\"a\""))));
        assert!(parsed.matches_weak(Some(&tag(b"\"c\""))));
    }

    #[test]
    fn a_backslash_is_not_an_escape() {
        let parsed = condition(&[b"\"a\\\", \"b\""]).unwrap();
        assert_eq!(
            parsed,
            EntityTagCondition::Tags(vec![tag(b"\"a\\\""), tag(b"\"b\"")])
        );
    }

    #[test]
    fn every_line_and_empty_elements_are_read() {
        let parsed = condition(&[b" , \"a\" ,", b"\"b\""]).unwrap();
        assert!(parsed.matches_weak(Some(&tag(b"\"b\""))));
    }

    #[test]
    fn star_matches_any_representation() {
        assert_eq!(condition(&[b" * "]), Some(EntityTagCondition::Any));
        assert!(EntityTagCondition::Any.matches_weak(None));
    }

    #[test]
    fn invalid_fields_are_none() {
        for lines in [
            &[&b"v1"[..]][..],
            &[b"\"a\" \"b\""],
            &[b"*, \"a\""],
            &[b"*", b"\"a\""],
            &[b"*, *"],
            &[b"*", b"*"],
            &[&b"*,"[..], b" * "],
            &[b"*,"],
            &[b"*", b""],
            &[b"**"],
            &[b"\"a"],
            &[b"\"a\"; x"],
        ] {
            assert_eq!(condition(lines), None, "{lines:?}");
        }
        assert_eq!(
            EntityTagCondition::parse_lines(std::iter::empty::<&http::HeaderValue>()),
            None
        );
    }

    #[test]
    fn a_list_of_empty_elements_holds_no_tags() {
        let parsed = condition(&[b", ,", b""]).unwrap();
        assert_eq!(parsed, EntityTagCondition::Tags(Vec::new()));
        assert!(!parsed.matches_weak(Some(&tag(b"\"a\""))));
    }

    #[test]
    fn tags_do_not_match_a_representation_without_one() {
        assert!(!condition(&[b"\"a\""]).unwrap().matches_weak(None));
    }
}
