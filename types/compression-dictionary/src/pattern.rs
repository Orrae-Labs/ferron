//! `Use-As-Dictionary` `match` patterns (RFC 9842 section 2.1.1).

use http::HeaderValue;

use crate::VersionedName;

/// A `Use-As-Dictionary` header (RFC 9842 section 2.1) whose `match`
/// pattern (section 2.1.1) matches every version of one asset in one
/// directory. The header value is checked once, when the pattern is built.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MatchPattern(HeaderValue);

impl MatchPattern {
    /// Builds the pattern for a request path such as `/js/app.3f9a1c2b.js`,
    /// giving `/js/app.*.js`.
    ///
    /// Returns `None` when the last path segment has no version token, or
    /// when the path has a character that is special in a URL pattern
    /// (`* : ( ) ? + { } \`), a quote, or a byte outside printable ASCII.
    /// Escaping those would be possible; refusing them keeps the pattern a
    /// plain literal plus one wildcard, at the cost of never offering such
    /// a path as a dictionary.
    #[must_use]
    pub fn for_request_path(path: &str) -> Option<Self> {
        let last_slash = path.rfind('/')?;
        if !path.starts_with('/') {
            return None;
        }
        let (directory, file_name) = path.split_at_checked(last_slash + 1)?;
        let versioned = VersionedName::parse(file_name)?;
        let literal_parts_are_plain = [directory, versioned.prefix(), versioned.suffix()]
            .iter()
            .all(|part| part.bytes().all(is_plain_pattern_byte));
        if !literal_parts_are_plain {
            return None;
        }
        // The pattern holds no `"` or `\`, so it needs no escaping inside a
        // structured-field String.
        let value = format!(
            "match=\"{directory}{}*{}\"",
            versioned.prefix(),
            versioned.suffix()
        );
        HeaderValue::from_str(&value).ok().map(Self)
    }

    /// The full `Use-As-Dictionary` header value, for example
    /// `match="/js/app.*.js"`.
    #[must_use]
    pub const fn use_as_dictionary_value(&self) -> &HeaderValue {
        &self.0
    }
}

const fn is_plain_pattern_byte(byte: u8) -> bool {
    byte.is_ascii_graphic()
        && !matches!(
            byte,
            b'*' | b':' | b'(' | b')' | b'?' | b'+' | b'{' | b'}' | b'\\' | b'"'
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The header value for `path` as text, or `None` when refused.
    fn value_for(path: &str) -> Option<String> {
        MatchPattern::for_request_path(path).map(|pattern| {
            pattern
                .use_as_dictionary_value()
                .to_str()
                .expect("ASCII")
                .to_owned()
        })
    }

    #[test]
    fn match_pattern_replaces_the_version_with_a_wildcard() {
        assert_eq!(
            value_for("/js/app.3f9a1c2b.js").as_deref(),
            Some(r#"match="/js/app.*.js""#)
        );
        assert_eq!(
            value_for("/assets/index-BqR4n2Jd.js").as_deref(),
            Some(r#"match="/assets/index-*.js""#)
        );
        // A percent-encoded path stays percent-encoded (RFC 9842 section
        // 2.1.1 matches on the encoded path).
        assert_eq!(
            value_for("/d%C3%BCsseldorf/app.3f9a1c2b.js").as_deref(),
            Some(r#"match="/d%C3%BCsseldorf/app.*.js""#)
        );
    }

    #[test]
    fn match_pattern_refuses_special_characters_and_plain_names() {
        for path in [
            "/js/app.js",
            "js/app.3f9a1c2b.js",
            "/js:x/app.3f9a1c2b.js",
            "/js(1)/app.3f9a1c2b.js",
            "/js*/app.3f9a1c2b.js",
            "/js\"/app.3f9a1c2b.js",
            "/js\\/app.3f9a1c2b.js",
            "/j s/app.3f9a1c2b.js",
            "/düsseldorf/app.3f9a1c2b.js",
            "",
        ] {
            assert_eq!(MatchPattern::for_request_path(path), None, "{path:?}");
        }
    }

    #[test]
    fn match_pattern_accepts_a_file_at_the_root() {
        assert_eq!(
            value_for("/app.3f9a1c2b.js").as_deref(),
            Some(r#"match="/app.*.js""#)
        );
    }
}
