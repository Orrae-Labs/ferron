//! `Use-As-Dictionary` `match` patterns (RFC 9842 section 2.1.1).

use crate::VersionedName;

/// A `Use-As-Dictionary` `match` value (RFC 9842 section 2.1.1) that matches
/// every version of one asset in one directory.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MatchPattern(String);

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
        let pattern = format!("{directory}{}*{}", versioned.prefix(), versioned.suffix());
        let literal_parts_are_plain = [directory, versioned.prefix(), versioned.suffix()]
            .iter()
            .all(|part| part.bytes().all(is_plain_pattern_byte));
        literal_parts_are_plain.then_some(Self(pattern))
    }

    /// The pattern text, for example `/js/app.*.js`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The full `Use-As-Dictionary` header value: `match="<pattern>"`.
    ///
    /// The pattern holds no `"` or `\`, so it needs no escaping inside a
    /// structured-field String.
    #[must_use]
    pub fn use_as_dictionary_value(&self) -> String {
        format!("match=\"{}\"", self.0)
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

    #[test]
    fn match_pattern_replaces_the_version_with_a_wildcard() {
        let pattern = MatchPattern::for_request_path("/js/app.3f9a1c2b.js").expect("versioned");
        assert_eq!(pattern.as_str(), "/js/app.*.js");
        assert_eq!(pattern.use_as_dictionary_value(), r#"match="/js/app.*.js""#);
        assert_eq!(
            MatchPattern::for_request_path("/assets/index-BqR4n2Jd.js")
                .map(|pattern| pattern.as_str().to_owned()),
            Some("/assets/index-*.js".to_owned())
        );
        // A percent-encoded path stays percent-encoded (RFC 9842 section
        // 2.1.1 matches on the encoded path).
        assert_eq!(
            MatchPattern::for_request_path("/d%C3%BCsseldorf/app.3f9a1c2b.js")
                .map(|pattern| pattern.as_str().to_owned()),
            Some("/d%C3%BCsseldorf/app.*.js".to_owned())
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
            MatchPattern::for_request_path("/app.3f9a1c2b.js")
                .map(|pattern| pattern.as_str().to_owned()),
            Some("/app.*.js".to_owned())
        );
    }
}
