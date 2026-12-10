//! Recognises versioned asset file names such as `app.3f9a1c2b.js` and
//! builds the `Use-As-Dictionary` match pattern for them.
//!
//! The version token is found by a heuristic. A false positive only makes
//! a client keep a dictionary that no delta is ever built against. A false
//! negative only means the file is never used as a dictionary. Neither
//! changes the bytes a client decodes.

/// Shortest and longest version token accepted. Bundlers emit 8 to 20
/// characters by default; 64 allows a full SHA-256 in hex.
const VERSION_LEN: std::ops::RangeInclusive<usize> = 8..=64;

/// A file name split around its version token:
/// `{prefix}{version}{suffix}`, where `prefix` ends with `.` or `-` and
/// `suffix` starts with `.`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct VersionedName<'a> {
    prefix: &'a str,
    version: &'a str,
    suffix: &'a str,
}

impl<'a> VersionedName<'a> {
    /// Finds the first version token in `file_name`.
    ///
    /// A token sits between a `.` or `-` and the next `.`, is not at the
    /// start of the name, and is followed by at least one more extension.
    /// It is 8 to 64 characters of ASCII letters, digits and `_`, and
    /// contains a digit, or both upper- and lowercase letters, or only the
    /// letters `a` to `f`. Plain words such as `application` or `bundle`
    /// are not tokens.
    #[must_use]
    pub fn parse(file_name: &'a str) -> Option<Self> {
        file_name
            .char_indices()
            .filter(|&(index, character)| index > 0 && matches!(character, '.' | '-'))
            .find_map(|(separator_index, _separator)| {
                let (prefix, after_prefix) = file_name.split_at_checked(separator_index + 1)?;
                let version_len = after_prefix.find(['.', '-'])?;
                let (version, suffix) = after_prefix.split_at_checked(version_len)?;
                let followed_by_extension = suffix.starts_with('.') && suffix.len() > 1;
                (followed_by_extension && is_version_token(version)).then_some(Self {
                    prefix,
                    version,
                    suffix,
                })
            })
    }

    /// The version token, for example `3f9a1c2b`.
    #[must_use]
    pub const fn version(&self) -> &'a str {
        self.version
    }

    /// True when both names differ only in their version token, so one can
    /// serve as the dictionary for the other.
    #[must_use]
    pub fn is_same_asset_as(&self, other: &VersionedName<'_>) -> bool {
        self.prefix == other.prefix && self.suffix == other.suffix
    }
}

fn is_version_token(token: &str) -> bool {
    let allowed = token
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
    let has_digit = token.bytes().any(|byte| byte.is_ascii_digit());
    let mixed_case = token.bytes().any(|byte| byte.is_ascii_uppercase())
        && token.bytes().any(|byte| byte.is_ascii_lowercase());
    let hex_letters_only = token.bytes().all(|byte| matches!(byte, b'a'..=b'f'));
    VERSION_LEN.contains(&token.len()) && allowed && (has_digit || mixed_case || hex_letters_only)
}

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
    /// Escaping those would be possible, but versioned asset paths do not
    /// use them, and refusing keeps the pattern a plain literal plus one
    /// wildcard.
    #[must_use]
    pub fn for_request_path(path: &str) -> Option<Self> {
        let last_slash = path.rfind('/')?;
        if !path.starts_with('/') {
            return None;
        }
        let (directory, file_name) = path.split_at_checked(last_slash + 1)?;
        let versioned = VersionedName::parse(file_name)?;
        let pattern = format!("{directory}{}*{}", versioned.prefix, versioned.suffix);
        let literal_parts_are_plain = [directory, versioned.prefix, versioned.suffix]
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

    fn version_of(file_name: &str) -> Option<&str> {
        VersionedName::parse(file_name).map(|name| name.version())
    }

    #[test]
    fn finds_common_bundler_hashes() {
        // webpack [contenthash]
        assert_eq!(version_of("main.3f9a1c2b.js"), Some("3f9a1c2b"));
        // Create React App chunk
        assert_eq!(version_of("main.3f9a1c2b.chunk.js"), Some("3f9a1c2b"));
        // Vite / Rollup
        assert_eq!(version_of("index-BqR4n2Jd.js"), Some("BqR4n2Jd"));
        // a full SHA-256
        assert_eq!(
            version_of("app.a591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e.css"),
            Some("a591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e")
        );
        // hex letters only
        assert_eq!(version_of("app.deadbeef.js"), Some("deadbeef"));
    }

    #[test]
    fn ignores_plain_names() {
        for file_name in [
            "app.js",
            "application.min.js",
            "bootstrap.bundle.js",
            "jquery-3.7.1.min.js",
            "README",
            "styles.css",
            // the token must be followed by an extension
            "archive.3f9a1c2b",
            "archive.3f9a1c2b.",
            // the token must not start the name, even after a separator
            "3f9a1c2b.js",
            ".3f9a1c2b.js",
            "-3f9a1c2b.js",
            // too short and too long
            "app.3f9a1c2.js",
            &format!("app.{}.js", "a1".repeat(33)),
            // characters outside letters, digits and `_`
            "app.3f9a1c2b%20.js",
        ] {
            assert_eq!(version_of(file_name), None, "{file_name}");
        }
    }

    #[test]
    fn token_length_bounds_are_inclusive() {
        assert_eq!(version_of("app.3f9a1c2b.js"), Some("3f9a1c2b"));
        let longest = "a1".repeat(32);
        assert_eq!(
            version_of(&format!("app.{longest}.js")),
            Some(longest.as_str())
        );
    }

    #[test]
    fn same_asset_means_same_prefix_and_suffix() {
        let current = VersionedName::parse("app.3f9a1c2b.js").expect("versioned");
        let previous = VersionedName::parse("app.0c1d2e3f.js").expect("versioned");
        let other_asset = VersionedName::parse("vendor.0c1d2e3f.js").expect("versioned");
        let other_type = VersionedName::parse("app.0c1d2e3f.css").expect("versioned");
        assert!(current.is_same_asset_as(&previous));
        assert!(!current.is_same_asset_as(&other_asset));
        assert!(!current.is_same_asset_as(&other_type));
    }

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
