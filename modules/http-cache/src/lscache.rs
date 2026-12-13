use std::time::Duration;

use http::header::HeaderName;
use http::{HeaderMap, HeaderValue};

use crate::policy::CacheScope;

#[cfg_attr(
    not(feature = "fuzz"),
    expect(
        unreachable_pub,
        reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
    )
)]
pub const LS_CACHE_CONTROL: HeaderName = HeaderName::from_static("x-litespeed-cache-control");
#[cfg_attr(
    not(feature = "fuzz"),
    expect(
        unreachable_pub,
        reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
    )
)]
pub const LS_TAG: HeaderName = HeaderName::from_static("x-litespeed-tag");
#[cfg_attr(
    not(feature = "fuzz"),
    expect(
        unreachable_pub,
        reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
    )
)]
pub const LS_PURGE: HeaderName = HeaderName::from_static("x-litespeed-purge");
#[cfg_attr(
    not(feature = "fuzz"),
    expect(
        unreachable_pub,
        reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
    )
)]
pub const LS_VARY: HeaderName = HeaderName::from_static("x-litespeed-vary");
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const LS_CACHE: HeaderName = HeaderName::from_static("x-litespeed-cache");
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const LS_COOKIE: HeaderName = HeaderName::from_static("lsc-cookie");

/// Request cookie name prefixes that are always part of the cache key.
///
/// `LiteSpeed` servers recognize any cookie starting with `_lscache_vary` as a
/// vary cookie without explicit configuration. The `_litespeed_vary` prefix is
/// accepted as an alias for the same behavior.
const DEFAULT_VARY_COOKIE_PREFIXES: &[&str] = &["_lscache_vary", "_litespeed_vary"];

/// Whether a request cookie name is an automatic vary cookie.
///
/// Matching is case-sensitive: cookie names are case-sensitive per RFC 6265
/// section 4.1.2, and `LiteSpeed` matches the documented `_lscache_vary` prefix
/// literally.
#[inline]
#[must_use]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn is_default_vary_cookie_name(name: &str) -> bool {
    DEFAULT_VARY_COOKIE_PREFIXES
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

#[derive(Clone, Debug, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each bool records whether one header directive was present; directives combine freely, so there is no state to model as an enum"
)]
#[cfg_attr(
    not(feature = "fuzz"),
    expect(
        unreachable_pub,
        reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
    )
)]
pub struct LiteSpeedCacheControl {
    pub public: bool,
    pub private: bool,
    pub shared: bool,
    pub no_cache: bool,
    pub no_store: bool,
    pub no_vary: bool,
    pub max_age: Option<Duration>,
    pub s_maxage: Option<Duration>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(
    not(feature = "fuzz"),
    expect(
        unreachable_pub,
        reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
    )
)]
pub struct LiteSpeedVary {
    pub cookies: Vec<String>,
    /// Request variable named by `X-LiteSpeed-Vary: value=<name>`.
    ///
    /// Like `LiteSpeed`'s vary environment value, this is a single dimension
    /// (last `value=` wins) resolved per request from `set_var` variables:
    /// the request's cache key embeds the variable's current value (empty
    /// when unset), so e.g. `value=device_class` partitions mobile and
    /// desktop variants. See `build_entry_key`.
    pub value: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopedTag {
    pub scope: CacheScope,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    not(feature = "fuzz"),
    expect(
        unreachable_pub,
        reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
    )
)]
pub enum PurgeSelector {
    All,
    Tag(String),
    Url(String),
    UrlPath(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    not(feature = "fuzz"),
    expect(
        unreachable_pub,
        reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
    )
)]
pub struct PurgeOperation {
    pub scope: CacheScope,
    pub selectors: Vec<PurgeSelector>,
    pub stale: bool,
}

/// The elements of a `LiteSpeed` header line: `separator`-separated, with
/// whitespace (SP, HTAB) around each trimmed and empty ones dropped.
///
/// The `LiteSpeed` headers have no RFC grammar. `LiteSpeed`'s documentation
/// (<https://docs.litespeedtech.com/lscache/devguide/controls/>) defines them
/// as comma-separated lists with no quoting (tags may not contain commas,
/// spaces or quotes), and `X-LiteSpeed-Purge` separates its public and
/// private parts with `;`. So a plain split is the grammar here. The value
/// is read as bytes, so an element that is not UTF-8 is skipped alone
/// instead of hiding every other element on its line.
fn litespeed_elements(value: &[u8], separator: u8) -> impl Iterator<Item = &[u8]> {
    value
        .split(move |&byte| byte == separator)
        .map(ferron_http::field_list::trim_ows)
        .filter(|element| !element.is_empty())
}

fn litespeed_text_elements(value: &[u8], separator: u8) -> impl Iterator<Item = &str> {
    litespeed_elements(value, separator).filter_map(|element| std::str::from_utf8(element).ok())
}

/// A `max-age` or `s-maxage` value: `delta-seconds` (RFC 9111 section
/// 1.2.2), optionally in double quotes, which `LiteSpeed` also skips. Unlike
/// `LiteSpeed`'s `atoi`, trailing characters (`120abc`) make the value
/// invalid, and an invalid value is ignored.
fn litespeed_seconds(value: &[u8]) -> Option<Duration> {
    let value = value
        .strip_prefix(b"\"")
        .and_then(|inner| inner.strip_suffix(b"\""))
        .unwrap_or(value);
    ferron_http::cache_control::delta_seconds(value).map(Duration::from_secs)
}

/// Parses `X-LiteSpeed-Cache-Control`.
///
/// Directive names are case-insensitive, as in `LiteSpeed`'s own parser (`strncasecmp` in `OpenLiteSpeed`'s
/// `CacheCtrl::parse`); unlike it, a name must match whole, so
/// `no-cache-x` is not `no-cache`.
#[must_use]
#[cfg_attr(
    not(feature = "fuzz"),
    expect(
        unreachable_pub,
        reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
    )
)]
pub fn parse_litespeed_cache_control(headers: &HeaderMap) -> Option<LiteSpeedCacheControl> {
    let mut parsed = LiteSpeedCacheControl::default();

    for value in headers.get_all(&LS_CACHE_CONTROL) {
        for directive in litespeed_elements(value.as_bytes(), b',') {
            let (name, argument) = directive
                .iter()
                .position(|&byte| byte == b'=')
                .and_then(|equals| directive.split_at_checked(equals))
                .map_or((directive, None), |(name, rest)| {
                    (
                        ferron_http::field_list::trim_ows(name),
                        rest.get(1..).map(ferron_http::field_list::trim_ows),
                    )
                });
            let is = |expected: &str| name.eq_ignore_ascii_case(expected.as_bytes());
            match argument {
                None if is("public") => parsed.public = true,
                None if is("shared") => parsed.shared = true,
                // `no-vary` drops vary cookies from the cache key, which
                // loosens it, so it counts only without an argument.
                None if is("no-vary") => parsed.no_vary = true,
                // Restrictive directives apply even with an argument.
                _ if is("private") => parsed.private = true,
                _ if is("no-cache") => parsed.no_cache = true,
                _ if is("no-store") => parsed.no_store = true,
                Some(argument) if is("max-age") => {
                    if let Some(seconds) = litespeed_seconds(argument) {
                        parsed.max_age = Some(seconds);
                    }
                }
                Some(argument) if is("s-maxage") => {
                    if let Some(seconds) = litespeed_seconds(argument) {
                        parsed.s_maxage = Some(seconds);
                    }
                }
                _ => {}
            }
        }
    }

    // A field with no recognized directive, such as one that is not UTF-8
    // or holds only unknown or invalid directives, is treated as absent.
    (parsed.decides_policy() || parsed.no_vary).then_some(parsed)
}

impl LiteSpeedCacheControl {
    /// Whether the field holds a directive that decides storage, scope or
    /// lifetime. Only such a field may replace the standard `Cache-Control`
    /// rules under `litespeed_override_cache_control`: a field with only
    /// `no-vary`, or with nothing usable, must leave the origin's `private`,
    /// `no-store` and lifetimes in force.
    pub(crate) const fn decides_policy(&self) -> bool {
        self.public
            || self.private
            || self.shared
            || self.no_cache
            || self.no_store
            || self.max_age.is_some()
            || self.s_maxage.is_some()
    }
}

#[must_use]
#[cfg_attr(
    not(feature = "fuzz"),
    expect(
        unreachable_pub,
        reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
    )
)]
pub fn parse_litespeed_vary(headers: &HeaderMap) -> LiteSpeedVary {
    let mut vary = LiteSpeedVary::default();

    for value in headers.get_all(&LS_VARY) {
        for directive in litespeed_text_elements(value.as_bytes(), b',') {
            if let Some(cookie) = directive.strip_prefix("cookie=") {
                let cookie = cookie.trim();
                if !cookie.is_empty() && !vary.cookies.iter().any(|name| name == cookie) {
                    vary.cookies.push(cookie.to_string());
                }
            } else if let Some(value) = directive.strip_prefix("value=") {
                let value = value.trim();
                if !value.is_empty() {
                    vary.value = Some(value.to_string());
                }
            }
        }
    }

    vary.cookies.sort_unstable();
    vary
}

#[must_use]
#[cfg_attr(
    not(feature = "fuzz"),
    expect(
        unreachable_pub,
        reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
    )
)]
pub fn parse_litespeed_tags(headers: &HeaderMap, response_scope: CacheScope) -> Vec<ScopedTag> {
    let mut tags = Vec::new();

    for value in headers.get_all(&LS_TAG) {
        for token in litespeed_text_elements(value.as_bytes(), b',') {
            let (scope, name) = token
                .strip_prefix("public:")
                .map_or((response_scope, token), |name| {
                    (CacheScope::Public, name.trim())
                });

            if !name.is_empty()
                && !tags
                    .iter()
                    .any(|existing: &ScopedTag| existing.scope == scope && existing.name == name)
            {
                tags.push(ScopedTag {
                    scope,
                    name: name.to_string(),
                });
            }
        }
    }

    tags
}

#[must_use]
#[cfg_attr(
    not(feature = "fuzz"),
    expect(
        unreachable_pub,
        reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
    )
)]
pub fn parse_litespeed_purge(headers: &HeaderMap) -> Vec<PurgeOperation> {
    let mut operations = Vec::new();

    for value in headers.get_all(&LS_PURGE) {
        for segment in value.as_bytes().split(|&byte| byte == b';') {
            let mut scope = CacheScope::Public;
            let mut selectors = Vec::new();
            let mut stale_selectors = Vec::new();
            let mut stale = false;

            for token in litespeed_text_elements(segment, b',') {
                match token {
                    "public" => scope = CacheScope::Public,
                    "private" => scope = CacheScope::Private,
                    "stale" => stale = true,
                    "*" => selectors.push(PurgeSelector::All),
                    _ => {
                        let (token, stale_postfix) = token
                            .strip_suffix("~s")
                            .map_or((token, false), |t| (t, true));
                        let selector = token.strip_prefix("tag=").map_or_else(
                            || {
                                token.strip_prefix("url=").map_or_else(
                                    || PurgeSelector::Tag(token.to_string()),
                                    |url| PurgeSelector::Url(url.trim().to_string()),
                                )
                            },
                            |tag| PurgeSelector::Tag(tag.trim().to_string()),
                        );
                        if stale_postfix {
                            stale_selectors.push(selector);
                        } else {
                            selectors.push(selector);
                        }
                    }
                }
            }

            if !selectors.is_empty() {
                operations.push(PurgeOperation {
                    scope,
                    selectors,
                    stale,
                });
            }
            if !stale_selectors.is_empty() {
                operations.push(PurgeOperation {
                    scope,
                    selectors: stale_selectors,
                    stale: true,
                });
            }
        }
    }

    operations
}

#[inline]
#[must_use]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn collect_lsc_cookies(headers: &HeaderMap) -> Vec<HeaderValue> {
    headers.get_all(&LS_COOKIE).iter().cloned().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_field_with_nothing_usable_is_absent() {
        for line in [
            &b"caf\xe9"[..],
            b"\xff\xfe, x-caf\xe9",
            b"esi=on",
            b"max-age=soon, s-maxage=+1",
            b" , ,",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(&LS_CACHE_CONTROL, HeaderValue::from_bytes(line).unwrap());
            assert!(
                parse_litespeed_cache_control(&headers).is_none(),
                "{line:?}"
            );
        }
        // `no-vary` alone is kept, but decides no policy.
        let control = ls_control(b"no-vary");
        assert!(control.no_vary && !control.decides_policy());
        assert!(ls_control(b"x-caf\xe9, max-age=60").decides_policy());
    }

    #[test]
    fn no_vary_with_an_argument_keeps_the_vary_cookies() {
        // `no-vary` loosens the cache key, so only the bare directive counts.
        for line in [
            &b"public, no-vary=0"[..],
            b"public, no-vary=\"\"",
            b"public, NO-VARY=on",
        ] {
            assert!(!ls_control(line).no_vary, "{line:?}");
        }
        assert!(ls_control(b"public, NO-VARY").no_vary);
    }

    fn ls_control(line: &[u8]) -> LiteSpeedCacheControl {
        parsed_ls_control(line).unwrap()
    }

    fn parsed_ls_control(line: &[u8]) -> Option<LiteSpeedCacheControl> {
        let mut headers = HeaderMap::new();
        headers.insert(&LS_CACHE_CONTROL, HeaderValue::from_bytes(line).unwrap());
        parse_litespeed_cache_control(&headers)
    }

    #[test]
    fn a_non_utf8_element_does_not_hide_the_rest_of_the_line() {
        let control = ls_control(b"public, x-caf\xe9, no-store");
        assert!(control.public && control.no_store);

        let mut headers = HeaderMap::new();
        headers.insert(&LS_TAG, HeaderValue::from_bytes(b"a,caf\xe9,b").unwrap());
        let tags: Vec<_> = parse_litespeed_tags(&headers, CacheScope::Public)
            .into_iter()
            .map(|tag| tag.name)
            .collect();
        assert_eq!(tags, ["a", "b"]);

        let mut headers = HeaderMap::new();
        headers.insert(
            &LS_PURGE,
            HeaderValue::from_bytes(b"tag=caf\xe9,tag=a").unwrap(),
        );
        let purge = parse_litespeed_purge(&headers);
        assert_eq!(purge[0].selectors, [PurgeSelector::Tag("a".to_owned())]);
    }

    #[test]
    fn litespeed_directive_names_are_case_insensitive() {
        // As in OpenLiteSpeed's CacheCtrl::parse (strncasecmp).
        let control = ls_control(b"Public, NO-STORE, Max-Age=60");
        assert!(control.public && control.no_store);
        assert_eq!(control.max_age, Some(Duration::from_secs(60)));
        // Names match whole, not as prefixes.
        assert!(parsed_ls_control(b"no-cache-x, no-storeable").is_none());
    }

    #[test]
    fn litespeed_max_age_is_delta_seconds() {
        assert_eq!(
            ls_control(b"max-age=\"60\"").max_age,
            Some(Duration::from_secs(60))
        );
        assert_eq!(
            ls_control(b"max-age = 60").max_age,
            Some(Duration::from_secs(60))
        );
        assert_eq!(
            ls_control(b"s-maxage=99999999999999999999").s_maxage,
            Some(Duration::from_secs(2_147_483_648))
        );
        for invalid in [
            &b"max-age=+60"[..],
            b"max-age=120abc",
            b"max-age=-5",
            b"max-age=",
        ] {
            assert!(parsed_ls_control(invalid).is_none(), "{invalid:?}");
        }
    }

    #[test]
    fn litespeed_public_with_an_argument_is_ignored_but_restrictions_are_not() {
        let control = ls_control(b"public=no, no-store=1, private=x");
        assert!(!control.public);
        assert!(control.no_store && control.private);
    }

    #[test]
    fn parses_vary() {
        let mut headers = HeaderMap::new();
        headers.insert(
            &LS_VARY,
            HeaderValue::from_static("cookie=currency,value=mobile"),
        );
        let vary = parse_litespeed_vary(&headers);
        assert_eq!(vary.cookies, vec!["currency".to_string()]);
        assert_eq!(vary.value.as_deref(), Some("mobile"));
    }

    #[test]
    fn parses_purge() {
        let mut headers = HeaderMap::new();
        headers.insert(
            &LS_PURGE,
            HeaderValue::from_static("public,tag=listing;private,url=/account"),
        );
        let purge = parse_litespeed_purge(&headers);
        assert_eq!(purge.len(), 2);
        assert_eq!(purge[0].scope, CacheScope::Public);
        assert_eq!(purge[1].scope, CacheScope::Private);
    }

    #[test]
    fn empty_header_values_produce_defaults() {
        let headers = HeaderMap::new();
        assert!(parse_litespeed_cache_control(&headers).is_none());
        assert_eq!(parse_litespeed_vary(&headers).cookies.len(), 0);
        assert_eq!(parse_litespeed_tags(&headers, CacheScope::Public).len(), 0);
        assert_eq!(parse_litespeed_purge(&headers).len(), 0);
    }

    #[test]
    fn purge_double_semicolon() {
        let mut headers = HeaderMap::new();
        headers.insert(&LS_PURGE, HeaderValue::from_static("tag=a;;tag=b"));
        let purge = parse_litespeed_purge(&headers);
        // Empty segment between ;; produces no operation
        assert_eq!(purge.len(), 2);
    }

    #[test]
    fn purge_mixed_scope_on_same_segment() {
        let mut headers = HeaderMap::new();
        headers.insert(
            &LS_PURGE,
            HeaderValue::from_static("private,public,tag=foo"),
        );
        let purge = parse_litespeed_purge(&headers);
        // Last scope wins for the segment: public
        assert_eq!(purge.len(), 1);
        assert_eq!(purge[0].scope, CacheScope::Public);
    }

    #[test]
    fn purge_bare_token_falls_back_to_tag() {
        let mut headers = HeaderMap::new();
        headers.insert(&LS_PURGE, HeaderValue::from_static("some-unknown-token"));
        let purge = parse_litespeed_purge(&headers);
        assert_eq!(purge.len(), 1);
        assert_eq!(purge[0].selectors.len(), 1);
        match &purge[0].selectors[0] {
            PurgeSelector::Tag(t) => assert_eq!(t, "some-unknown-token"),
            PurgeSelector::All | PurgeSelector::Url(_) | PurgeSelector::UrlPath(_) => {
                panic!("expected Tag selector for bare token")
            }
        }
    }

    #[test]
    fn tags_dedup_by_scope_and_name() {
        let mut headers = HeaderMap::new();
        headers.insert(&LS_TAG, HeaderValue::from_static("tag-a, tag-a, tag-b"));
        let tags = parse_litespeed_tags(&headers, CacheScope::Public);
        assert_eq!(tags.len(), 2);
        assert_eq!(tags[0].name, "tag-a");
        assert_eq!(tags[1].name, "tag-b");
    }

    #[test]
    fn tags_public_prefix_overrides_scope() {
        let mut headers = HeaderMap::new();
        headers.insert(
            &LS_TAG,
            HeaderValue::from_static("public:shared-tag, private-tag"),
        );
        let tags = parse_litespeed_tags(&headers, CacheScope::Private);
        assert_eq!(tags.len(), 2);
        assert_eq!(tags[0].scope, CacheScope::Public);
        assert_eq!(tags[0].name, "shared-tag");
        assert_eq!(tags[1].scope, CacheScope::Private);
        assert_eq!(tags[1].name, "private-tag");
    }

    #[test]
    fn tags_empty_token_skipped() {
        let mut headers = HeaderMap::new();
        headers.insert(&LS_TAG, HeaderValue::from_static("tag-a,,tag-b"));
        let tags = parse_litespeed_tags(&headers, CacheScope::Public);
        assert_eq!(tags.len(), 2);
    }

    #[test]
    fn vary_cookies_dedup_and_sorted() {
        let mut headers = HeaderMap::new();
        headers.insert(
            &LS_VARY,
            HeaderValue::from_static("cookie=z, cookie=a, cookie=a"),
        );
        let vary = parse_litespeed_vary(&headers);
        assert_eq!(vary.cookies, vec!["a", "z"]);
    }

    #[test]
    fn vary_empty_cookie_value_skipped() {
        let mut headers = HeaderMap::new();
        headers.insert(&LS_VARY, HeaderValue::from_static("cookie="));
        let vary = parse_litespeed_vary(&headers);
        assert_eq!(vary.cookies, [] as [String; 0]);
    }

    #[test]
    fn vary_value_no_trim_issue() {
        let mut headers = HeaderMap::new();
        headers.insert(&LS_VARY, HeaderValue::from_static("value= desktop"));
        let vary = parse_litespeed_vary(&headers);
        // value= is stripped and remaining content is trimmed then stored
        assert_eq!(vary.value.as_deref(), Some("desktop"));
    }

    #[test]
    fn default_vary_cookie_names_match_documented_prefix() {
        assert!(is_default_vary_cookie_name("_lscache_vary"));
        assert!(is_default_vary_cookie_name("_lscache_vary_login"));
        assert!(is_default_vary_cookie_name("_litespeed_vary"));
        assert!(is_default_vary_cookie_name("_litespeed_vary_foo"));
        assert!(!is_default_vary_cookie_name("session"));
        assert!(!is_default_vary_cookie_name("_lscache"));
        assert!(!is_default_vary_cookie_name("x_lscache_vary"));
        // Cookie names are case-sensitive, so the uppercase prefix is not a match.
        assert!(!is_default_vary_cookie_name("_LSCACHE_VARY"));
    }

    #[test]
    fn lscache_control_parses_multiple_headers() {
        let mut headers = HeaderMap::new();
        headers.append(
            &LS_CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=120"),
        );
        headers.append(&LS_CACHE_CONTROL, HeaderValue::from_static("no-vary"));
        let cc = parse_litespeed_cache_control(&headers).expect("should parse");
        assert!(cc.public);
        assert!(cc.no_vary);
        assert_eq!(cc.max_age, Some(Duration::from_secs(120)));
    }

    #[test]
    fn purge_with_stale_flag() {
        let mut headers = HeaderMap::new();
        headers.insert(
            &LS_PURGE,
            HeaderValue::from_static("public,stale,tag=listing"),
        );
        let purge = parse_litespeed_purge(&headers);
        assert_eq!(purge.len(), 1);
        assert!(purge[0].stale);
        assert_eq!(purge[0].scope, CacheScope::Public);
    }

    #[test]
    fn purge_all_selector_with_tag() {
        let mut headers = HeaderMap::new();
        headers.insert(&LS_PURGE, HeaderValue::from_static("*,tag=foo"));
        let purge = parse_litespeed_purge(&headers);
        assert_eq!(purge.len(), 1);
        assert_eq!(purge[0].selectors.len(), 2);
    }
}
