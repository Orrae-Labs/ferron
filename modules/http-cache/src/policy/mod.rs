use std::time::Duration;

use ferron_http::cache_control;
use http::{header, HeaderMap, StatusCode};

use crate::lscache::LiteSpeedCacheControl;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CacheScope {
    Public,
    Private,
}

impl CacheScope {
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Private => "private",
        }
    }
}

#[derive(Clone, Debug, Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct RequestCachePolicy {
    pub allow_lookup: bool,
    pub allow_store: bool,
    /// `max-age` request directive: the stored response must be at most this
    /// old to be served without revalidation.
    pub max_age: Option<Duration>,
    /// `min-fresh` request directive: at least this much freshness must remain.
    pub min_fresh: Option<Duration>,
    /// `only-if-cached` request directive: do not contact the origin.
    pub only_if_cached: bool,
    pub reason: &'static str,
}

impl ResponseCacheDecision {
    /// A decision not to store the response, for `reason`.
    pub(crate) const fn reject(reason: &'static str) -> Self {
        Self {
            store: false,
            scope: None,
            ttl: None,
            stale_while_revalidate: None,
            stale_if_error: None,
            must_revalidate: false,
            no_cache_field_names: Vec::new(),
            reason,
        }
    }
}

#[derive(Clone, Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ResponseCacheDecision {
    pub store: bool,
    pub scope: Option<CacheScope>,
    pub ttl: Option<Duration>,
    pub stale_while_revalidate: Option<Duration>,
    pub stale_if_error: Option<Duration>,
    pub must_revalidate: bool,
    /// Field names listed in a `no-cache="field-names"` directive. The response
    /// may be stored, but the stored entry must not include these fields.
    pub no_cache_field_names: Vec<String>,
    pub reason: &'static str,
}

#[derive(Clone, Debug, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each bool records whether one Cache-Control directive was present; directives combine freely, so there is no state to model as an enum"
)]
struct StandardCacheControl {
    public: bool,
    private: bool,
    no_cache: bool,
    no_store: bool,
    max_age: Option<Duration>,
    s_maxage: Option<Duration>,
    stale_while_revalidate: Option<Duration>,
    stale_if_error: Option<Duration>,
    must_revalidate: bool,
    proxy_revalidate: bool,
    no_cache_field_names: Vec<String>,
    /// Whether the response explicitly allows a shared cache to store it
    /// for a request with `Authorization` and reuse it for later requests
    /// (RFC 9111 section 3.5):
    /// a well-formed `must-revalidate`, `public` or `s-maxage`, the only
    /// directives that section lists. `proxy-revalidate` is not one: it
    /// only restricts reuse once the response is stale (section 5.2.2.8).
    /// Malformed forms still restrict caching through the fields above, but
    /// never grant this permission.
    shared_cache_permitted: bool,
    /// Whether the first `s-maxage` is valid `delta-seconds`. An invalid
    /// one still sets `s_maxage` to zero (stale), but does not make the
    /// response public.
    s_maxage_valid: bool,
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn parse_request_policy(headers: &HeaderMap) -> RequestCachePolicy {
    let cache_control =
        cache_control::CacheControl::parse_lines(headers.get_all(header::CACHE_CONTROL));
    let directives = cache_control.directives();

    // With more than one value for a directive, the first occurrence is
    // used, as RFC 9111 section 4.2.1 does for response lifetimes. An invalid
    // `max-age` asks for nothing older than zero seconds, the restrictive
    // reading.
    let max_age = first_lifetime(directives, "max-age");
    let min_fresh = first_delta_seconds(directives, "min-fresh");
    let only_if_cached = has_directive(directives, "only-if-cached");
    // `no-transform` is accepted and has no effect: Ferron never transforms
    // stored responses. `max-stale` is not supported; without it, stale
    // responses are not served to the request, which RFC 9111 allows.

    // `Pragma: no-cache` asks for revalidation, as Ferron has always
    // honored it, even next to `Cache-Control`: revalidating is always
    // allowed. RFC 9111 section 5.4 deprecates Pragma and no longer gives it
    // a grammar or any rule; `no-cache` has the form of a cache directive,
    // so the `Cache-Control` parser reads it, on every line.
    let pragma = cache_control::CacheControl::parse_lines(headers.get_all(header::PRAGMA));
    let pragma_no_cache = has_directive(pragma.directives(), "no-cache");

    if cache_control.has_unread_rest() {
        // An unclosed quoted string hid the rest of a line, which may have
        // held `no-store` or `no-cache`: revalidate, and store nothing.
        return RequestCachePolicy {
            allow_lookup: true,
            allow_store: false,
            max_age,
            min_fresh,
            only_if_cached,
            reason: "request-revalidation",
        };
    }

    if has_directive(directives, "no-store") {
        // RFC 9111 section 5.2.1.5: request `no-store` forbids storing the
        // request and its response, but does not forbid serving a stored
        // response.
        return RequestCachePolicy {
            allow_lookup: true,
            allow_store: false,
            max_age,
            min_fresh,
            only_if_cached,
            reason: "request-no-store",
        };
    }

    if has_directive(directives, "no-cache") || max_age == Some(Duration::ZERO) || pragma_no_cache {
        return RequestCachePolicy {
            allow_lookup: true,
            allow_store: true,
            max_age,
            min_fresh,
            only_if_cached,
            reason: "request-revalidation",
        };
    }

    RequestCachePolicy {
        allow_lookup: true,
        allow_store: true,
        max_age,
        min_fresh,
        only_if_cached,
        reason: "eligible",
    }
}

/// Whether a stored response with the given age and TTL satisfies the request's
/// `max-age` and `min-fresh` directives.
///
/// RFC 9111 sections 5.2.1.3 and 5.2.1.7: the cache must not use the stored
/// response unless its age is at most `max-age` and at least `min-fresh`
/// seconds of freshness remain.
#[must_use]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn satisfies_freshness_constraints(
    policy: &RequestCachePolicy,
    age: Duration,
    ttl: Duration,
) -> bool {
    if let Some(max_age) = policy.max_age {
        if age > max_age {
            return false;
        }
    }
    if let Some(min_fresh) = policy.min_fresh {
        let remaining = ttl.saturating_sub(age);
        if remaining < min_fresh {
            return false;
        }
    }
    true
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn evaluate_response_policy(
    status: StatusCode,
    headers: &HeaderMap,
    has_authorization: bool,
    has_set_cookie: bool,
    ls_control: Option<&LiteSpeedCacheControl>,
    litespeed_override_cache_control: bool,
) -> ResponseCacheDecision {
    let standard = parse_standard_cache_control(headers);
    // Only a LiteSpeed field that decides policy replaces the standard rules;
    // otherwise the origin's `private`, `no-store` and lifetimes stay.
    let litespeed_overrides_response_policy = litespeed_override_cache_control
        && ls_control.is_some_and(LiteSpeedCacheControl::decides_policy);

    if (!litespeed_overrides_response_policy && standard.no_store)
        || ls_control.is_some_and(|control| control.no_store)
    {
        return ResponseCacheDecision::reject("response-no-store");
    }

    if (!litespeed_overrides_response_policy && standard.no_cache)
        || ls_control.is_some_and(|control| control.no_cache)
    {
        return ResponseCacheDecision::reject("response-no-cache");
    }

    // LiteSpeed headers drive the scope only when they override the policy.
    // Without the override flag, they may still reject storage (no-store /
    // no-cache), but they must not decide scope or TTL.
    let explicit_private = (litespeed_overrides_response_policy
        && ls_control.is_some_and(|control| control.private))
        || (!litespeed_overrides_response_policy && standard.private);
    let explicit_public = (litespeed_overrides_response_policy
        && ls_control.is_some_and(|control| control.public || control.shared))
        || (!litespeed_overrides_response_policy && (standard.public || standard.s_maxage_valid));

    let scope = if explicit_private {
        CacheScope::Private
    } else if explicit_public || cacheable_by_default(status) {
        CacheScope::Public
    } else {
        return ResponseCacheDecision::reject("not-cacheable");
    };

    // RFC 9111 section 3.5: a shared cache may store a response to an
    // authorized request only when the response explicitly authorizes it.
    let shared_cache_authorized =
        shared_cache_authorized(&standard, ls_control, litespeed_overrides_response_policy);

    if has_authorization && scope == CacheScope::Public && !shared_cache_authorized {
        return ResponseCacheDecision::reject("authorization-public");
    }

    if scope == CacheScope::Public && has_set_cookie {
        return ResponseCacheDecision::reject("public-set-cookie");
    }

    let Some(ttl) = choose_ttl(
        scope,
        headers,
        &standard,
        ls_control,
        litespeed_overrides_response_policy,
    ) else {
        return ResponseCacheDecision::reject("zero-ttl");
    };

    let must_revalidate =
        standard.must_revalidate || standard.proxy_revalidate || standard.s_maxage.is_some();

    ResponseCacheDecision {
        store: true,
        scope: Some(scope),
        ttl: Some(ttl),
        stale_while_revalidate: standard.stale_while_revalidate,
        stale_if_error: standard.stale_if_error,
        must_revalidate,
        no_cache_field_names: standard.no_cache_field_names,
        reason: "storable",
    }
}

/// The response directives of RFC 9111 section 5.2.2 that Ferron uses.
///
/// Directives are used in two ways, and malformed forms only count for one:
///
/// - As restrictions (`no-store`, `no-cache`, `private`, `must-revalidate`,
///   `proxy-revalidate`, `s-maxage`), a directive counts even with an
///   argument it does not define or an invalid value, since ignoring it
///   could store or serve what the origin forbade.
/// - As permissions (`public`, and the RFC 9111 section 3.5 permission to
///   store a response to an authorized request), only the well-formed
///   directive counts: `public` and `must-revalidate` take no argument
///   (sections 5.2.2.2 and 5.2.2.9), and `s-maxage` takes `delta-seconds`
///   (section 5.2.2.10). A malformed one is an
///   unrecognized directive for this purpose (section 5.2.3).
fn parse_standard_cache_control(headers: &HeaderMap) -> StandardCacheControl {
    let field = cache_control::CacheControl::parse_lines(headers.get_all(header::CACHE_CONTROL));
    let directives = field.directives();
    let mut parsed = StandardCacheControl {
        public: directives
            .iter()
            .any(|directive| directive.is("public") && directive.argument().is_none()),
        // RFC 9111 section 5.2.2.7: the qualified form, `private="field"`,
        // lets a shared cache store the rest of the response. Ferron treats
        // it as unqualified, which is always allowed and never leaks the
        // listed fields.
        private: has_directive(directives, "private"),
        // An unclosed quoted string hid the rest of a line, which may have
        // held `private` or `no-store`. A shared cache must not store a
        // `private` response (RFC 9111 section 5.2.2.7), so the response is
        // not stored at all.
        no_store: has_directive(directives, "no-store") || field.has_unread_rest(),
        must_revalidate: has_directive(directives, "must-revalidate"),
        proxy_revalidate: has_directive(directives, "proxy-revalidate"),
        max_age: first_lifetime(directives, "max-age"),
        s_maxage: first_lifetime(directives, "s-maxage"),
        stale_while_revalidate: first_delta_seconds(directives, "stale-while-revalidate"),
        stale_if_error: first_delta_seconds(directives, "stale-if-error"),
        ..StandardCacheControl::default()
    };
    let bare = |name: &str| {
        directives
            .iter()
            .any(|directive| directive.is(name) && directive.argument().is_none())
    };
    parsed.s_maxage_valid = directives
        .iter()
        .find(|directive| directive.is("s-maxage"))
        .is_some_and(|directive| directive.delta_seconds().is_some());
    // RFC 9111 section 3.5 names exactly these three.
    parsed.shared_cache_permitted =
        parsed.public || bare("must-revalidate") || parsed.s_maxage_valid;
    // RFC 9111 section 5.2.2.4: `no-cache` with a list of field names lets
    // the response be stored without those fields. The argument is usually a
    // quoted string, but the token form is valid for one name. An argument
    // that names no field (`no-cache=""`) means unqualified `no-cache`.
    for directive in directives
        .iter()
        .filter(|directive| directive.is("no-cache"))
    {
        let names = directive
            .argument()
            .map_or_else(Vec::new, cache_control::field_names);
        // Omitting a field the stored body can't be read without would
        // serve a different representation: compressed bytes labeled as
        // identity, or content with no media type. Section 5.2.2.4 notes
        // caches often treat the qualified form as unqualified, which is
        // always allowed, so do that here.
        if names.is_empty()
            || names.iter().any(|name| {
                CONTENT_DEFINING_FIELDS
                    .iter()
                    .any(|field| name.eq_ignore_ascii_case(field.as_bytes()))
            })
        {
            parsed.no_cache = true;
        } else {
            parsed.no_cache_field_names.extend(
                names
                    .into_iter()
                    .map(|name| String::from_utf8_lossy(name).to_ascii_lowercase()),
            );
        }
    }
    parsed
}

/// Fields that `no-cache="..."` can't remove from a stored response
/// without changing what its body means: `Content-Encoding` and
/// `Content-Type` (RFC 9110 sections 8.4 and 8.3), `Content-Range` (a
/// `206` must carry it, section 15.3.7) and `Vary` (a downstream cache
/// would key the response on too few fields, section 12.5.5).
const CONTENT_DEFINING_FIELDS: [&str; 4] =
    ["content-encoding", "content-type", "content-range", "vary"];

fn has_directive(directives: &[cache_control::Directive<'_>], name: &str) -> bool {
    directives.iter().any(|directive| directive.is(name))
}

/// A freshness lifetime directive (`max-age`, `s-maxage`): the value of
/// its first occurrence (RFC 9111 section 4.2.1). A first occurrence with a
/// missing or invalid argument, such as `max-age=1.5`, gives zero, so the
/// response is stale, as that section encourages; it does not fall back to
/// a later occurrence, `Expires` or the heuristic.
fn first_lifetime(directives: &[cache_control::Directive<'_>], name: &str) -> Option<Duration> {
    let directive = directives.iter().find(|directive| directive.is(name))?;
    Some(Duration::from_secs(directive.delta_seconds().unwrap_or(0)))
}

/// The `delta-seconds` value of the first `name` directive. A first
/// occurrence whose argument is missing or not `delta-seconds` gives `None`
/// rather than falling back to a later one. Used for directives whose
/// absence is the restrictive reading: `stale-while-revalidate` and
/// `stale-if-error` grant leeway, and `min-fresh` cannot be guessed.
fn first_delta_seconds(
    directives: &[cache_control::Directive<'_>],
    name: &str,
) -> Option<Duration> {
    directives
        .iter()
        .find(|directive| directive.is(name))?
        .delta_seconds()
        .map(Duration::from_secs)
}

fn choose_ttl(
    scope: CacheScope,
    headers: &HeaderMap,
    standard: &StandardCacheControl,
    ls_control: Option<&LiteSpeedCacheControl>,
    litespeed_overrides_response_policy: bool,
) -> Option<Duration> {
    // RFC 9111 section 4.2.1: freshness lifetime is the FIRST applicable directive,
    // not the minimum of all candidates. A shared cache uses, in order:
    // s-maxage, max-age, Expires-Date, then the heuristic.
    // `None` signals that no freshness lifetime can be derived (not storable).
    if litespeed_overrides_response_policy {
        // LiteSpeed headers fully replace standard Cache-Control.
        if scope == CacheScope::Public {
            if let Some(ttl) = ls_control.and_then(|control| control.s_maxage) {
                return Some(ttl);
            }
        }

        if let Some(ttl) = ls_control.and_then(|control| control.max_age) {
            return Some(ttl);
        }
    }

    // Standard Cache-Control is the authority. LiteSpeed headers act only as
    // a fallback when they override the policy; otherwise they never drive TTL.
    if scope == CacheScope::Public {
        if let Some(ttl) = standard.s_maxage {
            return Some(ttl);
        }
    }

    if let Some(ttl) = standard.max_age {
        return Some(ttl);
    }

    if let Some(ttl) = expires_delta(headers) {
        return Some(ttl);
    }

    // Ferron's choice, not an RFC requirement: with must-revalidate,
    // proxy-revalidate or s-maxage and no explicit lifetime, no heuristic
    // lifetime is generated (RFC 9111 section 4.2.2 would allow one), so the
    // response is not stored. The origin asked for revalidation but gave no
    // freshness, so a guessed lifetime is not used. This also suppresses the
    // LiteSpeed fallback, which would otherwise generate a lifetime the
    // origin did not authorize.
    if standard.must_revalidate || standard.proxy_revalidate || standard.s_maxage.is_some() {
        return None;
    }

    if litespeed_overrides_response_policy {
        // LSCache (as originally implemented by LiteSpeed) does NOT cache the
        // response unless cache headers are set. So do the same for the LSCache
        // compatiblility layer.
        None
    } else {
        last_modified_delta(headers)
    }
}

/// Recalculate freshness parameters from updated headers during 304 revalidation.
///
/// Per RFC 9111 section 4.3.4, the stored response's freshness must be updated
/// from the 304 response's headers. This function re-parses Cache-Control (and
/// optionally `LiteSpeed` Cache-Control) from the merged headers and returns
/// the new TTL, stale-while-revalidate, stale-if-error, and must-revalidate.
/// Whether a stored response may answer a request with `Authorization`
/// (RFC 9111 section 3.5). A shared cache must not use a stored response
/// for such a request unless the response has `must-revalidate`, `public`
/// or `s-maxage`, the same directives that let it store one.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn permits_authorized_reuse(
    headers: &HeaderMap,
    ls_control: Option<&LiteSpeedCacheControl>,
    litespeed_override_cache_control: bool,
) -> bool {
    let litespeed_overrides = litespeed_override_cache_control
        && ls_control.is_some_and(LiteSpeedCacheControl::decides_policy);
    shared_cache_authorized(
        &parse_standard_cache_control(headers),
        ls_control,
        litespeed_overrides,
    )
}

/// RFC 9111 section 3.5 names `must-revalidate`, `public` and `s-maxage`.
/// `proxy-revalidate` is not one of them: it only forbids reusing a stale
/// response without validation (section 5.2.2.8). When
/// `X-LiteSpeed-Cache-Control` overrides the policy, only its scope
/// directives count; standard directives are ignored.
fn shared_cache_authorized(
    standard: &StandardCacheControl,
    ls_control: Option<&LiteSpeedCacheControl>,
    litespeed_overrides: bool,
) -> bool {
    if litespeed_overrides {
        ls_control.is_some_and(|control| control.public || control.shared)
    } else {
        standard.shared_cache_permitted
    }
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn recalculate_freshness(
    scope: CacheScope,
    headers: &HeaderMap,
    ls_control: Option<&LiteSpeedCacheControl>,
    litespeed_override_cache_control: bool,
) -> (Duration, Option<Duration>, Option<Duration>, bool) {
    let standard = parse_standard_cache_control(headers);
    let litespeed_overrides = litespeed_override_cache_control
        && ls_control.is_some_and(LiteSpeedCacheControl::decides_policy);

    // A stored entry whose merged headers carry no explicit freshness (for
    // example must-revalidate without a lifetime) becomes perpetually stale:
    // it stays stored but must revalidate on every request.
    let ttl = choose_ttl(scope, headers, &standard, ls_control, litespeed_overrides)
        .unwrap_or(Duration::ZERO);

    let must_revalidate =
        standard.must_revalidate || standard.proxy_revalidate || standard.s_maxage.is_some();

    (
        ttl,
        standard.stale_while_revalidate,
        standard.stale_if_error,
        must_revalidate,
    )
}

/// Remove the fields listed in a `no-cache="field-names"` directive from the
/// stored entry's headers.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn strip_no_cache_fields(headers: &mut HeaderMap, field_names: &[String]) {
    for field_name in field_names {
        if let Ok(name) = http::header::HeaderName::from_bytes(field_name.as_bytes()) {
            headers.remove(name);
        }
    }
}

#[inline]
fn expires_delta(headers: &HeaderMap) -> Option<Duration> {
    let expires = headers.get(header::EXPIRES)?.to_str().ok()?;
    let expires_at = httpdate::parse_http_date(expires).ok()?;
    let date = headers
        .get(header::DATE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| httpdate::parse_http_date(value).ok())
        .unwrap_or_else(std::time::SystemTime::now);

    Some(expires_at.duration_since(date).unwrap_or(Duration::ZERO))
}

fn last_modified_delta(headers: &HeaderMap) -> Option<Duration> {
    // RFC 9111 permits caches to use heuristic freshness to estimate how long the content
    // is valid. This is typically calculated as 10% of the time since the resource was
    // last modified (if a `Last-Modified` date is present).
    //
    // So let's do that here as well.
    let last_modified = headers.get(header::LAST_MODIFIED)?.to_str().ok()?;
    let date = headers
        .get(header::DATE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| httpdate::parse_http_date(value).ok())
        .unwrap_or_else(std::time::SystemTime::now);

    Some(
        date.duration_since(httpdate::parse_http_date(last_modified).unwrap_or(date))
            .map_or(Duration::ZERO, |delta| delta / 10),
    )
}

#[inline]
const fn cacheable_by_default(status: StatusCode) -> bool {
    matches!(
        status.as_u16(),
        200 | 203 | 204 | 206 | 300 | 301 | 308 | 404 | 405 | 410 | 414 | 501
    )
}

#[cfg(test)]
mod tests;
