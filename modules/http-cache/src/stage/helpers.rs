use std::net::IpAddr;

use cidr::IpCidr;
use ferron_http::entity_tag::{EntityTag, EntityTagCondition};
use http::{HeaderMap, HeaderValue, Method, header};

use crate::config::{CacheConfig, CacheZoneId, has_host_max_entries};

use super::purge::PURGE_SECRET_HEADER;

/// Current configuration generation, bumped on every config reload.
#[inline]
pub(super) fn active_config_generation() -> u64 {
    ferron_core::admin::ADMIN_METRICS
        .reload_metrics
        .read()
        .active_generation
}

/// Whether a fresh cached representation satisfies the client's conditional
/// request headers, so the cache can answer `304 Not Modified` locally
/// without an upstream round trip.
///
/// RFC 9110 sections 13.1.2, 13.1.3 and 13.2.2:
/// - `If-None-Match` takes precedence: when present, `If-Modified-Since` is
///   ignored. It matches with weak comparison (section 8.8.3.2), and `*`
///   matches any stored representation. Every field line is read, and an
///   opaque tag may hold a comma. An invalid field never matches, so the
///   client gets the full representation, which is always correct.
/// - `If-Modified-Since` applies only to GET and HEAD, and is ignored unless
///   it is a single valid HTTP-date.
pub(super) fn client_conditionals_indicate_not_modified(
    method: &Method,
    request_headers: &HeaderMap,
    etag: Option<&HeaderValue>,
    last_modified: Option<&HeaderValue>,
) -> bool {
    if request_headers.contains_key(header::IF_NONE_MATCH) {
        // An invalid list matches nothing, so the client gets the full
        // representation. `parse_lines` reports that as `Err`.
        let Ok(Some(condition)) =
            EntityTagCondition::parse_lines(request_headers.get_all(header::IF_NONE_MATCH))
        else {
            return false;
        };
        let stored = etag.and_then(|etag| EntityTag::parse(etag.as_bytes()));
        return match condition {
            EntityTagCondition::Any => true,
            EntityTagCondition::Tags(_) => {
                condition.matches_weak(stored.as_ref().map(EntityTag::opaque))
            }
        };
    }

    if method != Method::GET && method != Method::HEAD {
        return false;
    }
    let mut if_modified_since = request_headers.get_all(header::IF_MODIFIED_SINCE).iter();
    let (Some(if_modified_since), None) = (if_modified_since.next(), if_modified_since.next())
    else {
        return false;
    };
    let (Some(last_modified), Ok(if_modified_since)) = (last_modified, if_modified_since.to_str())
    else {
        return false;
    };
    let (Ok(since), Some(modified)) = (
        httpdate::parse_http_date(if_modified_since),
        last_modified
            .to_str()
            .ok()
            .and_then(|value| httpdate::parse_http_date(value).ok()),
    ) else {
        return false;
    };
    modified <= since
}

/// Resolve the cache zone ID for a request.
pub(super) fn resolve_zone_id(
    hostname: Option<&str>,
    config: &CacheConfig,
    configuration: &ferron_core::config::layer::LayeredConfiguration,
) -> CacheZoneId {
    config.zone.as_ref().map_or_else(
        || {
            if has_host_max_entries(configuration) {
                CacheZoneId::Host(hostname.unwrap_or("_default").to_string())
            } else if crate::config::has_global_zone(configuration) {
                CacheZoneId::Global
            } else {
                CacheZoneId::Host(hostname.unwrap_or("_default").to_string())
            }
        },
        std::clone::Clone::clone,
    )
}

/// Whether a `X-Purge-Source: propagation` purge proves knowledge of the
/// configured shared secret.
///
/// The secret is required: when none is configured, a propagation claim is
/// indistinguishable from a replay and is rejected. Comparison is
/// constant-time.
#[inline]
pub(super) fn propagation_secret_verified(
    request_headers: &HeaderMap,
    shared_secret: Option<&str>,
) -> bool {
    use subtle::ConstantTimeEq;

    let Some(configured) = shared_secret else {
        return false;
    };
    let Some(received) = request_headers
        .get(&PURGE_SECRET_HEADER)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    configured.as_bytes().ct_eq(received.as_bytes()).into()
}

/// Whether a `PURGE` request is authorized to invalidate this cache.
///
/// An allow-listed client IP always authorizes a purge. Otherwise the request
/// must carry an authenticated user (`ctx.auth_user`) **and** a `basic_auth`
/// block must be in scope for the request. Requiring the in-scope `basic_auth`
/// block prevents a user authenticated by a foreign host's `basic_auth` from
/// purging a host that does not own those credentials.
#[inline]
pub(super) fn purge_allowed(
    remote_ip: IpAddr,
    purge_allowed_ips: &[IpCidr],
    has_basic_auth_in_scope: bool,
    auth_user: Option<&str>,
) -> bool {
    if purge_allowed_ips
        .iter()
        .any(|cidr| cidr.contains(&remote_ip))
    {
        return true;
    }
    auth_user.is_some() && has_basic_auth_in_scope
}
