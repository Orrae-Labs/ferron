//! CORS preflight handling and response header injection.

use bytes::Bytes;
use http::header::{
    ACCESS_CONTROL_ALLOW_CREDENTIALS, ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS,
    ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_EXPOSE_HEADERS, ACCESS_CONTROL_MAX_AGE, VARY,
};
use http::{HeaderMap, HeaderValue, Method, Response, StatusCode};
use http_body_util::Full;

use crate::config::CorsConfig;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn is_preflight(method: &Method, headers: &HeaderMap) -> bool {
    *method == Method::OPTIONS
        && headers.contains_key("origin")
        && headers.contains_key("access-control-request-method")
}

/// Build a CORS preflight response (204 No Content).
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn build_preflight_response(
    cors: &CorsConfig,
    origin: &str,
) -> http::Result<Response<Full<Bytes>>> {
    let mut response = Response::builder()
        .status(StatusCode::NO_CONTENT)
        .body(Full::new(Bytes::new()))?;

    apply_cors_headers(response.headers_mut(), cors, origin);
    Ok(response)
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn apply_cors_headers(headers: &mut HeaderMap, cors: &CorsConfig, origin: &str) {
    if !cors.origins.is_empty() && !cors.origins.iter().any(|o| o == "*") {
        // Append "origin" to "Vary" header list, instead of replacing
        // to not break HTTP caching
        match headers.entry(VARY) {
            http::header::Entry::Vacant(e) => {
                e.insert(HeaderValue::from_static("Origin"));
            }
            http::header::Entry::Occupied(mut o) => {
                let mut varying = o
                    .iter()
                    .filter_map(|v| str::from_utf8(v.as_bytes()).ok())
                    .flat_map(|v| v.split(',')) // header names in "Vary" are separated by commas
                    .map(str::trim)
                    .filter(|v| !v.is_empty())
                    .collect::<Vec<_>>();
                if !varying.iter().any(|v| v.eq_ignore_ascii_case("Origin")) {
                    varying.push("Origin");
                    let value_str = varying.join(", ");
                    let value = HeaderValue::from_str(&value_str)
                        .unwrap_or(HeaderValue::from_static("Origin"));
                    o.insert(value);
                }
            }
        }
    }

    let allow_origin = if cors.origins.contains(&"*".to_string()) {
        "*"
    } else if cors.origins.iter().any(|o| o == origin) {
        origin
    } else {
        return; // Origin not allowed, don't add CORS headers
    };

    if let Ok(header_value) = HeaderValue::from_str(allow_origin) {
        headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, header_value);
    }
    if cors.credentials && allow_origin != "*" {
        headers.insert(
            ACCESS_CONTROL_ALLOW_CREDENTIALS,
            HeaderValue::from_static("true"),
        );
    }
    if !cors.methods.is_empty() {
        let methods = cors.methods.join(", ");
        if let Ok(header_value) = HeaderValue::from_str(&methods) {
            headers.insert(ACCESS_CONTROL_ALLOW_METHODS, header_value);
        }
    }
    if !cors.headers.is_empty() {
        let allowed = cors.headers.join(", ");
        if let Ok(header_value) = HeaderValue::from_str(&allowed) {
            headers.insert(ACCESS_CONTROL_ALLOW_HEADERS, header_value);
        }
    }
    if let Some(max_age) = cors.max_age {
        headers.insert(ACCESS_CONTROL_MAX_AGE, HeaderValue::from(max_age));
    }
    if !cors.expose_headers.is_empty() {
        let exposed = cors.expose_headers.join(", ");
        if let Ok(header_value) = HeaderValue::from_str(&exposed) {
            headers.insert(ACCESS_CONTROL_EXPOSE_HEADERS, header_value);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn max_age_is_written_in_decimal_seconds() {
        let cors = CorsConfig {
            origins: vec!["https://example.com".to_string()],
            max_age: Some(600),
            ..CorsConfig::default()
        };
        let mut headers = HeaderMap::new();
        apply_cors_headers(&mut headers, &cors, "https://example.com");
        assert_eq!(headers.get(ACCESS_CONTROL_MAX_AGE).unwrap(), "600");
    }
}
