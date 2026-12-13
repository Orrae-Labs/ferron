//! Session affinity (sticky session) implementation for the proxy.

use std::fmt::Write as _;

use ferron_http::variables::resolve_variable;

use crate::types::affinity::AffinityType;

/// Extract the affinity key + cookie status from the request.
#[inline]
pub(super) fn extract_affinity_key(
    affinity: Option<&crate::config::AffinityConfig>,
    ctx: &ferron_http::HttpContext,
) -> Option<(Vec<u8>, bool)> {
    let affinity = affinity?;

    let (key, cookie_set) = match &affinity.affinity_type {
        AffinityType::Cookie(cfg) => {
            let req = ctx.req.as_ref()?;
            let cookie = req
                .headers()
                .get(http::header::COOKIE)
                .and_then(|h| h.to_str().ok())
                .and_then(|v| parse_cookie_value(v, &cfg.name));
            let cookie_set = cookie.is_some();
            (
                cookie
                    .unwrap_or_else(|| {
                        // Randomly generate a string...
                        let random_bytes: [u8; 8] = rand::random();
                        random_bytes.iter().fold(
                            String::with_capacity(random_bytes.len() * 2),
                            |mut result, byte| {
                                let _infallible = write!(result, "{byte:02x}");
                                result
                            },
                        )
                    })
                    .as_bytes()
                    .to_vec(),
                cookie_set,
            )
        }
        AffinityType::Header(header_name) => {
            let req = ctx.req.as_ref()?;
            let header_value = req.headers().get(header_name)?;
            (header_value.as_bytes().to_vec(), false)
        }
        AffinityType::Ip => (ctx.remote_address?.ip().to_string().into_bytes(), false),
        AffinityType::Hash { variable, .. } => {
            // For hash affinity, use the variable value as the key
            // Variables are resolved from the request context
            (resolve_variable(variable, ctx)?.into_bytes(), false)
        }
    };

    if key.is_empty() {
        return None;
    }

    Some((key, cookie_set))
}

/// Parse a specific cookie value from a Cookie header string.
#[inline]
fn parse_cookie_value(cookie_header: &str, name: &str) -> Option<String> {
    for pair in cookie_header.split(';') {
        let pair = pair.trim();
        if let Some(eq_pos) = pair.find('=') {
            let cookie_name = &pair[..eq_pos];
            if pair.len() > eq_pos + 1 && cookie_name == name {
                return Some(pair[eq_pos + 1..].to_string());
            }
        }
    }
    None
}

/// Set the affinity cookie on the response if using cookie affinity
/// and no valid cookie was present in the request.
#[inline]
pub(super) fn maybe_set_affinity_cookie(
    resp: ferron_http::HttpResponse,
    affinity: Option<&crate::config::AffinityConfig>,
    backend_id: Option<String>,
) -> ferron_http::HttpResponse {
    let Some(affinity) = affinity else {
        return resp;
    };

    let AffinityType::Cookie(cookie_cfg) = &affinity.affinity_type else {
        return resp;
    };

    // Only set cookie if we have a valid affinity key
    let Some(backend_id) = backend_id else {
        return resp;
    };

    let mut cookie_value = format!(
        "{}={}; Path={}",
        cookie_cfg.name, backend_id, cookie_cfg.path
    );

    if let Some(ttl) = cookie_cfg.ttl {
        // Format as Max-Age in seconds
        let _infallible = write!(cookie_value, "; Max-Age={}", ttl.as_secs());
    }

    if let Some(ref domain) = cookie_cfg.domain {
        let _infallible = write!(cookie_value, "; Domain={domain}");
    }

    if cookie_cfg.secure {
        cookie_value.push_str("; Secure");
    }

    if cookie_cfg.httponly {
        cookie_value.push_str("; HttpOnly");
    }

    let _infallible = write!(cookie_value, "; SameSite={}", cookie_cfg.samesite.as_str());

    match resp {
        ferron_http::HttpResponse::Custom(mut resp) => {
            if let Ok(header_value) = http::HeaderValue::from_str(&cookie_value) {
                resp.headers_mut()
                    .insert(http::header::SET_COOKIE, header_value);
            }
            ferron_http::HttpResponse::Custom(resp)
        }
        other
        @ (ferron_http::HttpResponse::BuiltinError(..) | ferron_http::HttpResponse::Abort) => other,
    }
}
