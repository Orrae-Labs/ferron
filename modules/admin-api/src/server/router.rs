//! Admin API axum router builder.
//!
//! Constructs the axum `Router` with routes and middleware
//! based on the parsed `AdminConfig`.

use std::convert::Infallible;
use std::sync::Arc;

use http_body_util::Full;
use hyper::body::Bytes;
use hyper::body::Incoming;
use hyper::{Request, Response};
use subtle::ConstantTimeEq;

use crate::config::AdminConfig;
use crate::handlers::{
    admin_metrics_middleware, config_handler, health_handler, plain_response, reload_get_handler,
    reload_handler, runtime_handler, status_handler, AdminState,
};

/// A middleware that enforces Bearer token authentication.
///
/// Extracts the `Authorization` header and validates it against the configured token.
/// Requests to `/health` are always exempt from authentication.
fn bearer_auth_middleware(
    request: &Request<Incoming>,
    auth_token: Option<&str>,
) -> Option<Response<Full<Bytes>>> {
    let required_token = auth_token?;

    // Exempt /health from authentication (needed for load balancer / orchestrator probes)
    if request.uri().path() == "/health" {
        return None;
    }

    let auth_header = request
        .headers()
        .get(http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok());

    let token_matches = auth_header
        .and_then(|value| value.strip_prefix("Bearer "))
        .is_some_and(|token| token.as_bytes().ct_eq(required_token.as_bytes()).into());
    if token_matches {
        return None;
    }

    let mut response = plain_response(http::StatusCode::UNAUTHORIZED, b"Unauthorized");
    response.headers_mut().insert(
        http::header::WWW_AUTHENTICATE,
        http::HeaderValue::from_static("Bearer"),
    );
    Some(response)
}

pub(super) async fn request_fn(
    request: Request<Incoming>,
    state: AdminState,
    config: Arc<AdminConfig>,
) -> Result<hyper::Response<Full<Bytes>>, Infallible> {
    let state2 = state.clone();
    Ok(
        admin_metrics_middleware(request, state2, |request| async move {
            if let Some(auth_res) = bearer_auth_middleware(&request, config.auth_token.as_deref()) {
                return auth_res;
            }

            if config.health
                && request.uri().path() == "/health"
                && request.method() == hyper::Method::GET
            {
                return health_handler().await;
            }
            if config.status
                && request.uri().path() == "/status"
                && request.method() == hyper::Method::GET
            {
                return status_handler().await;
            }
            if config.config
                && request.uri().path() == "/config"
                && request.method() == hyper::Method::GET
            {
                return config_handler(state).await;
            }
            if config.reload
                && request.uri().path() == "/reload"
                && request.method() == hyper::Method::POST
            {
                return reload_handler(state).await;
            }
            if config.reload_get
                && request.uri().path() == "/reload"
                && request.method() == hyper::Method::GET
            {
                return reload_get_handler().await;
            }
            if config.runtime
                && request.uri().path() == "/runtime"
                && request.method() == hyper::Method::GET
            {
                return runtime_handler().await;
            }

            plain_response(http::StatusCode::NOT_FOUND, b"Not found")
        })
        .await,
    )
}
