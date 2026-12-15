//! Steps shared by the `FastCGI` pass and file stages.

use std::borrow::Cow;
use std::collections::HashMap;
use std::time::Instant;

use ferron_core::pipeline::PipelineError;
use ferron_http::access_log::{CustomAccessLogField, custom_access_log_fields};
use ferron_http::span::HttpContextSpanExt;
use ferron_http::{HttpContext, HttpRequest, HttpResponse};
use ferron_observability::{
    CompositeEventSink, Event, LogAttributeValue, LogEvent, MetricAttributeValue, MetricEvent,
    MetricType, MetricValue, TraceAttributeValue,
};
use http::Response;
use http_body_util::BodyExt;
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::ProxyBody;
use crate::client::{ClientError, FcgiClient, LocalLimitId};
use crate::util::{SendWrapBody, TrackedBody};

/// Unit of the request counters, kept out of the stages because a literal `{request}` next to a
/// `request` binding looks like a missed format argument.
const REQUEST_UNIT: &str = "{request}";

/// Where and how to reach the `FastCGI` backend.
pub(super) struct Backend<'a> {
    /// Backend URL as configured.
    pub(super) url: &'a str,
    /// Whether the connection goes back to the pool after the response.
    pub(super) keepalive: bool,
    /// Per-backend connection pool limit.
    pub(super) local_limit: Option<usize>,
    /// Script path recorded as `ferron.fcgi.script_filename` on success (file mode only).
    pub(super) script_filename: Option<String>,
}

/// Starts the `FastCGI` environment with the auth, admin and HTTPS variables.
pub(super) fn base_environment(
    http: &HttpContext,
    request: &HttpRequest,
) -> cegla_fcgi::client::CgiBuilder {
    let mut env_builder = cegla_fcgi::client::CgiBuilder::new();

    if let Some(auth_user) = http.auth_user.as_deref() {
        let authorization_type = request
            .headers()
            .get(http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|authorization_value| {
                let mut authorization_value_split = authorization_value.split_whitespace();
                authorization_value_split
                    .next()
                    .map(std::string::ToString::to_string)
            });
        env_builder = env_builder.auth(authorization_type, auth_user.to_string());
    }

    if let Some(server_administrator_email) = http
        .configuration
        .get_value("admin_email", true)
        .and_then(|v| v.as_string_with_interpolations(http))
    {
        env_builder = env_builder.server_admin(server_administrator_email);
    }

    if http.encrypted {
        env_builder = env_builder.https();
    }

    env_builder
}

/// Adds the address and host variables, then the configured extra variables.
pub(super) fn finish_environment(
    mut env_builder: cegla_fcgi::client::CgiBuilder,
    http: &HttpContext,
    environment: HashMap<String, String>,
) -> cegla_fcgi::client::CgiBuilder {
    if let Some(addr) = http.local_address {
        env_builder = env_builder.server_address(std::net::SocketAddr::new(
            addr.ip().to_canonical(),
            addr.port(),
        ));
    }
    if let Some(addr) = http.remote_address {
        env_builder = env_builder.client_address(std::net::SocketAddr::new(
            addr.ip().to_canonical(),
            addr.port(),
        ));
    }

    if let Some(hostname) = http.hostname.clone() {
        env_builder = env_builder.server(hostname);
    }

    for (env_var_key, env_var_value) in environment {
        env_builder = env_builder.var(env_var_key, env_var_value);
    }

    env_builder
}

/// Sends the request to the `FastCGI` backend and stores its response in `http.res`.
///
/// Returns `Ok(false)` once a response (the backend's, or a 503 when the backend is down) is set.
///
/// # Errors
///
/// Returns an error when the backend URL is invalid, the connection fails for another reason
/// than the backend being down, or sending the request fails.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime and never move between threads"
)]
pub(super) async fn execute(
    client: &FcgiClient,
    http: &mut HttpContext,
    request: HttpRequest,
    env_builder: cegla_fcgi::client::CgiBuilder,
    backend: Backend<'_>,
) -> Result<bool, PipelineError> {
    // hyper::Uri fails to parse a string if there is an empty authority, so add an "ignore" authority to Unix socket URLs
    let backend_url: Cow<'_, str> = backend
        .url
        .strip_prefix("unix:///")
        .map_or(Cow::Borrowed(backend.url), |stripped| {
            Cow::Owned(format!("unix://ignore/{stripped}"))
        });
    let backend_url: &str = &backend_url;

    if let Some(limit) = backend.local_limit {
        client.set_local_limit(backend_url, limit).await;
    }
    let local_limit_id = client.local_limit_id(backend_url).await;

    let request_start = Instant::now();

    let Some(response) = send_request(
        client,
        http,
        backend_url,
        &backend,
        local_limit_id,
        request,
        env_builder,
    )
    .await?
    else {
        // The backend is down; a 503 is already set.
        return Ok(false);
    };

    // FastCGI response
    let status_code = response.status().as_u16();
    http.res = Some(HttpResponse::Custom(response));

    record_success(
        http,
        status_code,
        request_start.elapsed().as_secs_f64(),
        backend_url,
        backend.script_filename,
    );

    Ok(false)
}

/// Takes a pooled connection, sends the request on it and wraps the response body so the
/// connection goes back to the pool (or is closed, without keepalive) when the body ends.
///
/// Returns `Ok(None)` after answering with a 503 when the backend is down.
///
/// # Errors
///
/// Returns an error when connecting fails for another reason than the backend being down, the
/// pooled item holds no connection, or sending the request fails.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime and never move between threads"
)]
#[expect(
    clippy::significant_drop_tightening,
    reason = "`conn_item` moves into the response's `TrackedBody`, which returns it to the pool when the body ends; the lint does not see the move"
)]
async fn send_request(
    client: &FcgiClient,
    http: &mut HttpContext,
    backend_url: &str,
    backend: &Backend<'_>,
    local_limit_id: Option<LocalLimitId>,
    request: HttpRequest,
    env_builder: cegla_fcgi::client::CgiBuilder,
) -> Result<Option<Response<ProxyBody>>, PipelineError> {
    let mut conn_item = match client
        .get_connection(backend_url, backend.keepalive, local_limit_id)
        .await
    {
        Ok(conn) => conn,
        Err(ClientError::ServiceUnavailable(err)) => {
            respond_service_unavailable(http, &err, backend_url);
            return Ok(None);
        }
        Err(
            err @ (ClientError::InvalidUrl(_)
            | ClientError::MissingHost
            | ClientError::MissingPort
            | ClientError::UnsupportedScheme
            | ClientError::Connect(_)
            | ClientError::Handshake(_)),
        ) => return Err(PipelineError::custom(err.to_string())),
    };

    let conn = conn_item.inner().as_ref().ok_or_else(|| {
        // This would be a rare edge case (see `client.rs`)...
        PipelineError::custom("FastCGI connection is not available")
    })?;
    let (response, stderr) = conn
        .send_request(request, env_builder)
        .await
        .map_err(|e| PipelineError::custom(e.to_string()))?;

    spawn_stderr_logger(http.events.clone(), stderr);

    if !backend.keepalive {
        conn_item.inner_mut().take();
    }

    let (parts, body) = response.into_parts();
    Ok(Some(Response::from_parts(
        parts,
        TrackedBody::new(SendWrapBody::new(body), conn_item).boxed_unsync(),
    )))
}

/// Logs and counts an unreachable backend and answers with a 503 error.
fn respond_service_unavailable(http: &mut HttpContext, err: &std::io::Error, backend_url: &str) {
    http.events.emit(Event::Log(LogEvent {
        level: ferron_observability::LogLevel::Error,
        message: format!("Service unavailable: {err}"),
        summary: "FastCGI service unavailable".into(),
        target: "ferron-http-fcgi",
        attributes: vec![(
            "upstream.address",
            LogAttributeValue::String(backend_url.to_string()),
        )],
        trace_context: ferron_http::trace_context::current_event_trace_context(http),
    }));
    http.events.emit(Event::Metric(MetricEvent {
        name: "ferron.fcgi.failures",
        attributes: vec![
            (
                "error.type",
                MetricAttributeValue::StaticStr("service_unavailable"),
            ),
            (
                "ferron.fcgi.backend_url",
                MetricAttributeValue::String(backend_url.to_string()),
            ),
        ],
        ty: MetricType::Counter,
        value: MetricValue::U64(1),
        unit: Some(REQUEST_UNIT),
        description: Some(
            "Number of FastCGI requests that failed before a backend response was returned.",
        ),
        trace_context: ferron_http::trace_context::current_event_trace_context(http),
    }));
    http.res = Some(HttpResponse::BuiltinError(503, None));
    http.get_span_attributes().insert(
        "error.type",
        TraceAttributeValue::StaticStr("service_unavailable"),
    );
    http.get_span_attributes()
        .insert("http.response.status_code", TraceAttributeValue::I64(503));
    http.get_span_attributes().insert(
        "ferron.fcgi.backend_url",
        TraceAttributeValue::String(backend_url.to_string()),
    );
    custom_access_log_fields(http).insert(
        "ferron.fcgi.backend_url".into(),
        CustomAccessLogField::String(backend_url.to_string()),
    );
}

/// Reads the backend's stderr in the background and logs and counts it if it is not blank.
fn spawn_stderr_logger<S>(events: CompositeEventSink, mut stderr: S)
where
    S: AsyncRead + Unpin + 'static,
{
    zincio::spawn_detached(async move {
        let mut stderr_string = String::new();
        stderr
            .read_to_string(&mut stderr_string)
            .await
            .unwrap_or_default();
        let stderr_string_trimmed = stderr_string.trim();
        if !stderr_string_trimmed.is_empty() {
            events.emit(Event::Log(LogEvent {
                level: ferron_observability::LogLevel::Warn,
                message: format!("There were FastCGI errors: {stderr_string_trimmed}"),
                summary: "FastCGI errors on stderr".into(),
                target: "ferron-http-fcgi",
                attributes: vec![(
                    "error.message",
                    LogAttributeValue::String(stderr_string_trimmed.to_string()),
                )],
                trace_context: None,
            }));
            events.emit(Event::Metric(MetricEvent {
                name: "ferron.fcgi.stderr_errors",
                attributes: vec![],
                ty: MetricType::Counter,
                value: MetricValue::U64(1),
                unit: Some("{error}"),
                description: Some(
                    "Number of FastCGI requests that produced non-empty stderr output.",
                ),
                trace_context: None,
            }));
        }
    });
}

/// Emits the duration and request metrics and records the response on the span and access log.
fn record_success(
    http: &mut HttpContext,
    status_code: u16,
    upstream_duration: f64,
    backend_url: &str,
    script_filename: Option<String>,
) {
    http.events.emit(Event::Metric(MetricEvent {
        name: "ferron.fcgi.upstream.duration",
        attributes: vec![(
            "ferron.fcgi.backend_url",
            MetricAttributeValue::String(backend_url.to_string()),
        )],
        ty: MetricType::Histogram(None),
        value: MetricValue::F64(upstream_duration),
        unit: Some("s"),
        description: Some("Duration of FastCGI upstream request processing."),
        trace_context: ferron_http::trace_context::current_event_trace_context(http),
    }));
    http.events.emit(Event::Metric(MetricEvent {
        name: "ferron.fcgi.requests",
        attributes: vec![],
        ty: MetricType::Counter,
        value: MetricValue::U64(1),
        unit: Some(REQUEST_UNIT),
        description: Some("Number of FastCGI requests processed."),
        trace_context: ferron_http::trace_context::current_event_trace_context(http),
    }));

    http.get_span_attributes().insert(
        "http.response.status_code",
        TraceAttributeValue::I64(i64::from(status_code)),
    );
    http.get_span_attributes().insert(
        "ferron.fcgi.backend_url",
        TraceAttributeValue::String(backend_url.to_string()),
    );
    if let Some(script_filename) = &script_filename {
        http.get_span_attributes().insert(
            "ferron.fcgi.script_filename",
            TraceAttributeValue::String(script_filename.clone()),
        );
    }
    let log_fields = custom_access_log_fields(http);
    log_fields.insert(
        "ferron.fcgi.backend_url".into(),
        CustomAccessLogField::String(backend_url.to_string()),
    );
    if let Some(script_filename) = script_filename {
        log_fields.insert(
            "ferron.fcgi.script_filename".into(),
            CustomAccessLogField::String(script_filename),
        );
    }
}
