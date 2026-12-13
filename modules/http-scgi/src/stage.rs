use std::collections::HashMap;
use std::time::Instant;

use ferron_core::pipeline::{PipelineError, Stage};
use ferron_http::access_log::{custom_access_log_fields, CustomAccessLogField};
use ferron_http::span::HttpContextSpanExt;
use ferron_http::{HttpContext, HttpResponse};
use ferron_observability::{
    Event, LogAttributeValue, LogEvent, MetricAttributeValue, MetricEvent, MetricType, MetricValue,
    TraceAttributeValue,
};
use http::Response;
use http_body_util::BodyExt;
use zincio_cegla::ZincioScgiRuntime;

use crate::config::ScgiConfiguration;
use crate::util::{ConnectedSocket, SendWrapBody};

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ScgiStage;

#[async_trait::async_trait(?Send)]
impl Stage<HttpContext> for ScgiStage {
    fn name(&self) -> &'static str {
        "scgi"
    }

    fn constraints(&self) -> Vec<ferron_core::registry::StageConstraint> {
        vec![
            ferron_core::registry::StageConstraint::Before("reverse_proxy".to_string()),
            ferron_core::registry::StageConstraint::After("forward_proxy".to_string()),
        ]
    }

    fn is_applicable(
        &self,
        config: Option<&ferron_core::config::ServerConfigurationBlock>,
    ) -> bool {
        config.is_some_and(|b| b.has_directive("scgi"))
    }

    async fn run(&self, ctx: &mut HttpContext) -> Result<bool, PipelineError> {
        // -- check if SCGI is applicable
        let Some(config) = ScgiConfiguration::from_http_ctx(ctx) else {
            // SCGI not configured
            return Ok(true);
        };

        let Some(mut request) = ctx.req.take() else {
            // Request struct not found
            return Ok(true);
        };

        // -- set environment variables --

        // Remove "Proxy" header from the request to prevent "httpoxy" vulnerability
        request
            .headers_mut()
            .remove(http::header::HeaderName::from_static("proxy"));

        // Inject trace context into the request environment
        if let Some(tc) = ctx.get::<ferron_http::trace_context::TraceContextKey>() {
            ferron_http::trace_context::inject_trace_headers(request.headers_mut(), tc);
        }

        let env_builder = build_environment(ctx, &request, config.environment);

        // -- execute SCGI --
        let scgi_to_fixed = if let Some(stripped) = config.backend_server.strip_prefix("unix:///") {
            // hyper::Uri fails to parse a string if there is an empty authority, so add an "ignore" authority to Unix socket URLs
            &format!("unix://ignore/{stripped}")
        } else {
            &config.backend_server
        };

        let request_start = Instant::now();

        let scgi_to_url = scgi_to_fixed
            .parse::<http::Uri>()
            .map_err(|e| PipelineError::custom(e.to_string()))?;
        let scheme_str = scgi_to_url.scheme_str();

        // The pipeline result after a 503 differs by socket kind: TCP continues, Unix stops.
        let (connect_result, upstream_address, continue_after_unavailable) = match scheme_str {
            Some("tcp") => {
                let Some(host) = scgi_to_url.host() else {
                    return Err(PipelineError::custom(
                        "The SCGI URL doesn't include the host",
                    ));
                };

                let Some(port) = scgi_to_url.port_u16() else {
                    return Err(PipelineError::custom(
                        "The SCGI URL doesn't include the port",
                    ));
                };

                let addr = format!("{host}:{port}");
                (ConnectedSocket::connect_tcp(&addr).await, addr, true)
            }
            Some("unix") => {
                let path = scgi_to_url.path();
                (
                    ConnectedSocket::connect_unix(path).await,
                    path.to_string(),
                    false,
                )
            }
            _ => {
                return Err(PipelineError::custom(
                    "Only TCP and Unix socket URLs are supported.",
                ))
            }
        };
        let connected_socket = match connect_result {
            Ok(socket) => socket,
            Err(err) if is_service_unavailable(&err) => {
                respond_service_unavailable(ctx, &err, upstream_address, scgi_to_fixed);
                return Ok(continue_after_unavailable);
            }
            Err(err) => return Err(PipelineError::custom(err.to_string())),
        };

        // The SCGI client future is large, so it lives on the heap instead of in this stage's future.
        let response = Box::pin(cegla_scgi::client::client_handle_scgi(
            request,
            ZincioScgiRuntime,
            connected_socket,
            env_builder,
        ))
        .await
        .map_err(|e| PipelineError::custom(e.to_string()))?;

        let (parts, body) = response.into_parts();
        let response = Response::from_parts(parts, SendWrapBody::new(body).boxed_unsync());

        // SCGI response
        let status_code = response.status().as_u16();
        ctx.res = Some(HttpResponse::Custom(response));

        record_success(
            ctx,
            status_code,
            request_start.elapsed().as_secs_f64(),
            scgi_to_fixed,
        );

        Ok(false)
    }
}

/// Unit of the request counters, kept out of `run` because a literal `{request}` next to a
/// `request` binding looks like a missed format argument.
const REQUEST_UNIT: &str = "{request}";

/// Builds the SCGI environment (auth, server and address variables, then the configured extra
/// variables).
fn build_environment<B>(
    ctx: &HttpContext,
    request: &http::Request<B>,
    environment: HashMap<String, String>,
) -> cegla_scgi::client::CgiBuilder {
    let original_request_uri = ctx.original_uri.as_ref().unwrap_or_else(|| request.uri());
    let mut env_builder = cegla_scgi::client::CgiBuilder::new();

    if let Some(auth_user) = ctx.auth_user.as_deref() {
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

    if let Some(server_administrator_email) = ctx
        .configuration
        .get_value("admin_email", true)
        .and_then(|v| v.as_string_with_interpolations(ctx))
    {
        env_builder = env_builder.server_admin(server_administrator_email);
    }

    if ctx.encrypted {
        env_builder = env_builder.https();
    }

    env_builder = env_builder
        .server("Ferron".to_string())
        .request_uri(original_request_uri);

    if let Some(addr) = ctx.local_address {
        env_builder = env_builder.server_address(std::net::SocketAddr::new(
            addr.ip().to_canonical(),
            addr.port(),
        ));
    }
    if let Some(addr) = ctx.remote_address {
        env_builder = env_builder.client_address(std::net::SocketAddr::new(
            addr.ip().to_canonical(),
            addr.port(),
        ));
    }

    if let Some(hostname) = ctx.hostname.clone() {
        env_builder = env_builder.server(hostname);
    }

    for (env_var_key, env_var_value) in environment {
        env_builder = env_builder.var(env_var_key, env_var_value);
    }

    env_builder
}

/// Returns whether a connect error means the backend is down, which is answered with a 503.
fn is_service_unavailable(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::NotFound
            | std::io::ErrorKind::HostUnreachable
    )
}

/// Logs and counts an unreachable backend and answers with a 503 error.
fn respond_service_unavailable(
    ctx: &mut HttpContext,
    err: &std::io::Error,
    upstream_address: String,
    backend_url: &str,
) {
    ctx.events.emit(Event::Log(LogEvent {
        level: ferron_observability::LogLevel::Error,
        message: format!("Service unavailable: {err}"),
        summary: "SCGI service unavailable".into(),
        target: "ferron-http-scgi",
        attributes: vec![(
            "upstream.address",
            LogAttributeValue::String(upstream_address),
        )],
        trace_context: ferron_http::trace_context::current_event_trace_context(ctx),
    }));
    ctx.events.emit(Event::Metric(MetricEvent {
        name: "ferron.scgi.failures",
        attributes: vec![
            (
                "error.type",
                MetricAttributeValue::StaticStr("service_unavailable"),
            ),
            (
                "ferron.scgi.backend_url",
                MetricAttributeValue::String(backend_url.to_string()),
            ),
        ],
        ty: MetricType::Counter,
        value: MetricValue::U64(1),
        unit: Some(REQUEST_UNIT),
        description: Some(
            "Number of SCGI requests that failed before a backend \
            response was returned.",
        ),
        trace_context: ferron_http::trace_context::current_event_trace_context(ctx),
    }));
    ctx.res = Some(HttpResponse::BuiltinError(503, None));
    ctx.get_span_attributes().insert(
        "error.type",
        TraceAttributeValue::StaticStr("service_unavailable"),
    );
    ctx.get_span_attributes()
        .insert("http.response.status_code", TraceAttributeValue::I64(503));
    ctx.get_span_attributes().insert(
        "ferron.scgi.backend_url",
        TraceAttributeValue::String(backend_url.to_string()),
    );
    custom_access_log_fields(ctx).insert(
        "ferron.scgi.backend_url".into(),
        CustomAccessLogField::String(backend_url.to_string()),
    );
}

/// Emits the duration and request metrics and records the response on the span and access log.
fn record_success(
    ctx: &mut HttpContext,
    status_code: u16,
    upstream_duration: f64,
    backend_url: &str,
) {
    ctx.events.emit(Event::Metric(MetricEvent {
        name: "ferron.scgi.upstream.duration",
        attributes: vec![(
            "ferron.scgi.backend_url",
            MetricAttributeValue::String(backend_url.to_string()),
        )],
        ty: MetricType::Histogram(None),
        value: MetricValue::F64(upstream_duration),
        unit: Some("s"),
        description: Some("Duration of SCGI upstream request processing."),
        trace_context: ferron_http::trace_context::current_event_trace_context(ctx),
    }));
    ctx.events.emit(Event::Metric(MetricEvent {
        name: "ferron.scgi.requests",
        attributes: vec![],
        ty: MetricType::Counter,
        value: MetricValue::U64(1),
        unit: Some(REQUEST_UNIT),
        description: Some("Number of SCGI requests processed."),
        trace_context: ferron_http::trace_context::current_event_trace_context(ctx),
    }));

    ctx.get_span_attributes().insert(
        "http.response.status_code",
        TraceAttributeValue::I64(i64::from(status_code)),
    );
    ctx.get_span_attributes().insert(
        "ferron.scgi.backend_url",
        TraceAttributeValue::String(backend_url.to_string()),
    );
    custom_access_log_fields(ctx).insert(
        "ferron.scgi.backend_url".into(),
        CustomAccessLogField::String(backend_url.to_string()),
    );
}
