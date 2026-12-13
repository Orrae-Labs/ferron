mod bad_request;
mod file_pipeline;
mod observability;
mod pipeline;
mod request_utils;

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use bytes::Bytes;
use ferron_core::config::layer::LayeredConfiguration;
use ferron_core::pipeline::Pipeline;
use ferron_http::access_log::{CustomAccessLogField, CustomAccessLogFields};
use ferron_http::mtls::MtlsCertificates;
use ferron_http::variables::canonicalize_ip;
use ferron_http::{
    trace_context, HttpContext, HttpErrorContext, HttpFileContext, HttpRequest, HttpResponse,
};
use ferron_observability::{
    CompositeEventSink, Event, MetricAttributeValue, MetricEvent, MetricType, MetricValue,
    TraceAttributeValue, TraceEvent,
};
use http::{HeaderValue, Response};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Empty};
use rustc_hash::FxHashMap;

use crate::config::ThreeStageResolver;
use crate::util::canonicalize_url::canonicalize_path;

use self::observability::{
    build_metric_attributes, get_error_log_attributes, http_version_access_string, next_span_key,
    resolve_request_trace_context, route_template, to_event_trace_context, HttpAccessLog,
    TraceContextPolicy,
};
use self::pipeline::{execute_pipeline_stages, PipelineRun};
use self::request_utils::{
    add_http3_alt_svc_header, builtin_error_response, check_backslash_in_path,
    convert_control_plane_span_links, emit_error_with_trace, execute_error_pipeline,
    get_http_nested_boolean, is_options_star_request, normalize_host_header,
    normalize_http2_http3_request, sanitize_request_url, ActiveRequestGuard, ErrorPipelineInput,
};

const LOG_TARGET: &str = "ferron-http-server";

/// Methods advertised in the `Allow` header for `OPTIONS *` when
/// `http { options_allowed_methods }` is not set.
const DEFAULT_OPTIONS_ALLOWED_METHODS: &str = "GET, HEAD, POST, OPTIONS";

static REQUEST_DURATION_BUCKETS: &[f64] = &[
    0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.25, 0.5, 0.75, 1.0, 2.5, 5.0, 7.5, 10.0,
];

type ResponseBody = UnsyncBoxBody<Bytes, io::Error>;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use bad_request::{bad_request_handler, RejectedConnection};

/// Host-level control plane metadata attached to request events.
type ControlPlaneMetadata = Option<Arc<BTreeMap<String, String>>>;

/// Request data captured before the request is handed to the pipelines, for
/// metrics, the access log and the request span. Built only when some event
/// sink is configured.
struct RequestMetadata {
    metric_attrs: Vec<(&'static str, MetricAttributeValue)>,
    scheme: &'static str,
    method: http::Method,
    path: String,
    path_and_query: String,
    version: &'static str,
    server_ip: Option<String>,
    server_port: Option<u16>,
    server_ip_canonical: Option<String>,
    initial_client_ip_canonical: Option<String>,
}

impl RequestMetadata {
    fn capture(
        request: &HttpRequest,
        encrypted: bool,
        local_address: Option<SocketAddr>,
        remote_address: Option<SocketAddr>,
    ) -> Self {
        Self {
            metric_attrs: build_metric_attributes(request, encrypted, None),
            scheme: if encrypted { "https" } else { "http" },
            method: request.method().clone(),
            path: request.uri().path().to_string(),
            path_and_query: path_and_query_string(request),
            version: http_version_access_string(request.version()),
            server_ip: local_address.map(|a| a.ip().to_string()),
            server_port: local_address.map(|a| a.port()),
            server_ip_canonical: local_address.map(|a| canonicalize_ip(a.ip())),
            initial_client_ip_canonical: remote_address.map(|a| canonicalize_ip(a.ip())),
        }
    }

    /// Attributes set when the request span is built, so sampling can see them.
    fn span_builder_attributes(
        &self,
        tls_params: Option<&ferron_tls::TlsConnectionParams>,
        hostname: Option<&str>,
    ) -> Vec<(Cow<'static, str>, TraceAttributeValue)> {
        let mut builder_attributes = vec![
            (
                Cow::Borrowed("http.request.method"),
                TraceAttributeValue::String(self.method.as_str().to_string()),
            ),
            (
                Cow::Borrowed("url.path"),
                TraceAttributeValue::String(self.path.clone()),
            ),
            (
                Cow::Borrowed("url.scheme"),
                TraceAttributeValue::StaticStr(self.scheme),
            ),
        ];
        if let Some(server_ip) = self
            .server_ip_canonical
            .clone()
            .or_else(|| self.server_ip.clone())
        {
            builder_attributes.push((
                Cow::Borrowed("server.address"),
                TraceAttributeValue::String(server_ip),
            ));
        }
        if let Some(server_port) = self.server_port {
            builder_attributes.push((
                Cow::Borrowed("server.port"),
                TraceAttributeValue::I64(i64::from(server_port)),
            ));
        }
        if let Some(initial_client_ip_canonical) = &self.initial_client_ip_canonical {
            builder_attributes.push((
                Cow::Borrowed("client.address"),
                TraceAttributeValue::String(initial_client_ip_canonical.clone()),
            ));
        }
        if let Some(tls) = tls_params {
            builder_attributes.push((
                Cow::Borrowed("tls.protocol.version"),
                TraceAttributeValue::String(tls.protocol_version.clone()),
            ));
            builder_attributes.push((
                Cow::Borrowed("tls.cipher_suite"),
                TraceAttributeValue::String(tls.cipher_suite.clone()),
            ));
        }
        // The requested hostname is known before routing, so it is available to
        // attribute-based sampling. `server.address` stays the bound socket
        // address; this attribute names the virtual host the request targets.
        if let Some(host) = hostname {
            builder_attributes.push((
                Cow::Borrowed("ferron.host"),
                TraceAttributeValue::String(host.to_string()),
            ));
        }
        builder_attributes
    }
}

/// The trace context policy of the `http { trace }` and `trace_sampling`
/// settings.
fn trace_context_policy(settings: &crate::config::HttpTraceSettings) -> TraceContextPolicy {
    TraceContextPolicy {
        generate: settings.generate,
        default_sampled: settings.default_sampled(),
        sampling_probability: settings.sampling_probability(),
        trust_request: settings.trust_request,
    }
}

/// The request target's path and query, or the path alone when there is no query.
fn path_and_query_string(request: &HttpRequest) -> String {
    request.uri().path_and_query().map_or_else(
        || request.uri().path().to_string(),
        std::string::ToString::to_string,
    )
}

/// Request header pairs for the access log. Headers that are not visible
/// ASCII are left out.
fn collect_header_pairs(headers: &http::HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|v| (name.to_string(), v.to_string()))
        })
        .collect()
}

/// What the inner handler learned about the request, reported in the access
/// log and the request span after the response is built.
#[derive(Default)]
struct RequestReport {
    auth_user: Option<String>,
    /// The remote address after stages such as `client_ip_from_header`.
    final_remote_address: Option<SocketAddr>,
    custom_fields: Option<FxHashMap<String, CustomAccessLogField>>,
    resolved_control_plane_metadata: ControlPlaneMetadata,
    /// Route template of the matched location blocks.
    route: Option<String>,
}

/// The inner handler's result: the response, whether to hide the `Server`
/// header, and the data reported after the response.
struct InnerOutcome {
    response: Result<Response<ResponseBody>, io::Error>,
    hide_server: bool,
    report: RequestReport,
}

impl InnerOutcome {
    /// A response produced before the request reached the pipelines.
    fn early(response: Response<ResponseBody>, hide_server: bool, route: Option<String>) -> Self {
        Self {
            response: Ok(response),
            hide_server,
            report: RequestReport {
                route,
                ..RequestReport::default()
            },
        }
    }
}

/// Values of one request that the inner handler and its helpers share.
struct RequestScope<'a> {
    pipeline: &'a Pipeline<HttpContext>,
    file_pipeline: &'a Pipeline<HttpFileContext>,
    error_pipeline: &'a Pipeline<HttpErrorContext>,
    config_resolver: &'a ThreeStageResolver,
    local_address: Option<SocketAddr>,
    remote_address: Option<SocketAddr>,
    unix_socket_path: Option<PathBuf>,
    hostname: Option<String>,
    encrypted: bool,
    https_port: Option<u16>,
    request_trace_context: Option<&'a trace_context::TraceContext>,
    request_span_key: Option<&'a str>,
    events: &'a CompositeEventSink,
    timeout_duration: Option<std::time::Duration>,
    host_control_plane_metadata: ControlPlaneMetadata,
}

impl RequestScope<'_> {
    /// Logs a request error with the request's trace context and connection
    /// attributes.
    fn log_error(&self, message: String, error_type: &'static str, detail: Option<String>) {
        emit_error_with_trace(
            self.events,
            message,
            self.request_trace_context
                .and_then(trace_context::to_event_trace_context),
            get_error_log_attributes(
                error_type,
                detail,
                self.local_address,
                self.remote_address,
                self.unix_socket_path.clone(),
            ),
        );
    }

    /// The built-in error page for `status`, using the global `admin_email`.
    fn builtin_error(&self, status: u16) -> Response<ResponseBody> {
        let admin_email = self.config_resolver.global().and_then(|g| {
            g.get_value("admin_email")
                .and_then(|v| v.as_string_with_interpolations(&HashMap::new()))
        });
        builtin_error_response(
            status,
            None,
            admin_email,
            self.request_trace_context.map(|tc| tc.trace_id.as_str()),
        )
    }

    /// The response for a request rejected before routing: the error
    /// pipeline's response if it produces one, else the built-in page.
    #[expect(
        clippy::future_not_send,
        reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
    )]
    async fn reject_before_routing(&self, status: u16) -> InnerOutcome {
        let response = execute_error_pipeline(
            self.error_pipeline,
            self.events,
            ErrorPipelineInput {
                error_code: status,
                headers: None,
                configuration: LayeredConfiguration::default(),
                trace_context: None,
                parent_span_key: self.request_span_key,
                control_plane_metadata: self.host_control_plane_metadata.clone(),
                variables: HashMap::default(),
            },
        )
        .await
        .unwrap_or_else(|| self.builtin_error(status));
        InnerOutcome::early(response, false, None)
    }
}

/// Handles one HTTP request: normalizes it, resolves its configuration, runs
/// the pipelines, and reports metrics, the access log and the request span.
///
/// # Errors
///
/// Returns an error when a pipeline stage aborts the request
/// ([`HttpResponse::Abort`]); the connection handler then drops the
/// connection instead of sending a response.
#[expect(
    clippy::too_many_arguments,
    reason = "public entry point also called by the fuzz targets outside this crate; grouping the connection values is a separate change to those callers"
)]
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
#[cfg_attr(
    not(feature = "fuzz"),
    expect(
        unreachable_pub,
        reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
    )
)]
pub async fn request_handler(
    mut request: HttpRequest,
    pipeline: &Pipeline<HttpContext>,
    file_pipeline: &Pipeline<HttpFileContext>,
    error_pipeline: &Pipeline<HttpErrorContext>,
    config_resolver: &ThreeStageResolver,
    local_address: Option<SocketAddr>,
    remote_address: Option<SocketAddr>,
    unix_socket_path: Option<PathBuf>,
    hostname: Option<String>,
    encrypted: bool,
    http3_alt_svc: bool,
    https_port: Option<u16>,
    events: CompositeEventSink,
    timeout_duration: Option<std::time::Duration>,
    peer_identity: Option<Vec<rustls::pki_types::CertificateDer<'static>>>,
    tls_params: Option<&ferron_tls::TlsConnectionParams>,
    host_control_plane_metadata: ControlPlaneMetadata,
    host_control_plane_span_links: Option<
        Arc<Vec<ferron_observability::control_plane::SpanLinkConfig>>,
    >,
    trace_settings: Arc<crate::config::HttpTraceSettings>,
) -> Result<Response<ResponseBody>, io::Error> {
    // Normalize HTTP/2 and HTTP/3 requests
    if matches!(
        request.version(),
        http::Version::HTTP_2 | http::Version::HTTP_3
    ) {
        normalize_http2_http3_request(&mut request);
    }

    let has_traces = events.has_trace_sinks();
    let metadata = (!events.is_empty())
        .then(|| RequestMetadata::capture(&request, encrypted, local_address, remote_address));

    // `trace` and `trace_sampling` are resolved from the global block plus the
    // matched host block before routing, so per-host settings apply here.
    let (mut request_trace_context, external_parent) =
        resolve_request_trace_context(&request, trace_context_policy(&trace_settings), has_traces);
    let request_span_key = metadata
        .as_ref()
        .filter(|_| has_traces)
        .and_then(|metadata| {
            start_request_span(
                &events,
                &request,
                metadata.span_builder_attributes(tls_params, hostname.as_deref()),
                external_parent,
                request_trace_context
                    .as_ref()
                    .and_then(to_event_trace_context),
                convert_control_plane_span_links(host_control_plane_span_links.as_ref()),
                host_control_plane_metadata.clone(),
            )
        });

    // Maybe trace is sampled away...
    if let (None, Some(ctx)) = (&request_span_key, &mut request_trace_context) {
        ctx.sampled = false;
    }
    let event_trace_context = request_trace_context
        .as_ref()
        .and_then(to_event_trace_context);

    ferron_core::admin::ADMIN_METRICS
        .requests_total
        .fetch_add(1, Ordering::Relaxed);

    let active_request_guard = metadata.as_ref().map(|metadata| {
        ActiveRequestGuard::new(
            metadata.metric_attrs.clone(),
            event_trace_context.clone(),
            &events,
        )
    });

    let request_timer = std::time::Instant::now();

    // Collect request headers before moving `request` into handler_inner
    // (only needed for access logging, skip when no access sinks are configured,
    // even if metrics/traces sinks are present)
    let request_headers = if events.has_access_sinks() {
        collect_header_pairs(request.headers())
    } else {
        Vec::new()
    };

    let scope = RequestScope {
        pipeline,
        file_pipeline,
        error_pipeline,
        config_resolver,
        local_address,
        remote_address,
        unix_socket_path,
        hostname,
        encrypted,
        https_port,
        request_trace_context: request_trace_context.as_ref(),
        request_span_key: request_span_key.as_deref(),
        events: &events,
        timeout_duration,
        host_control_plane_metadata,
    };
    let InnerOutcome {
        mut response,
        hide_server,
        report,
    } = request_handler_inner(request, &scope, peer_identity).await;

    if let Some(metadata) = metadata {
        // Compute duration and extract response info only when some sink may consume them.
        let completion = Completion {
            events: &events,
            metadata,
            report,
            request_headers,
            remote_address,
            request_span_key,
            trace_context: event_trace_context,
            duration_secs: request_timer.elapsed().as_secs_f64(),
            timestamp: chrono::Local::now(),
        };
        // Decrement active requests before the request metrics are emitted.
        // It would happen even when the pipeline timed out...
        drop(active_request_guard);
        emit_request_completion(completion, &response);
    }

    if let Ok(response) = &mut response {
        let http3_alt_port = if http3_alt_svc && encrypted {
            https_port.or_else(|| local_address.map(|la| la.port()))
        } else {
            None
        };
        add_response_headers(response, http3_alt_port, hide_server);
    }
    response
}

/// Starts the `ferron.request` span. Returns its key, or `None` when the
/// sinks sampled it away.
fn start_request_span(
    events: &CompositeEventSink,
    request: &HttpRequest,
    builder_attributes: Vec<(Cow<'static, str>, TraceAttributeValue)>,
    parent: Option<ferron_observability::Parent>,
    trace_context: Option<ferron_observability::EventTraceContext>,
    links: Vec<ferron_observability::SpanLink>,
    control_plane_metadata: ControlPlaneMetadata,
) -> Option<String> {
    let request_span_key = next_span_key("request");
    let emitted = events.emit(Event::Trace(TraceEvent::StartSpan {
        key: Cow::Owned(request_span_key.clone()),
        name: Cow::Borrowed("ferron.request"),
        parent,
        trace_context,
        builder_attributes,
        attributes: vec![(
            "url.full",
            TraceAttributeValue::String(path_and_query_string(request)),
        )],
        links,
        control_plane_metadata,
    }));
    emitted.then_some(request_span_key)
}

/// Adds the `Alt-Svc` header for HTTP/3 and, unless hidden, `Server: Ferron`.
fn add_response_headers(
    response: &mut Response<ResponseBody>,
    http3_alt_port: Option<u16>,
    hide_server: bool,
) {
    add_http3_alt_svc_header(response.headers_mut(), http3_alt_port);
    if !hide_server {
        response
            .headers_mut()
            .insert(http::header::SERVER, HeaderValue::from_static("Ferron"));
    }
}

/// Everything reported once a request has a response.
struct Completion<'a> {
    events: &'a CompositeEventSink,
    metadata: RequestMetadata,
    report: RequestReport,
    request_headers: Vec<(String, String)>,
    /// The remote address of the connection, used when no stage changed it.
    remote_address: Option<SocketAddr>,
    request_span_key: Option<String>,
    trace_context: Option<ferron_observability::EventTraceContext>,
    duration_secs: f64,
    timestamp: chrono::DateTime<chrono::Local>,
}

/// Status, `Content-Length` and headers of a response, for metrics and the
/// access log. A failed request is reported as status 500.
fn response_summary(
    response: &Result<Response<ResponseBody>, io::Error>,
) -> (u16, Option<u64>, Vec<(String, String)>) {
    response.as_ref().map_or_else(
        |_| (500, None, vec![]),
        |r| {
            let content_length = r
                .headers()
                .get(http::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse().ok());
            (
                r.status().as_u16(),
                content_length,
                collect_header_pairs(r.headers()),
            )
        },
    )
}

/// Emits the request duration and count metrics, the access log and the end
/// of the request span.
fn emit_request_completion(
    completion: Completion<'_>,
    response: &Result<Response<ResponseBody>, io::Error>,
) {
    let Completion {
        events,
        metadata,
        report,
        request_headers,
        remote_address,
        request_span_key,
        trace_context,
        duration_secs,
        timestamp,
    } = completion;
    let (status_code, content_length, response_headers) = response_summary(response);

    emit_request_metrics(
        events,
        metadata.metric_attrs,
        status_code,
        duration_secs,
        trace_context.as_ref(),
    );

    // Use the potentially modified remote_address (e.g. from X-Forwarded-For stage)
    // for access log fields, falling back to the original if not provided.
    let effective_remote = report.final_remote_address.or(remote_address);
    events.emit(Event::Access(Arc::new(HttpAccessLog {
        path: metadata.path,
        path_and_query: metadata.path_and_query,
        method: metadata.method.as_str().to_string(),
        version: Cow::Borrowed(metadata.version),
        scheme: Cow::Borrowed(metadata.scheme),
        client_ip: effective_remote.map(|er| er.ip().to_string()),
        client_port: effective_remote.map(|er| er.port()),
        client_ip_canonical: effective_remote.map(|er| canonicalize_ip(er.ip())),
        server_ip: metadata.server_ip,
        server_port: metadata.server_port,
        server_ip_canonical: metadata.server_ip_canonical,
        auth_user: report.auth_user,
        status: status_code,
        content_length,
        duration_secs,
        request_headers,
        response_headers,
        timestamp,
        trace_context,
        custom_fields: report.custom_fields,
        control_plane_metadata: report.resolved_control_plane_metadata.clone(),
    })));

    if let Some(request_span_key) = request_span_key {
        let error_description = response
            .as_ref()
            .err()
            .map(std::string::ToString::to_string);
        let mut end_attrs = Vec::with_capacity(3);
        end_attrs.push((
            "http.response.status_code",
            TraceAttributeValue::I64(i64::from(status_code)),
        ));
        // The OpenTelemetry `http.route` attribute is the matched route template.
        // Omit it when no `location` block matched, rather than reporting a
        // placeholder that reads like a real route.
        if let Some(route) = report.route {
            end_attrs.push(("http.route", TraceAttributeValue::String(route)));
        }
        if status_code >= 400 {
            end_attrs.push((
                "error.type",
                TraceAttributeValue::String(status_code.to_string()),
            ));
        }
        events.emit(Event::Trace(TraceEvent::EndSpan {
            key: Cow::Owned(request_span_key),
            name: Cow::Borrowed("ferron.request"),
            error: error_description,
            attributes: end_attrs,
            control_plane_metadata: report.resolved_control_plane_metadata,
        }));
    }
}

/// UCUM annotation unit of the request count metric.
const REQUEST_COUNT_UNIT: &str = "{request}";

/// Emits `http.server.request.duration` and `ferron.http.server.request_count`.
fn emit_request_metrics(
    events: &CompositeEventSink,
    metric_attrs: Vec<(&'static str, MetricAttributeValue)>,
    status_code: u16,
    duration_secs: f64,
    trace_context: Option<&ferron_observability::EventTraceContext>,
) {
    let status_code_attr = (
        "http.response.status_code",
        MetricAttributeValue::I64(i64::from(status_code)),
    );
    let error_type_attr = (status_code >= 400).then(|| {
        (
            "error.type",
            MetricAttributeValue::String(status_code.to_string()),
        )
    });

    let extra_capacity = if error_type_attr.is_some() { 2 } else { 1 };
    let base_len = metric_attrs.len();
    let mut request_count_attrs = Vec::with_capacity(base_len + extra_capacity);
    request_count_attrs.extend(metric_attrs.iter().cloned());
    request_count_attrs.push(status_code_attr.clone());
    if let Some(ref attr) = error_type_attr {
        request_count_attrs.push(attr.clone());
    }

    let mut duration_attrs = Vec::with_capacity(base_len + extra_capacity);
    duration_attrs.extend(metric_attrs);
    duration_attrs.push(status_code_attr);
    if let Some(attr) = error_type_attr {
        duration_attrs.push(attr);
    }

    events.emit(Event::Metric(MetricEvent {
        name: "http.server.request.duration",
        attributes: duration_attrs,
        ty: MetricType::Histogram(Some(Cow::Borrowed(REQUEST_DURATION_BUCKETS))),
        value: MetricValue::F64(duration_secs),
        unit: Some("s"),
        description: Some("Duration of HTTP server requests."),
        trace_context: trace_context.cloned(),
    }));

    events.emit(Event::Metric(MetricEvent {
        name: "ferron.http.server.request_count",
        attributes: request_count_attrs,
        ty: MetricType::Counter,
        value: MetricValue::U64(1),
        unit: Some(REQUEST_COUNT_UNIT),
        description: Some("Number of HTTP server requests."),
        trace_context: trace_context.cloned(),
    }));
}

/// Normalizes the `Host` header, validates and canonicalizes the request
/// path, and returns the path used for configuration resolution.
///
/// # Errors
///
/// Returns the 400 response to send when the `Host` header, a CONNECT
/// target or the request path is invalid.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn prepare_routing_path(
    request: &mut HttpRequest,
    scope: &RequestScope<'_>,
) -> Result<String, Box<InnerOutcome>> {
    // Normalize "Host" header
    if let Err(e) = normalize_host_header(request, scope.events) {
        scope.log_error(
            format!("Host header normalization error: {e}"),
            "host_header_error",
            Some(e.to_string()),
        );
        return Err(Box::new(scope.reject_before_routing(400).await));
    }

    // CONNECT requests use authority-form URI (RFC 7231 section 4.3.6).
    // Skip path-based canonicalization; the forward proxy stage will handle
    // CONNECT, and the routing path "/" lets the config resolver find the
    // applicable configuration.
    if request.method() == http::Method::CONNECT {
        // Deny CONNECT requests with path (CONNECT requests are authority-form only)
        if !request.uri().path().is_empty() {
            scope.log_error(
                "CONNECT requests must use authority-form URI".to_string(),
                "connect_path_error",
                None,
            );
            return Err(Box::new(InnerOutcome::early(
                scope.builtin_error(400),
                false,
                None,
            )));
        }
        return Ok("/".into());
    }

    let global_config = scope.config_resolver.global();
    // Reject backslashes in URL (unless disabled by configuration)
    let reject_backslash = global_config
        .as_ref()
        .and_then(|g| get_http_nested_boolean(g, "url_reject_backslash"))
        .unwrap_or(true);
    if let Err(e) = check_backslash_in_path(request.uri().path(), reject_backslash) {
        scope.log_error(
            format!("Invalid request URL: {e}"),
            "url_backslash_error",
            Some(e.to_string()),
        );
        return Err(Box::new(scope.reject_before_routing(400).await));
    }

    // Decode location for configuration resolution (routing-only, compute forwarding lazily).
    let url_sanitize_enabled = global_config
        .as_ref()
        .and_then(|g| get_http_nested_boolean(g, "url_sanitize"))
        .unwrap_or(true);
    // Canonicalize + "sanitize" request URL
    let routing = match canonicalize_path(request.uri().path()) {
        Ok(canonicalized) => {
            let routing = canonicalized.routing.into_owned();
            if url_sanitize_enabled && canonicalized.forwarding != request.uri().path() {
                let forwarding = canonicalized.forwarding.into_owned();
                if let Err(e) = sanitize_request_url(request, &forwarding) {
                    scope.log_error(
                        format!("URL sanitization error: {e}"),
                        "url_sanitize_error",
                        Some(e.to_string()),
                    );
                    return Err(Box::new(scope.reject_before_routing(400).await));
                }
            }
            routing
        }
        Err(e) => {
            scope.log_error(
                format!("Invalid request URL pathname: {e}"),
                "url_path_error",
                Some(e.to_string()),
            );
            return Err(Box::new(scope.reject_before_routing(400).await));
        }
    };
    Ok(routing)
}

/// Builds the context used for configuration resolution and the pipelines.
/// All interpolation variables (request.*, server.*, remote.*) are resolved
/// from this context rather than pre-populated in a map.
fn build_request_context(
    request: HttpRequest,
    scope: &RequestScope<'_>,
    routing_path: &str,
    peer_identity: Option<Vec<rustls::pki_types::CertificateDer<'static>>>,
) -> HttpContext {
    let mut ctx = HttpContext::default();
    ctx.events = scope.events.clone();
    ctx.configuration = LayeredConfiguration::default();
    ctx.hostname.clone_from(&scope.hostname);
    ctx.routing_uri = routing_path.parse().ok();
    ctx.encrypted = scope.encrypted;
    ctx.local_address = scope.local_address;
    ctx.remote_address = scope.remote_address;
    ctx.https_port = scope.https_port;
    ctx.req = Some(request);

    // Attach parsed or generated trace context to the HttpContext extensions so stages/modules can access it.
    if let Some(tc) = scope.request_trace_context {
        ctx.insert::<trace_context::TraceContextKey>(tc.clone());
    }

    // Attach mTLS certificates so stages/modules can access them.
    if let Some(peer_identity) = peer_identity {
        ctx.insert::<MtlsCertificates>(MtlsCertificates(peer_identity));
    }
    ctx
}

/// The response when no configuration matches the request: the error
/// pipeline's 404 response if it produces one, else the built-in page.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn not_found_response(scope: &RequestScope<'_>, ctx: &HttpContext) -> InnerOutcome {
    if let Some(response) = execute_error_pipeline(
        scope.error_pipeline,
        scope.events,
        ErrorPipelineInput {
            error_code: 404,
            headers: None,
            configuration: LayeredConfiguration::default(),
            trace_context: None,
            parent_span_key: scope.request_span_key,
            control_plane_metadata: scope.host_control_plane_metadata.clone(),
            variables: ctx.variables.clone(),
        },
    )
    .await
    {
        return InnerOutcome::early(response, ctx.hide_server, None);
    }
    let admin_email = scope.config_resolver.global().and_then(|g| {
        g.get_value("admin_email")
            .and_then(|v| v.as_string_with_interpolations(ctx))
    });
    InnerOutcome::early(
        builtin_error_response(
            404,
            None,
            admin_email,
            scope.request_trace_context.map(|tc| tc.trace_id.as_str()),
        ),
        ctx.hide_server,
        None,
    )
}

/// The response to `OPTIONS *`: 200 with the configured `Allow` methods.
fn options_star_response(
    configuration: &LayeredConfiguration,
    ctx: &HttpContext,
) -> Result<Response<ResponseBody>, io::Error> {
    // `options_allowed_methods` lives inside the `http` block, so it needs the
    // nested lookup; a flat lookup would always miss it and silently fall back
    // to the default list.
    // The value can be interpolated from request data, so it is not
    // guaranteed to be usable as a header even though `ferron validate`
    // rejects an unusable configured value. Fall back to the default list
    // instead of failing the response.
    let allow_header = configuration
        .get_nested_value("http", "options_allowed_methods", false)
        .and_then(|v| v.as_string_with_interpolations(ctx))
        .and_then(|value| HeaderValue::from_str(&value).ok())
        .unwrap_or(HeaderValue::from_static(DEFAULT_OPTIONS_ALLOWED_METHODS));

    Response::builder()
        .status(200)
        .header(http::header::ALLOW, allow_header)
        .header(http::header::CONTENT_LENGTH, "0")
        .body(Empty::<Bytes>::new().map_err(|e| match e {}).boxed_unsync())
        .map_err(io::Error::other)
}

#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn request_handler_inner(
    mut request: HttpRequest,
    scope: &RequestScope<'_>,
    peer_identity: Option<Vec<rustls::pki_types::CertificateDer<'static>>>,
) -> InnerOutcome {
    let routing_path = match prepare_routing_path(&mut request, scope).await {
        Ok(routing_path) => routing_path,
        Err(outcome) => return *outcome,
    };

    let is_options_star = is_options_star_request(&request);
    let mut ctx = build_request_context(request, scope, &routing_path, peer_identity);

    let resolution = scope.config_resolver.resolve(
        scope.local_address.map(|la| la.ip()),
        scope.hostname.as_deref().unwrap_or(""),
        &routing_path,
        &ctx,
    );
    let Some(resolution) = resolution else {
        return not_found_response(scope, &ctx).await;
    };

    // Fill in the resolved configuration
    ctx.configuration = resolution.configuration.clone();
    ctx.hostname = (!resolution.location_path.hostname_segments.is_empty())
        .then_some(resolution.location_path.hostname_segments.join("."));

    // Route template for observability, built from the configured `location` block
    // names, so it stays low-cardinality (for example `/api/users/:id`).
    let route = route_template(&resolution.location_path.path_segments);

    // Extract resolved control plane metadata for post-resolution events
    let resolved_control_plane_metadata =
        ferron_observability::control_plane::ControlPlaneConfig::from_layered(&ctx.configuration)
            .map(|cp| cp.metadata);

    // Handle OPTIONS * requests (asterisk-form request target)
    // Early response before pipeline execution
    if is_options_star {
        return InnerOutcome {
            response: options_star_response(&resolution.configuration, &ctx),
            hide_server: ctx.hide_server,
            report: RequestReport {
                route,
                ..RequestReport::default()
            },
        };
    }

    // `admin_email` is interpolated while the request is out of the context,
    // as before this code was split up, so request variables do not resolve
    // in it.
    let request = ctx.req.take();
    let admin_email = resolution
        .configuration
        .get_value("admin_email", false)
        .and_then(|v| v.as_string_with_interpolations(&ctx));
    ctx.req = request;

    run_request_pipelines(
        &mut ctx,
        scope,
        &resolution,
        &routing_path,
        resolved_control_plane_metadata.clone(),
    )
    .await;

    let report = RequestReport {
        auth_user: ctx.auth_user.clone(),
        final_remote_address: ctx.remote_address,
        custom_fields: ctx.extensions.remove::<CustomAccessLogFields>(),
        resolved_control_plane_metadata,
        route,
    };
    let hide_server = ctx.hide_server;
    let response = final_response(ctx, scope, admin_email, &report).await;
    InnerOutcome {
        response,
        hide_server,
        report,
    }
}

/// Runs the main pipelines, then, if they produced an error status and an
/// error-scoped configuration applies to it, runs them again under that
/// configuration.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn run_request_pipelines(
    ctx: &mut HttpContext,
    scope: &RequestScope<'_>,
    resolution: &crate::config::resolver::ResolutionResult,
    routing_path: &str,
    control_plane_metadata: ControlPlaneMetadata,
) {
    let Some(request) = ctx.req.take() else {
        return;
    };
    let request_uri = request.uri().clone();
    let (request_parts, body) = request.into_parts();
    let cloned_request = resolution.has_error_config.then(|| {
        http::Request::from_parts(
            request_parts.clone(),
            Empty::<Bytes>::new().map_err(|e| match e {}).boxed_unsync(),
        )
    });
    ctx.req = Some(http::Request::from_parts(request_parts, body));
    ctx.original_uri = Some(request_uri);

    execute_pipeline_stages(
        ctx,
        PipelineRun {
            pipeline: scope.pipeline,
            file_pipeline: scope.file_pipeline,
            events: scope.events,
            log_prefix: "",
            path_segments: &resolution.location_path.path_segments,
            request_span_key: scope.request_span_key,
            timeout_duration: scope.timeout_duration,
            control_plane_metadata: control_plane_metadata.clone(),
        },
    )
    .await;

    let Some(HttpResponse::BuiltinError(status, _)) = ctx
        .res
        .as_ref()
        .or(Some(&HttpResponse::BuiltinError(404, None)))
    else {
        return;
    };
    let status = *status;
    if status < 400 {
        return;
    }
    ctx.previous_error = Some(status);
    if ctx.req.is_none() {
        ctx.req = cloned_request;
    }
    if ctx.req.is_none() {
        return;
    }
    let Some(error_resolution) = scope.config_resolver.resolve_error_scoped(
        scope.local_address.map(|la| la.ip()),
        scope.hostname.as_deref().unwrap_or(""),
        routing_path,
        status,
        ctx,
    ) else {
        return;
    };
    let execute_error_config = matches!(
        (
            error_resolution.configuration.layers.last(),
            resolution.configuration.layers.last(),
        ),
        (Some(config1), Some(config2)) if !Arc::ptr_eq(config1, config2)
    );
    if execute_error_config {
        ctx.configuration = error_resolution.configuration;
        ctx.res = None;

        execute_pipeline_stages(
            ctx,
            PipelineRun {
                pipeline: scope.pipeline,
                file_pipeline: scope.file_pipeline,
                events: scope.events,
                log_prefix: "Error ",
                path_segments: &resolution.location_path.path_segments,
                request_span_key: scope.request_span_key,
                timeout_duration: scope.timeout_duration,
                control_plane_metadata,
            },
        )
        .await;
    }
}

/// Turns the pipelines' result into the response: a custom response as is,
/// a built-in error through the error pipeline (or the built-in page).
///
/// # Errors
///
/// Returns an error when a stage aborted the request.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn final_response(
    ctx: HttpContext,
    scope: &RequestScope<'_>,
    admin_email: Option<String>,
    report: &RequestReport,
) -> Result<Response<ResponseBody>, io::Error> {
    let trace_context = ctx
        .extensions
        .get::<trace_context::TraceContextKey>()
        .cloned();
    let fallback_trace_id = trace_context.as_ref().map(|tc| tc.trace_id.clone());
    match ctx.res.unwrap_or(HttpResponse::BuiltinError(404, None)) {
        HttpResponse::Custom(response) => Ok(response),
        HttpResponse::BuiltinError(status, headers) => Ok(execute_error_pipeline(
            scope.error_pipeline,
            scope.events,
            ErrorPipelineInput {
                error_code: status,
                headers: headers.clone(),
                configuration: ctx.configuration.clone(),
                trace_context,
                parent_span_key: scope.request_span_key,
                control_plane_metadata: report.resolved_control_plane_metadata.clone(),
                variables: ctx.variables,
            },
        )
        .await
        .unwrap_or_else(|| {
            builtin_error_response(
                status,
                headers.as_ref(),
                admin_email,
                fallback_trace_id.as_deref(),
            )
        })),
        HttpResponse::Abort => Err(io::Error::other("Aborted")),
    }
}
