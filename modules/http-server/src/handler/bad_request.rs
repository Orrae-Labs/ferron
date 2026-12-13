use std::borrow::Cow;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use ferron_core::config::layer::LayeredConfiguration;
use ferron_core::pipeline::Pipeline;
use ferron_http::HttpErrorContext;
use ferron_observability::{
    CompositeEventSink, Event, MetricAttributeValue, MetricEvent, MetricType, MetricValue,
    TraceAttributeValue, TraceEvent,
};
use http::{HeaderValue, Response};

use crate::handler::observability::get_error_log_attributes;

use super::observability::next_span_key;
use super::request_utils::{
    builtin_error_response, convert_control_plane_span_links, emit_error, execute_error_pipeline,
    ErrorPipelineInput,
};
use super::ResponseBody;

/// The connection whose request is rejected before request handling.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct RejectedConnection<'a> {
    pub local_address: Option<SocketAddr>,
    pub remote_address: Option<SocketAddr>,
    pub unix_socket_path: Option<PathBuf>,
    pub error_pipeline: &'a Pipeline<HttpErrorContext>,
    pub events: CompositeEventSink,
    pub control_plane_metadata: Option<Arc<std::collections::BTreeMap<String, String>>>,
    pub control_plane_span_links:
        Option<Arc<Vec<ferron_observability::control_plane::SpanLinkConfig>>>,
}

/// UCUM annotation unit of the request count metric.
const REQUEST_COUNT_UNIT: &str = "{request}";

/// Builds the response for a request that was malformed (400) or timed out
/// (408) before request handling.
///
/// The rejection is reported in the log, the
/// `ferron.http.server.pre_handler_request_count` metric and a request span.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) async fn bad_request_handler(
    is_timeout: bool,
    connection: RejectedConnection<'_>,
) -> Response<ResponseBody> {
    let RejectedConnection {
        local_address,
        remote_address,
        unix_socket_path,
        error_pipeline,
        events,
        control_plane_metadata,
        control_plane_span_links,
    } = connection;
    let status_code = if is_timeout { 408 } else { 400 };
    ferron_core::admin::ADMIN_METRICS
        .requests_total
        .fetch_add(1, Ordering::Relaxed);
    let request_span_key = events
        .has_trace_sinks()
        .then(|| next_span_key("request"))
        .and_then(|request_span_key| {
            let emitted = events.emit(Event::Trace(TraceEvent::StartSpan {
                key: Cow::Owned(request_span_key.clone()),
                name: Cow::Borrowed("ferron.request"),
                parent: None,
                trace_context: None,
                builder_attributes: vec![],
                attributes: vec![(
                    "ferron.http.request.stage",
                    TraceAttributeValue::StaticStr("pre_handler"),
                )],
                links: convert_control_plane_span_links(control_plane_span_links.as_ref()),
                control_plane_metadata: control_plane_metadata.clone(),
            }));
            emitted.then_some(request_span_key)
        });
    let error_type = if is_timeout { "timeout" } else { "bad_request" };
    emit_error(
        &events,
        format!(
            "{} request error: {}",
            status_code,
            if is_timeout {
                "request timed out"
            } else {
                "bad request"
            }
        ),
        get_error_log_attributes(
            error_type,
            None,
            local_address,
            remote_address,
            unix_socket_path,
        ),
    );
    emit_pre_handler_metric(&events, status_code);
    let mut response = execute_error_pipeline(
        error_pipeline,
        &events,
        ErrorPipelineInput {
            error_code: status_code,
            headers: None,
            configuration: LayeredConfiguration::default(),
            trace_context: None,
            parent_span_key: request_span_key.as_deref(),
            control_plane_metadata: control_plane_metadata.clone(),
            variables: rustc_hash::FxHashMap::default(),
        },
    )
    .await
    .unwrap_or_else(|| builtin_error_response(status_code, None, None, None));
    response
        .headers_mut()
        .insert(http::header::SERVER, HeaderValue::from_static("Ferron"));
    if let Some(request_span_key) = request_span_key {
        events.emit(Event::Trace(TraceEvent::EndSpan {
            key: Cow::Owned(request_span_key),
            name: Cow::Borrowed("ferron.request"),
            error: Some(format!("HTTP error {status_code}")),
            attributes: vec![(
                "http.response.status_code",
                TraceAttributeValue::I64(i64::from(status_code)),
            )],
            control_plane_metadata,
        }));
    }
    response
}

/// Emits `ferron.http.server.pre_handler_request_count` for one rejection.
fn emit_pre_handler_metric(events: &CompositeEventSink, status_code: u16) {
    events.emit(Event::Metric(MetricEvent {
        name: "ferron.http.server.pre_handler_request_count",
        attributes: vec![
            (
                "http.response.status_code",
                MetricAttributeValue::I64(i64::from(status_code)),
            ),
            (
                "ferron.http.request.stage",
                MetricAttributeValue::StaticStr("pre_handler"),
            ),
            (
                "error.type",
                MetricAttributeValue::String(status_code.to_string()),
            ),
        ],
        ty: MetricType::Counter,
        value: MetricValue::U64(1),
        unit: Some(REQUEST_COUNT_UNIT),
        description: Some(
            "Number of malformed or timed-out HTTP requests rejected before request handling.",
        ),
        trace_context: None,
    }));
}
