//! Logging and metric emission helpers.

use ferron_observability::{
    CompositeEventSink, Event, LogAttributeValue, LogEvent, LogLevel, MetricAttributeValue,
    MetricEvent, MetricType, MetricValue,
};

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn emit_log(
    event_sink: &CompositeEventSink,
    level: LogLevel,
    summary: &'static str,
    message: String,
    target: &'static str,
    attributes: Vec<(&'static str, LogAttributeValue)>,
) {
    event_sink.emit(Event::Log(LogEvent {
        level,
        message,
        summary: summary.into(),
        target,
        attributes,
        trace_context: None,
    }));
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn emit_metric(
    event_sink: &CompositeEventSink,
    name: &'static str,
    value: MetricValue,
    ty: MetricType,
    unit: Option<&'static str>,
    description: Option<&'static str>,
    attributes: Vec<(&'static str, MetricAttributeValue)>,
) {
    event_sink.emit(Event::Metric(MetricEvent {
        name,
        attributes,
        ty,
        value,
        unit,
        description,
        trace_context: None,
    }));
}
