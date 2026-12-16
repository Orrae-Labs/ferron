use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ferron_observability::baggage::{BaggageKeyPromotion, SignalSet};
use ferron_observability::{
    AccessEvent, AccessVisitor, EventTraceContext, LogAttributeValue, LogEvent, LogLevel,
    MetricAttributeValue, Parent, SpanLink, TraceAttributeValue, TraceEvent,
};

use crate::config::LogStyle;
use crate::convert::CorrelationContext;
use crate::convert::{
    OtelAccessAttributeVisitor, build_access_log_record, build_log_record, build_resource,
    convert_trace_event, metric_key_values, nanos, sanitize_label_value,
};
use crate::proto::opentelemetry::proto::common::v1::any_value::Value;
use crate::proto::opentelemetry::proto::common::v1::{AnyValue, KeyValue};
use crate::proto::opentelemetry::proto::logs::v1::SeverityNumber;
use crate::proto::opentelemetry::proto::trace::v1::{span, status};

const TRACE_ID_HEX: &str = "0123456789abcdef0123456789abcdef";
const SPAN_ID_HEX: &str = "0123456789abcdef";

fn now() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_700_000_000)
}

fn later() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_700_000_001)
}

fn start_event(name: &'static str) -> TraceEvent {
    TraceEvent::StartSpan {
        key: Cow::Borrowed(name),
        name: Cow::Borrowed(name),
        parent: None,
        trace_context: None,
        builder_attributes: vec![],
        attributes: vec![],
        links: vec![],
        control_plane_metadata: None,
    }
}

fn find_attr<'a>(attrs: &'a [KeyValue], key: &str) -> Option<&'a AnyValue> {
    attrs
        .iter()
        .find(|kv| kv.key == key)
        .and_then(|kv| kv.value.as_ref())
}

fn str_value(value: &AnyValue) -> Option<&str> {
    match value.value.as_ref()? {
        Value::StringValue(s) => Some(s),
        Value::BoolValue(_)
        | Value::IntValue(_)
        | Value::DoubleValue(_)
        | Value::ArrayValue(_)
        | Value::KvlistValue(_)
        | Value::BytesValue(_)
        | Value::StringValueStrindex(_) => None,
    }
}

fn int_value(value: &AnyValue) -> Option<i64> {
    match value.value.as_ref()? {
        Value::IntValue(i) => Some(*i),
        Value::StringValue(_)
        | Value::BoolValue(_)
        | Value::DoubleValue(_)
        | Value::ArrayValue(_)
        | Value::KvlistValue(_)
        | Value::BytesValue(_)
        | Value::StringValueStrindex(_) => None,
    }
}

fn bool_value(value: &AnyValue) -> Option<bool> {
    match value.value.as_ref()? {
        Value::BoolValue(b) => Some(*b),
        Value::StringValue(_)
        | Value::IntValue(_)
        | Value::DoubleValue(_)
        | Value::ArrayValue(_)
        | Value::KvlistValue(_)
        | Value::BytesValue(_)
        | Value::StringValueStrindex(_) => None,
    }
}

fn double_value(value: &AnyValue) -> Option<f64> {
    match value.value.as_ref()? {
        Value::DoubleValue(d) => Some(*d),
        Value::StringValue(_)
        | Value::BoolValue(_)
        | Value::IntValue(_)
        | Value::ArrayValue(_)
        | Value::KvlistValue(_)
        | Value::BytesValue(_)
        | Value::StringValueStrindex(_) => None,
    }
}

#[test]
fn correlation_context_tracks_active_spans() {
    let mut ctx = CorrelationContext::new();
    let event = TraceEvent::StartSpan {
        key: Cow::Borrowed("ferron.request_handler"),
        name: Cow::Borrowed("ferron.request_handler"),
        parent: None,
        trace_context: Some(EventTraceContext {
            trace_id: [b'0'; 32],
            span_id: [b'0'; 16],
            baggage: Some("a=b".to_string()),
            tracestate: None,
            sampled: Some(true),
        }),
        builder_attributes: vec![],
        attributes: vec![],
        links: vec![],
        control_plane_metadata: None,
    };
    convert_trace_event(&event, &mut ctx, &[], None, now());

    let span = ctx
        .get_span("ferron.request_handler")
        .expect("should have active span");
    assert_eq!(span.trace_id.len(), 16);
    assert_eq!(span.span_id.len(), 8);
}

#[test]
fn start_span_stores_span_with_attributes() {
    let mut correlation = CorrelationContext::new();
    let event = TraceEvent::StartSpan {
        key: Cow::Borrowed("test.span"),
        name: Cow::Borrowed("test.span"),
        parent: None,
        trace_context: None,
        builder_attributes: vec![(
            Cow::Borrowed("builder.key"),
            TraceAttributeValue::String("builder-value".to_string()),
        )],
        attributes: vec![
            (
                "http.request.method",
                TraceAttributeValue::String("GET".to_string()),
            ),
            (
                "url.path",
                TraceAttributeValue::String("/api/test".to_string()),
            ),
            ("http.response.status_code", TraceAttributeValue::I64(200)),
            ("flag", TraceAttributeValue::Bool(true)),
            ("ratio", TraceAttributeValue::F64(0.5)),
        ],
        links: vec![],
        control_plane_metadata: None,
    };
    convert_trace_event(&event, &mut correlation, &[], None, now());

    let span = correlation.get_span("test.span").expect("span stored");
    assert_eq!(span.name, "test.span");
    assert_eq!(span.kind, i32::from(span::SpanKind::Internal));
    assert_eq!(span.trace_id.len(), 16);
    assert_eq!(span.span_id.len(), 8);
    assert_eq!(span.parent_span_id, [] as [u8; 0]);
    assert_eq!(span.start_time_unix_nano, nanos(now()));
    assert_eq!(span.end_time_unix_nano, 0);
    assert_eq!(span.flags, 1, "AlwaysOn sampler: span is sampled");

    assert_eq!(
        str_value(find_attr(&span.attributes, "builder.key").unwrap()).unwrap(),
        "builder-value"
    );
    assert_eq!(
        str_value(find_attr(&span.attributes, "http.request.method").unwrap()).unwrap(),
        "GET"
    );
    assert_eq!(
        str_value(find_attr(&span.attributes, "url.path").unwrap()).unwrap(),
        "/api/test"
    );
    assert_eq!(
        int_value(find_attr(&span.attributes, "http.response.status_code").unwrap()).unwrap(),
        200
    );
    assert!(bool_value(find_attr(&span.attributes, "flag").unwrap()).unwrap());
    assert_eq!(
        double_value(find_attr(&span.attributes, "ratio").unwrap()).unwrap(),
        0.5
    );
}

#[test]
fn start_span_ferron_request_uses_server_kind() {
    let mut correlation = CorrelationContext::new();
    let event = TraceEvent::StartSpan {
        key: Cow::Borrowed("ferron.request"),
        name: Cow::Borrowed("ferron.request"),
        parent: None,
        trace_context: None,
        builder_attributes: vec![],
        attributes: vec![],
        links: vec![],
        control_plane_metadata: None,
    };
    convert_trace_event(&event, &mut correlation, &[], None, now());

    let span = correlation.get_span("ferron.request").unwrap();
    assert_eq!(span.kind, i32::from(span::SpanKind::Server));
}

#[test]
fn start_span_carries_tracestate_for_extrapolation() {
    let mut correlation = CorrelationContext::new();
    let event = TraceEvent::StartSpan {
        key: Cow::Borrowed("test.span"),
        name: Cow::Borrowed("ferron.request"),
        parent: None,
        trace_context: Some(EventTraceContext {
            trace_id: TRACE_ID_HEX.as_bytes().try_into().unwrap(),
            span_id: SPAN_ID_HEX.as_bytes().try_into().unwrap(),
            baggage: None,
            sampled: Some(true),
            // `ot` is the OpenTelemetry sampling probability a backend reads to
            // extrapolate counts from a partially sampled trace.
            tracestate: Some("ot=0.1".to_string()),
        }),
        builder_attributes: vec![],
        attributes: vec![],
        links: vec![],
        control_plane_metadata: None,
    };
    convert_trace_event(&event, &mut correlation, &[], None, now());

    let span = correlation.get_span("test.span").unwrap();
    assert_eq!(span.trace_state, "ot=0.1");
}

#[test]
fn start_span_flags_follow_the_sampling_decision() {
    let span_for = |sampled: Option<bool>| {
        let mut correlation = CorrelationContext::new();
        let event = TraceEvent::StartSpan {
            key: Cow::Borrowed("test.span"),
            name: Cow::Borrowed("ferron.request"),
            parent: None,
            trace_context: Some(EventTraceContext {
                trace_id: TRACE_ID_HEX.as_bytes().try_into().unwrap(),
                span_id: SPAN_ID_HEX.as_bytes().try_into().unwrap(),
                baggage: None,
                sampled,
                tracestate: None,
            }),
            builder_attributes: vec![],
            attributes: vec![],
            links: vec![],
            control_plane_metadata: None,
        };
        convert_trace_event(&event, &mut correlation, &[], None, now());
        correlation.get_span("test.span").unwrap().flags
    };

    assert_eq!(span_for(Some(true)), 1);
    assert_eq!(span_for(Some(false)), 0);
    // An unrecorded decision is treated as sampled so spans are not dropped
    // downstream for lacking a flag.
    assert_eq!(span_for(None), 1);
}

#[test]
fn start_span_without_tracestate_leaves_trace_state_empty() {
    let mut correlation = CorrelationContext::new();
    let event = TraceEvent::StartSpan {
        key: Cow::Borrowed("test.span"),
        name: Cow::Borrowed("ferron.request"),
        parent: None,
        trace_context: Some(EventTraceContext {
            trace_id: TRACE_ID_HEX.as_bytes().try_into().unwrap(),
            span_id: SPAN_ID_HEX.as_bytes().try_into().unwrap(),
            baggage: None,
            sampled: Some(true),
            tracestate: None,
        }),
        builder_attributes: vec![],
        attributes: vec![],
        links: vec![],
        control_plane_metadata: None,
    };
    convert_trace_event(&event, &mut correlation, &[], None, now());

    let span = correlation.get_span("test.span").unwrap();
    assert_eq!(span.trace_state, "");
}

#[test]
fn start_span_uses_requested_trace_and_span_ids() {
    let mut correlation = CorrelationContext::new();
    let event = TraceEvent::StartSpan {
        key: Cow::Borrowed("test.span"),
        name: Cow::Borrowed("test.span"),
        parent: None,
        trace_context: Some(EventTraceContext {
            trace_id: [b'0'; 32],
            span_id: [b'0'; 16],
            baggage: None,
            sampled: Some(true),
            tracestate: None,
        }),
        builder_attributes: vec![],
        attributes: vec![],
        links: vec![],
        control_plane_metadata: None,
    };
    // Zero IDs are invalid: the span must fall back to generated IDs.
    convert_trace_event(&event, &mut correlation, &[], None, now());
    let span = correlation.get_span("test.span").unwrap();
    assert_ne!(span.trace_id, vec![0u8; 16]);
    assert_ne!(span.span_id, vec![0u8; 8]);

    let mut correlation = CorrelationContext::new();
    let event = TraceEvent::StartSpan {
        key: Cow::Borrowed("test.span"),
        name: Cow::Borrowed("test.span"),
        parent: None,
        trace_context: Some(EventTraceContext {
            trace_id: TRACE_ID_HEX.as_bytes().try_into().unwrap(),
            span_id: SPAN_ID_HEX.as_bytes().try_into().unwrap(),
            baggage: None,
            sampled: Some(true),
            tracestate: None,
        }),
        builder_attributes: vec![],
        attributes: vec![],
        links: vec![],
        control_plane_metadata: None,
    };
    convert_trace_event(&event, &mut correlation, &[], None, now());
    let span = correlation.get_span("test.span").unwrap();
    assert_eq!(span.trace_id, hex::decode(TRACE_ID_HEX).unwrap());
    assert_eq!(span.span_id, hex::decode(SPAN_ID_HEX).unwrap());
    assert_eq!(span.flags, 1);
}

#[test]
fn start_span_child_by_key_inherits_trace_and_parent() {
    let mut correlation = CorrelationContext::new();
    convert_trace_event(
        &start_event("parent.span"),
        &mut correlation,
        &[],
        None,
        now(),
    );
    let parent = correlation.get_span("parent.span").unwrap().clone();

    let child = TraceEvent::StartSpan {
        key: Cow::Borrowed("child.span"),
        name: Cow::Borrowed("child.span"),
        parent: Some(Parent::ByKey("parent.span".to_string())),
        trace_context: None,
        builder_attributes: vec![],
        attributes: vec![],
        links: vec![],
        control_plane_metadata: None,
    };
    convert_trace_event(&child, &mut correlation, &[], None, later());

    let span = correlation.get_span("child.span").unwrap();
    assert_eq!(span.trace_id, parent.trace_id);
    assert_eq!(span.parent_span_id, parent.span_id);
    assert_ne!(span.span_id, parent.span_id);
}

#[test]
fn start_span_child_by_id_sets_parent_span_id() {
    let mut correlation = CorrelationContext::new();
    let child = TraceEvent::StartSpan {
        key: Cow::Borrowed("child.span"),
        name: Cow::Borrowed("child.span"),
        parent: Some(Parent::ById {
            trace_id: TRACE_ID_HEX.to_string(),
            span_id: SPAN_ID_HEX.to_string(),
            sampled: Some(true),
            baggage: None,
        }),
        trace_context: None,
        builder_attributes: vec![],
        attributes: vec![],
        links: vec![],
        control_plane_metadata: None,
    };
    convert_trace_event(&child, &mut correlation, &[], None, now());

    let span = correlation.get_span("child.span").unwrap();
    assert_eq!(span.trace_id, hex::decode(TRACE_ID_HEX).unwrap());
    assert_eq!(span.parent_span_id, hex::decode(SPAN_ID_HEX).unwrap());
}

#[test]
fn start_span_promotes_baggage_per_signal() {
    let mut correlation = CorrelationContext::new();
    let promotions = vec![
        BaggageKeyPromotion {
            baggage_key: "tenant.id".to_string(),
            attribute_name: None,
            signals: None,
            max_distinct: None,
        },
        BaggageKeyPromotion {
            baggage_key: "user.role".to_string(),
            attribute_name: Some("ferron.user_role".to_string()),
            signals: Some(SignalSet::LOGS),
            max_distinct: None,
        },
    ];

    let event = TraceEvent::StartSpan {
        key: Cow::Borrowed("test.span"),
        name: Cow::Borrowed("test.span"),
        parent: None,
        trace_context: Some(EventTraceContext {
            trace_id: TRACE_ID_HEX.as_bytes().try_into().unwrap(),
            span_id: SPAN_ID_HEX.as_bytes().try_into().unwrap(),
            baggage: Some("tenant.id=acme,user.role=admin,other=skip".to_string()),
            sampled: Some(true),
            tracestate: None,
        }),
        builder_attributes: vec![],
        attributes: vec![],
        links: vec![],
        control_plane_metadata: None,
    };
    convert_trace_event(&event, &mut correlation, &promotions, None, now());

    let span = correlation.get_span("test.span").unwrap();
    assert_eq!(
        str_value(find_attr(&span.attributes, "tenant.id").unwrap()).unwrap(),
        "acme"
    );
    // Promoted only to logs, not traces.
    assert!(find_attr(&span.attributes, "ferron.user_role").is_none());
    // Not a configured promotion.
    assert!(find_attr(&span.attributes, "other").is_none());
}

#[test]
fn start_span_includes_links_and_drops_malformed_ones() {
    let mut correlation = CorrelationContext::new();
    let event = TraceEvent::StartSpan {
        key: Cow::Borrowed("test.span"),
        name: Cow::Borrowed("test.span"),
        parent: None,
        trace_context: None,
        builder_attributes: vec![],
        attributes: vec![],
        links: vec![
            SpanLink {
                trace_id: TRACE_ID_HEX.to_string(),
                span_id: SPAN_ID_HEX.to_string(),
                sampled: Some(true),
                attributes: vec![(
                    "link.key".into(),
                    TraceAttributeValue::String("link-value".to_string()),
                )],
            },
            SpanLink {
                trace_id: "zzzz".to_string(),
                span_id: "zzzz".to_string(),
                sampled: None,
                attributes: vec![],
            },
        ],
        control_plane_metadata: None,
    };
    convert_trace_event(&event, &mut correlation, &[], None, now());

    let span = correlation.get_span("test.span").unwrap();
    assert_eq!(span.links.len(), 1);
    assert_eq!(span.links[0].trace_id, hex::decode(TRACE_ID_HEX).unwrap());
    assert_eq!(span.links[0].span_id, hex::decode(SPAN_ID_HEX).unwrap());
    assert_eq!(
        str_value(find_attr(&span.links[0].attributes, "link.key").unwrap()).unwrap(),
        "link-value"
    );
}

#[test]
fn start_span_includes_control_plane_metadata() {
    // Requirement: event-level metadata replaces provider-level metadata.
    let mut correlation = CorrelationContext::new();
    let event = TraceEvent::StartSpan {
        key: Cow::Borrowed("test.span"),
        name: Cow::Borrowed("test.span"),
        parent: None,
        trace_context: None,
        builder_attributes: vec![],
        attributes: vec![],
        links: vec![],
        control_plane_metadata: Some(Arc::new(BTreeMap::from([(
            "tenant".to_string(),
            "acme".to_string(),
        )]))),
    };
    let ignored_provider_metadata = Some(Arc::new(BTreeMap::from([(
        "region".to_string(),
        "eu".to_string(),
    )])));
    convert_trace_event(
        &event,
        &mut correlation,
        &[],
        ignored_provider_metadata.as_ref(),
        now(),
    );

    let span = correlation.get_span("test.span").unwrap();
    assert_eq!(
        str_value(find_attr(&span.attributes, "ferron.control_plane.tenant").unwrap()).unwrap(),
        "acme"
    );
    assert!(find_attr(&span.attributes, "ferron.control_plane.region").is_none());

    // Provider-level metadata applies when the event carries none.
    let mut correlation = CorrelationContext::new();
    let provider_metadata = Some(Arc::new(BTreeMap::from([(
        "region".to_string(),
        "eu".to_string(),
    )])));
    convert_trace_event(
        &start_event("test.span"),
        &mut correlation,
        &[],
        provider_metadata.as_ref(),
        now(),
    );
    let span = correlation.get_span("test.span").unwrap();
    assert_eq!(
        str_value(find_attr(&span.attributes, "ferron.control_plane.region").unwrap()).unwrap(),
        "eu"
    );
}

#[test]
fn end_span_merges_attributes_and_error() {
    let mut correlation = CorrelationContext::new();
    convert_trace_event(
        &start_event("test.span"),
        &mut correlation,
        &[],
        None,
        now(),
    );

    let end_event = TraceEvent::EndSpan {
        key: Cow::Borrowed("test.span"),
        name: Cow::Borrowed("test.span"),
        error: Some("test error".to_string()),
        attributes: vec![("http.response.status_code", TraceAttributeValue::I64(500))],
        control_plane_metadata: None,
    };
    let span = convert_trace_event(&end_event, &mut correlation, &[], None, later())
        .expect("finished span");

    assert_eq!(span.start_time_unix_nano, nanos(now()));
    assert_eq!(span.end_time_unix_nano, nanos(later()));
    let status = span.status.as_ref().expect("error status set");
    assert_eq!(status.code, i32::from(status::StatusCode::Error));
    assert_eq!(status.message, "test error");
    assert_eq!(
        int_value(find_attr(&span.attributes, "http.response.status_code").unwrap()).unwrap(),
        500
    );
    assert!(correlation.get_span("test.span").is_none());
}

#[test]
fn end_span_without_error_keeps_status_unset() {
    let mut correlation = CorrelationContext::new();
    convert_trace_event(
        &start_event("test.span"),
        &mut correlation,
        &[],
        None,
        now(),
    );

    let end_event = TraceEvent::EndSpan {
        key: Cow::Borrowed("test.span"),
        name: Cow::Borrowed("test.span"),
        error: None,
        attributes: vec![("http.response.status_code", TraceAttributeValue::I64(200))],
        control_plane_metadata: None,
    };
    let span =
        convert_trace_event(&end_event, &mut correlation, &[], None, now()).expect("finished span");
    assert!(span.status.is_none(), "no error means unset status");
}

#[test]
fn end_span_on_unknown_key_does_nothing() {
    let mut correlation = CorrelationContext::new();
    let end_event = TraceEvent::EndSpan {
        key: Cow::Borrowed("unknown.span"),
        name: Cow::Borrowed("unknown.span"),
        error: Some("should be ignored".to_string()),
        attributes: vec![],
        control_plane_metadata: None,
    };
    // Requirement: an `EndSpan` for a key never started finishes nothing and
    // never starts a span.
    assert!(convert_trace_event(&end_event, &mut correlation, &[], None, now()).is_none());
    assert!(correlation.get_span("unknown.span").is_none());
}

#[test]
fn end_span_never_before_start_time() {
    let mut correlation = CorrelationContext::new();
    convert_trace_event(
        &start_event("test.span"),
        &mut correlation,
        &[],
        None,
        later(),
    );

    let end_event = TraceEvent::EndSpan {
        key: Cow::Borrowed("test.span"),
        name: Cow::Borrowed("test.span"),
        error: None,
        attributes: vec![],
        control_plane_metadata: None,
    };
    let span =
        convert_trace_event(&end_event, &mut correlation, &[], None, now()).expect("finished span");
    assert_eq!(span.end_time_unix_nano, span.start_time_unix_nano);
}

#[test]
fn correlation_context_evicts_oldest_span() {
    let start = |i: usize| TraceEvent::StartSpan {
        key: Cow::Owned(format!("span.{i}")),
        name: Cow::Owned(format!("span.{i}")),
        parent: None,
        trace_context: None,
        builder_attributes: vec![],
        attributes: vec![],
        links: vec![],
        control_plane_metadata: None,
    };
    let capacity = crate::convert::MAX_ACTIVE_SPANS.get();
    let mut correlation = CorrelationContext::new();
    for i in 0..capacity {
        assert!(
            convert_trace_event(&start(i), &mut correlation, &[], None, now()).is_none(),
            "span.{i} fits within the capacity"
        );
    }
    let evicted = convert_trace_event(&start(capacity), &mut correlation, &[], None, now())
        .expect("the oldest span is evicted on overflow");
    assert_eq!(evicted.name, "span.0");
    assert_eq!(
        evicted.status.as_ref().unwrap().code,
        i32::from(status::StatusCode::Error)
    );
    assert_eq!(evicted.end_time_unix_nano, nanos(now()));
    assert!(correlation.get_span("span.0").is_none());
    assert!(correlation.get_span("span.1").is_some());
}

#[test]
fn build_log_record_legacy_uses_message_as_body() {
    let event = LogEvent {
        level: LogLevel::Info,
        message: "Legacy message".to_string(),
        summary: "Summary ignored in legacy".into(),
        target: "ferron-http-proxy",
        attributes: vec![(
            "upstream.address",
            LogAttributeValue::String("backend.example:8080".to_string()),
        )],
        trace_context: None,
    };
    let record = build_log_record(&event, &[], LogStyle::Legacy, now());

    assert_eq!(
        str_value(record.body.as_ref().unwrap()).unwrap(),
        "Legacy message"
    );
    assert_eq!(
        str_value(find_attr(&record.attributes, "log.target").unwrap()).unwrap(),
        "ferron-http-proxy"
    );
    // Legacy mode does not expose typed attributes.
    assert!(find_attr(&record.attributes, "upstream.address").is_none());
    assert_eq!(record.time_unix_nano, nanos(now()));
    assert_eq!(record.observed_time_unix_nano, nanos(now()));
}

#[test]
fn build_log_record_modern_uses_summary_and_typed_attributes() {
    let event = LogEvent {
        level: LogLevel::Warn,
        message: "Ignored in modern".to_string(),
        summary: "Upstream circuit opened".into(),
        target: "test",
        attributes: vec![
            (
                "attr.string",
                LogAttributeValue::String("value".to_string()),
            ),
            ("attr.str", LogAttributeValue::StaticStr("static")),
            ("attr.bool", LogAttributeValue::Bool(true)),
            ("attr.i64", LogAttributeValue::I64(42)),
            ("attr.f64", LogAttributeValue::F64(1.5)),
        ],
        trace_context: None,
    };
    let record = build_log_record(&event, &[], LogStyle::Modern, now());

    assert_eq!(
        str_value(record.body.as_ref().unwrap()).unwrap(),
        "Upstream circuit opened"
    );
    assert_eq!(
        str_value(find_attr(&record.attributes, "attr.string").unwrap()).unwrap(),
        "value"
    );
    assert_eq!(
        str_value(find_attr(&record.attributes, "attr.str").unwrap()).unwrap(),
        "static"
    );
    assert!(bool_value(find_attr(&record.attributes, "attr.bool").unwrap()).unwrap());
    assert_eq!(
        int_value(find_attr(&record.attributes, "attr.i64").unwrap()).unwrap(),
        42
    );
    assert_eq!(
        double_value(find_attr(&record.attributes, "attr.f64").unwrap()).unwrap(),
        1.5
    );
}

#[test]
fn build_log_record_maps_severity() {
    let levels = [
        (LogLevel::Error, i32::from(SeverityNumber::Error), "ERROR"),
        (LogLevel::Warn, i32::from(SeverityNumber::Warn), "WARN"),
        (LogLevel::Info, i32::from(SeverityNumber::Info), "INFO"),
        (LogLevel::Debug, i32::from(SeverityNumber::Debug), "DEBUG"),
    ];
    for (level, number, text) in levels {
        let event = LogEvent {
            level,
            message: "m".to_string(),
            summary: "s".into(),
            target: "t",
            attributes: vec![],
            trace_context: None,
        };
        let record = build_log_record(&event, &[], LogStyle::Legacy, now());
        assert_eq!(record.severity_number, number);
        assert_eq!(record.severity_text, text);
    }
}

#[test]
fn build_log_record_sets_trace_context() {
    let event = LogEvent {
        level: LogLevel::Info,
        message: "m".to_string(),
        summary: "s".into(),
        target: "t",
        attributes: vec![],
        trace_context: Some(EventTraceContext {
            trace_id: TRACE_ID_HEX.as_bytes().try_into().unwrap(),
            span_id: SPAN_ID_HEX.as_bytes().try_into().unwrap(),
            baggage: None,
            sampled: Some(true),
            tracestate: None,
        }),
    };
    let record = build_log_record(&event, &[], LogStyle::Modern, now());
    assert_eq!(record.trace_id, hex::decode(TRACE_ID_HEX).unwrap());
    assert_eq!(record.span_id, hex::decode(SPAN_ID_HEX).unwrap());
    assert_eq!(record.flags, 1);
}

#[test]
fn build_log_record_skips_malformed_trace_context() {
    let event = LogEvent {
        level: LogLevel::Info,
        message: "m".to_string(),
        summary: "s".into(),
        target: "t",
        attributes: vec![],
        trace_context: Some(EventTraceContext {
            trace_id: [b'z'; 32],
            span_id: [b'0'; 16],
            baggage: None,
            sampled: Some(true),
            tracestate: None,
        }),
    };
    let record = build_log_record(&event, &[], LogStyle::Modern, now());
    assert_eq!(record.trace_id, [] as [u8; 0]);
    assert_eq!(record.span_id, [] as [u8; 0]);
    assert_eq!(record.flags, 0);
}

#[test]
fn build_log_record_promotes_baggage() {
    let promotions = vec![BaggageKeyPromotion {
        baggage_key: "tenant.id".to_string(),
        attribute_name: Some("ferron.tenant".to_string()),
        signals: None,
        max_distinct: None,
    }];
    let event = LogEvent {
        level: LogLevel::Info,
        message: "m".to_string(),
        summary: "s".into(),
        target: "t",
        attributes: vec![],
        trace_context: Some(EventTraceContext {
            trace_id: TRACE_ID_HEX.as_bytes().try_into().unwrap(),
            span_id: SPAN_ID_HEX.as_bytes().try_into().unwrap(),
            baggage: Some("tenant.id=acme".to_string()),
            sampled: Some(true),
            tracestate: None,
        }),
    };
    let record = build_log_record(&event, &promotions, LogStyle::Legacy, now());
    assert_eq!(
        str_value(find_attr(&record.attributes, "ferron.tenant").unwrap()).unwrap(),
        "acme"
    );
}

struct DummyAccess {
    proto: &'static str,
    event_time: Option<SystemTime>,
}

impl AccessEvent for DummyAccess {
    fn protocol(&self) -> &'static str {
        self.proto
    }
    fn visit(&self, visitor: &mut dyn AccessVisitor) {
        visitor.field_string("path", "/");
        visitor.field_string("method", "GET");
        visitor.field_u64("status", 200);
    }
    fn event_time(&self) -> Option<SystemTime> {
        self.event_time
    }
}

fn dummy_access(proto: &'static str) -> Arc<dyn AccessEvent> {
    Arc::new(DummyAccess {
        proto,
        event_time: None,
    })
}

struct MetadataAccess {
    metadata: BTreeMap<String, String>,
}

impl AccessEvent for MetadataAccess {
    fn protocol(&self) -> &'static str {
        "http"
    }
    fn visit(&self, _visitor: &mut dyn AccessVisitor) {}
    fn control_plane_metadata(&self) -> Option<&BTreeMap<String, String>> {
        Some(&self.metadata)
    }
}

#[test]
fn build_access_log_record_prefers_event_control_plane_metadata() {
    // Requirement: event-level metadata replaces provider-level metadata.
    let registry = ferron_core::registry::Registry::new();
    let log_config = Arc::new(ferron_core::config::ServerConfigurationBlock::default());
    let event: Arc<dyn AccessEvent> = Arc::new(MetadataAccess {
        metadata: BTreeMap::from([("tenant".to_string(), "acme".to_string())]),
    });
    let provider_metadata = Arc::new(BTreeMap::from([("region".to_string(), "eu".to_string())]));
    let record = build_access_log_record(
        &event,
        &log_config,
        &registry,
        &[],
        LogStyle::Modern,
        Some(&provider_metadata),
        now(),
    );
    assert_eq!(
        str_value(find_attr(&record.attributes, "ferron.control_plane.tenant").unwrap()).unwrap(),
        "acme"
    );
    assert!(find_attr(&record.attributes, "ferron.control_plane.region").is_none());

    // Provider-level metadata applies when the event carries none.
    let record = build_access_log_record(
        &dummy_access("http"),
        &log_config,
        &registry,
        &[],
        LogStyle::Modern,
        Some(&provider_metadata),
        now(),
    );
    assert_eq!(
        str_value(find_attr(&record.attributes, "ferron.control_plane.region").unwrap()).unwrap(),
        "eu"
    );
}

#[test]
fn build_access_log_record_modern_maps_semantic_conventions() {
    let registry = ferron_core::registry::Registry::new();
    let log_config = Arc::new(ferron_core::config::ServerConfigurationBlock::default());
    let record = build_access_log_record(
        &dummy_access("http"),
        &log_config,
        &registry,
        &[],
        LogStyle::Modern,
        None,
        now(),
    );

    assert_eq!(
        str_value(record.body.as_ref().unwrap()).unwrap(),
        "Access log (http)"
    );
    assert_eq!(
        str_value(find_attr(&record.attributes, "url.path").unwrap()).unwrap(),
        "/"
    );
    assert_eq!(
        str_value(find_attr(&record.attributes, "http.request.method").unwrap()).unwrap(),
        "GET"
    );
    assert_eq!(
        int_value(find_attr(&record.attributes, "http.response.status_code").unwrap()).unwrap(),
        200
    );
    assert_eq!(record.time_unix_nano, nanos(now()));
}

#[test]
fn build_access_log_record_modern_uses_event_time() {
    let registry = ferron_core::registry::Registry::new();
    let log_config = Arc::new(ferron_core::config::ServerConfigurationBlock::default());
    let event: Arc<dyn AccessEvent> = Arc::new(DummyAccess {
        proto: "http",
        event_time: Some(UNIX_EPOCH),
    });
    let record = build_access_log_record(
        &event,
        &log_config,
        &registry,
        &[],
        LogStyle::Modern,
        None,
        now(),
    );
    assert_eq!(record.time_unix_nano, 0);
    assert_eq!(record.observed_time_unix_nano, nanos(now()));
}

#[test]
fn build_access_log_record_legacy_falls_back_without_formatter() {
    let registry = ferron_core::registry::Registry::new();
    let log_config = Arc::new(ferron_core::config::ServerConfigurationBlock::default());
    let record = build_access_log_record(
        &dummy_access("http"),
        &log_config,
        &registry,
        &[],
        LogStyle::Legacy,
        None,
        now(),
    );
    assert_eq!(
        str_value(record.body.as_ref().unwrap()).unwrap(),
        "<unknown access log>"
    );
}

#[test]
fn otel_access_attribute_visitor_maps_to_otel_semantic_conventions() {
    let mut visitor = OtelAccessAttributeVisitor::default();
    visitor.field_string("path", "/api/v1/users");
    visitor.field_string("path_and_query", "/api/v1/users?id=42");
    visitor.field_string("method", "GET");
    visitor.field_string("version", "1.1");
    visitor.field_string("scheme", "https");
    visitor.field_string("client_ip", "::ffff:203.0.113.1");
    visitor.field_string("server_ip", "::ffff:198.51.100.1");
    visitor.field_string("auth_user", "alice");
    visitor.field_u64("client_port", 54321);
    visitor.field_u64("server_port", 443);
    visitor.field_u64("status", 200);
    visitor.field_u64("content_length", 1024);
    visitor.field_f64("duration_secs", 0.123);
    visitor.field_string("header_user_agent", "Mozilla/5.0");
    // Fields only the legacy line format uses; they are dropped, not mapped
    // to `ferron.custom.*`.
    visitor.field_string("timestamp", "01/Jan/2026:00:00:00 +0000");
    visitor.field_string("trace_id", &"0".repeat(32));
    // The canonical addresses are the sources of `client.address` and
    // `server.address`.
    visitor.field_string("client_ip_canonical", "203.0.113.1");
    visitor.field_string("server_ip_canonical", "198.51.100.1");

    let attrs: std::collections::HashSet<String> =
        visitor.attributes.iter().map(|(k, _)| k.clone()).collect();
    assert!(attrs.contains("url.path"));
    assert!(attrs.contains("url.full"));
    assert!(attrs.contains("http.request.method"));
    assert!(attrs.contains("network.protocol.version"));
    assert!(attrs.contains("url.scheme"));
    assert!(attrs.contains("client.address"));
    assert!(attrs.contains("server.address"));
    assert!(attrs.contains("user.name"));
    assert!(attrs.contains("client.port"));
    assert!(attrs.contains("server.port"));
    assert!(attrs.contains("http.response.status_code"));
    assert!(attrs.contains("http.response.body.size"));
    assert!(attrs.contains("http.server.request.duration"));
    assert!(attrs.contains("http.request.header.user_agent"));
    for key in [
        "ferron.custom.timestamp",
        "ferron.custom.trace_id",
        "ferron.custom.client_ip",
        "ferron.custom.server_ip",
    ] {
        assert!(!attrs.contains(key), "key {key} should be dropped");
    }
    // 18 fields visited, 4 dropped.
    assert_eq!(visitor.attributes.len(), 14);
    let address = |key: &str| {
        visitor
            .attributes
            .iter()
            .find(|(k, _)| k == key)
            .and_then(|(_, value)| str_value(value))
    };
    assert_eq!(address("client.address"), Some("203.0.113.1"));
    assert_eq!(address("server.address"), Some("198.51.100.1"));

    // Typed values survive the mapping.
    let status = visitor
        .attributes
        .iter()
        .find(|(k, _)| k == "http.response.status_code")
        .unwrap();
    assert_eq!(int_value(&status.1).unwrap(), 200);
    let duration = visitor
        .attributes
        .iter()
        .find(|(k, _)| k == "http.server.request.duration")
        .unwrap();
    assert_eq!(double_value(&duration.1).unwrap(), 0.123);
}

#[test]
fn sanitize_label_value_short_string_unchanged() {
    let result = sanitize_label_value("GET");
    assert_eq!(result, "GET");
}

#[test]
fn sanitize_label_value_trims_whitespace() {
    let result = sanitize_label_value("  GET  ");
    assert_eq!(result, "GET");
}

#[test]
fn sanitize_label_value_control_chars_replaced() {
    let result = sanitize_label_value("GET\r\nX-Injected: true");
    assert_eq!(result, "GET??X-Injected: true");
}

#[test]
fn sanitize_label_value_exact_128_chars_preserved() {
    let exact = "B".repeat(128);
    let result = sanitize_label_value(&exact);
    assert_eq!(result, exact);
}

#[test]
fn sanitize_label_value_empty_string() {
    let result = sanitize_label_value("");
    assert_eq!(result, "");
}

#[test]
fn sanitize_label_value_only_control_chars() {
    let result = sanitize_label_value("\x00\x01\x02\x03");
    assert_eq!(result, "????");
}

#[test]
fn metric_key_values_preserves_types_and_sanitizes_strings() {
    let attrs = metric_key_values(&[
        (
            "http.request.method",
            MetricAttributeValue::String("GET\r\nX-Injected: true".to_string()),
        ),
        ("static", MetricAttributeValue::StaticStr("plain")),
        ("flag", MetricAttributeValue::Bool(true)),
        ("count", MetricAttributeValue::I64(-7)),
        ("ratio", MetricAttributeValue::F64(0.25)),
    ]);

    assert_eq!(
        str_value(find_attr(&attrs, "http.request.method").unwrap()).unwrap(),
        "GET??X-Injected: true"
    );
    assert_eq!(
        str_value(find_attr(&attrs, "static").unwrap()).unwrap(),
        "plain"
    );
    assert!(bool_value(find_attr(&attrs, "flag").unwrap()).unwrap());
    assert_eq!(int_value(find_attr(&attrs, "count").unwrap()).unwrap(), -7);
    assert_eq!(
        double_value(find_attr(&attrs, "ratio").unwrap()).unwrap(),
        0.25
    );
}

#[test]
fn build_resource_includes_service_and_process_identity() {
    let resource = build_resource("test-service".to_string());
    assert_eq!(
        str_value(find_attr(&resource.attributes, "service.name").unwrap()).unwrap(),
        "test-service"
    );
    let pid = int_value(find_attr(&resource.attributes, "process.pid").unwrap()).unwrap();
    assert_eq!(pid, i64::from(std::process::id()));
    let start_time =
        int_value(find_attr(&resource.attributes, "process.start_time").unwrap()).unwrap();
    assert!(start_time > 0);
}

type ConfigChange = fn(&mut crate::config::OtlpBackendConfig);

#[test]
fn cache_key_distinguishes_tls_verification() {
    use crate::config::{OtlpBackendConfig, SignalConfig};

    let signal = || SignalConfig {
        endpoint: "https://collector:4318".to_string(),
        protocol: "http/protobuf".to_string(),
        authorization: None,
        export_interval: None,
        export_batch_size: None,
        read_interval: None,
        gzip: false,
        exemplars: None,
        native_histograms: None,
    };
    let config = |no_verify: bool| OtlpBackendConfig {
        service_name: "ferron".to_string(),
        no_verify,
        logs: Some(signal()),
        metrics: Some(signal()),
        traces: Some(signal()),
        baggage_promotions: Vec::new(),
        log_style: LogStyle::Modern,
        authorization: None,
    };
    // Two backends that differ only in TLS certificate verification must not
    // share a pipeline: the transport's certificate verifier is chosen once
    // per cache key.
    assert_ne!(
        crate::config_cache_key(&config(false)),
        crate::config_cache_key(&config(true))
    );

    // Every other field that reaches the transport or a pipeline's settings
    // must also separate the keys.
    let field_changes: [(&str, ConfigChange); 24] = [
        ("service_name", |c| c.service_name = "other".to_string()),
        ("log_style", |c| c.log_style = LogStyle::Legacy),
        ("logs", |c| c.logs = None),
        ("metrics", |c| c.metrics = None),
        ("traces", |c| c.traces = None),
        ("logs.endpoint", |c| {
            c.logs.as_mut().unwrap().endpoint = "https://other:4318".to_string();
        }),
        ("logs.protocol", |c| {
            c.logs.as_mut().unwrap().protocol = "grpc".to_string();
        }),
        ("logs.authorization", |c| {
            c.logs.as_mut().unwrap().authorization = Some("Bearer x".to_string());
        }),
        ("logs.export_interval", |c| {
            c.logs.as_mut().unwrap().export_interval = Some(Duration::from_secs(9));
        }),
        ("logs.export_batch_size", |c| {
            c.logs.as_mut().unwrap().export_batch_size = std::num::NonZeroUsize::new(9);
        }),
        ("logs.gzip", |c| c.logs.as_mut().unwrap().gzip = true),
        ("metrics.endpoint", |c| {
            c.metrics.as_mut().unwrap().endpoint = "https://other:4318".to_string();
        }),
        ("metrics.protocol", |c| {
            c.metrics.as_mut().unwrap().protocol = "grpc".to_string();
        }),
        ("metrics.authorization", |c| {
            c.metrics.as_mut().unwrap().authorization = Some("Bearer x".to_string());
        }),
        ("metrics.read_interval", |c| {
            c.metrics.as_mut().unwrap().read_interval = Some(Duration::from_secs(9));
        }),
        ("metrics.gzip", |c| c.metrics.as_mut().unwrap().gzip = true),
        ("metrics.exemplars", |c| {
            c.metrics.as_mut().unwrap().exemplars = Some(false);
        }),
        ("metrics.native_histograms", |c| {
            c.metrics.as_mut().unwrap().native_histograms = Some(false);
        }),
        ("traces.endpoint", |c| {
            c.traces.as_mut().unwrap().endpoint = "https://other:4318".to_string();
        }),
        ("traces.protocol", |c| {
            c.traces.as_mut().unwrap().protocol = "grpc".to_string();
        }),
        ("traces.authorization", |c| {
            c.traces.as_mut().unwrap().authorization = Some("Bearer x".to_string());
        }),
        ("traces.export_interval", |c| {
            c.traces.as_mut().unwrap().export_interval = Some(Duration::from_secs(9));
        }),
        ("traces.export_batch_size", |c| {
            c.traces.as_mut().unwrap().export_batch_size = std::num::NonZeroUsize::new(9);
        }),
        ("traces.gzip", |c| c.traces.as_mut().unwrap().gzip = true),
    ];
    let base = crate::config_cache_key(&config(false));
    for (field, change) in field_changes {
        let mut other = config(false);
        change(&mut other);
        assert_ne!(base, crate::config_cache_key(&other), "{field}");
    }
}

#[test]
fn log_style_parses_known_names_in_any_case() {
    // Requirement: `log_style` accepts `legacy` and `modern`, ignoring case,
    // and nothing else.
    assert_eq!("legacy".parse::<LogStyle>(), Ok(LogStyle::Legacy));
    assert_eq!("Modern".parse::<LogStyle>(), Ok(LogStyle::Modern));
    assert_eq!(
        "verbose".parse::<LogStyle>(),
        Err(crate::config::UnknownLogStyle)
    );
}
