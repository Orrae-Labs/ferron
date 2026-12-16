use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::SystemTime;

use ferron_observability::baggage::{self, BaggageKeyPromotion, SignalSet};
use ferron_observability::{EventTraceContext, Parent, SpanLink, TraceAttributeValue, TraceEvent};

use crate::proto::opentelemetry::proto::common::v1::KeyValue;
use crate::proto::opentelemetry::proto::trace::v1::{Span, Status, span, status};

use super::context::{
    CorrelationContext, decode_span_id, decode_trace_id, generate_span_id, generate_trace_id,
    parse_requested_ids,
};
use super::{any_bool, any_double, any_int, any_string, kv, nanos};

/// The span flags field carries the W3C trace flags in its low 8 bits. Ferron
/// decides sampling in [`TraceSampler`] before a span reaches this converter, so
/// a span that arrives here was sampled; the per-event value below still
/// reflects the decision that was actually made.
const SPAN_FLAGS_SAMPLED: u32 = 1;

/// Resolve the W3C trace flags for a span from its trace context.
///
/// A trace context without a recorded decision is treated as sampled, which
/// keeps spans exported while `trace_sampling` keeps them.
#[inline]
fn span_flags(trace_context: Option<&EventTraceContext>) -> u32 {
    match trace_context.and_then(|tc| tc.sampled) {
        Some(false) => 0,
        _ => SPAN_FLAGS_SAMPLED,
    }
}

/// Apply one trace event to the correlation context.
///
/// Returns the span that left the context: the span an `EndSpan` finishes,
/// or the span a `StartSpan` evicts when the LRU cache overflows.
#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn convert_trace_event(
    event: &TraceEvent,
    correlation: &mut CorrelationContext,
    promotions: &[BaggageKeyPromotion],
    control_plane_metadata: Option<&Arc<BTreeMap<String, String>>>,
    now: SystemTime,
) -> Option<Span> {
    match event {
        TraceEvent::StartSpan {
            key,
            name,
            parent,
            trace_context,
            builder_attributes,
            attributes,
            links,
            control_plane_metadata: event_metadata,
        } => start_span(
            &SpanStart {
                key,
                name,
                parent: parent.as_ref(),
                trace_context: trace_context.as_ref(),
                builder_attributes,
                attributes,
                links,
                // Prefer event-level metadata over provider-level metadata.
                control_plane_metadata: event_metadata.as_ref().or(control_plane_metadata),
            },
            correlation,
            promotions,
            now,
        ),
        TraceEvent::EndSpan {
            key,
            error,
            attributes,
            ..
        } => end_span(key, error.as_deref(), attributes, correlation, now),
    }
}

/// The fields of a `TraceEvent::StartSpan`, with the event-level and
/// provider-level control plane metadata already resolved.
struct SpanStart<'event> {
    key: &'event str,
    name: &'event str,
    parent: Option<&'event Parent>,
    trace_context: Option<&'event EventTraceContext>,
    builder_attributes: &'event [(Cow<'static, str>, TraceAttributeValue)],
    attributes: &'event [(&'static str, TraceAttributeValue)],
    links: &'event [SpanLink],
    control_plane_metadata: Option<&'event Arc<BTreeMap<String, String>>>,
}

/// Build the proto span and track it in the correlation context so
/// `Parent::ByKey` and `EndSpan` can resolve it.
///
/// Returns the span evicted from the correlation context when the LRU cache
/// overflows (finished with an error status so it is not silently lost).
#[inline]
fn start_span(
    start: &SpanStart<'_>,
    correlation: &mut CorrelationContext,
    promotions: &[BaggageKeyPromotion],
    now: SystemTime,
) -> Option<Span> {
    let SpanStart {
        key,
        name,
        parent,
        trace_context,
        builder_attributes,
        attributes,
        links,
        control_plane_metadata,
    } = *start;

    let requested = trace_context.map(parse_requested_ids);
    let parent_ref = resolve_parent(correlation, parent);

    let (parent_trace_id, parent_span_id) =
        parent_ref.map_or_default(|parent| (Some(parent.trace_id), parent.span_id));
    let trace_id: Vec<u8> = requested
        .and_then(|r| r.trace_id)
        .map(|id| id.to_vec())
        .or(parent_trace_id)
        .unwrap_or_else(|| generate_trace_id().to_vec());
    let span_id: Vec<u8> = requested
        .and_then(|r| r.span_id)
        .map_or_else(|| generate_span_id().to_vec(), |id| id.to_vec());

    let mut attrs: Vec<KeyValue> =
        Vec::with_capacity(builder_attributes.len() + attributes.len() + 4);
    for (key, value) in builder_attributes {
        attrs.push(trace_kv(key.clone(), value));
    }
    if let Some(metadata) = control_plane_metadata {
        for (attr_key, value) in metadata.iter() {
            attrs.push(kv(
                format!("ferron.control_plane.{attr_key}"),
                any_string(value),
            ));
        }
    }
    for (key, value) in attributes {
        attrs.push(trace_kv(Cow::Borrowed(*key), value));
    }
    // Promote configured baggage keys into span attributes.
    if let Some(baggage_str) = trace_context.and_then(|c| c.baggage.as_deref()) {
        for attr in baggage::extract_promoted_keys(baggage_str, promotions, SignalSet::TRACES) {
            attrs.push(kv(attr.attribute_name, any_string(attr.value)));
        }
    }

    // FIXME: the span kind is inferred from a name that http-server hard-codes
    // at its emit sites; renaming that span silently turns server spans into
    // internal spans. `TraceEvent::StartSpan` should carry the kind.
    let kind = if name == "ferron.request" {
        i32::from(span::SpanKind::Server)
    } else {
        i32::from(span::SpanKind::Internal)
    };

    let span_links: Vec<span::Link> = links.iter().filter_map(build_link).collect();

    let span = Span {
        trace_id,
        span_id,
        // Carry the W3C `tracestate` through to the span. Backends read the
        // OpenTelemetry `ot` entry from here to extrapolate counts from a
        // partially sampled trace; dropping it makes every trace-derived total
        // report only the sampled fraction.
        trace_state: trace_context
            .and_then(|tc| tc.tracestate.clone())
            .unwrap_or_default(),
        parent_span_id,
        name: name.to_string(),
        kind,
        start_time_unix_nano: nanos(now),
        end_time_unix_nano: 0,
        attributes: attrs,
        dropped_attributes_count: 0,
        events: Vec::new(),
        dropped_events_count: 0,
        links: span_links,
        dropped_links_count: 0,
        status: None,
        flags: span_flags(trace_context),
    };

    correlation
        .insert_span(key.to_string(), span)
        .map(|mut evicted| {
            evicted.status = Some(Status {
                message: "Span evicted to prevent unbound memory growth".to_string(),
                code: i32::from(status::StatusCode::Error),
            });
            evicted.end_time_unix_nano = nanos(now);
            evicted
        })
}

/// Finish the tracked span stored under `key` and return it.
///
/// The span start time is the `StartSpan` ingestion time, the end time is
/// the `EndSpan` ingestion time (never before the start time).
#[inline]
fn end_span(
    key: &str,
    error: Option<&str>,
    attributes: &[(&'static str, TraceAttributeValue)],
    correlation: &mut CorrelationContext,
    now: SystemTime,
) -> Option<Span> {
    let mut span = correlation.remove_span(key)?;
    for (key, value) in attributes {
        span.attributes.push(trace_kv(Cow::Borrowed(*key), value));
    }
    if let Some(error_desc) = error {
        span.status = Some(Status {
            message: error_desc.to_owned(),
            code: i32::from(status::StatusCode::Error),
        });
    }
    span.end_time_unix_nano = nanos(now).max(span.start_time_unix_nano);
    Some(span)
}

/// Convert a [`TraceAttributeValue`] into an OTLP key-value.
#[inline]
fn trace_kv(key: Cow<'static, str>, value: &TraceAttributeValue) -> KeyValue {
    match value {
        TraceAttributeValue::String(s) => kv(key, any_string(s)),
        TraceAttributeValue::StaticStr(s) => kv(key, any_string(*s)),
        TraceAttributeValue::Bool(b) => kv(key, any_bool(*b)),
        TraceAttributeValue::I64(i) => kv(key, any_int(*i)),
        TraceAttributeValue::F64(f) => kv(key, any_double(*f)),
    }
}

/// Resolve the parent span IDs for a new span.
///
/// `Parent::ByKey` looks the active span up in the correlation context;
/// `Parent::ById` uses the IDs carried by the event. Malformed IDs resolve
/// to no parent (the span becomes a root span).
#[inline]
fn resolve_parent(
    correlation: &mut CorrelationContext,
    parent: Option<&Parent>,
) -> Option<ParentRef> {
    match parent {
        Some(Parent::ByKey(key)) => {
            let parent = correlation.get_span(key)?;
            Some(ParentRef {
                trace_id: parent.trace_id.clone(),
                span_id: parent.span_id.clone(),
            })
        }
        Some(Parent::ById {
            trace_id, span_id, ..
        }) => Some(ParentRef {
            trace_id: decode_trace_id(trace_id.as_bytes())?.to_vec(),
            span_id: decode_span_id(span_id.as_bytes())?.to_vec(),
        }),
        None => None,
    }
}

struct ParentRef {
    trace_id: Vec<u8>,
    span_id: Vec<u8>,
}

/// Convert a [`SpanLink`] into an OTLP link. Links with malformed IDs are
/// dropped.
#[inline]
fn build_link(link: &SpanLink) -> Option<span::Link> {
    let trace_id = decode_trace_id(link.trace_id.as_bytes())?.to_vec();
    let span_id = decode_span_id(link.span_id.as_bytes())?.to_vec();
    let attributes: Vec<KeyValue> = link
        .attributes
        .iter()
        .map(|(key, value)| trace_kv(Cow::Owned(key.clone()), value))
        .collect();
    Some(span::Link {
        trace_id,
        span_id,
        trace_state: String::new(),
        attributes,
        dropped_attributes_count: 0,
        flags: SPAN_FLAGS_SAMPLED,
    })
}
