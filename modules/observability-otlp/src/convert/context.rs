use ferron_observability::EventTraceContext;

use crate::proto::opentelemetry::proto::trace::v1::Span;

/// Decode a 32-char hex-ASCII trace ID into its 16 raw bytes.
#[inline]
#[must_use]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn decode_trace_id(hex_ascii: &[u8]) -> Option<[u8; 16]> {
    decode_hex_id(hex_ascii)
}

/// Decode a 16-char hex-ASCII span ID into its 8 raw bytes.
#[inline]
#[must_use]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn decode_span_id(hex_ascii: &[u8]) -> Option<[u8; 8]> {
    decode_hex_id(hex_ascii)
}

#[inline]
fn decode_hex_id<const N: usize>(hex_ascii: &[u8]) -> Option<[u8; N]> {
    let mut bytes = [0; N];
    hex::decode_to_slice(hex_ascii, &mut bytes).ok()?;
    if bytes == [0; N] {
        // Zero IDs are invalid in OTLP.
        return None;
    }
    Some(bytes)
}

/// IDs requested for a new span via an incoming trace context.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct RequestedIds {
    pub(crate) trace_id: Option<[u8; 16]>,
    pub(crate) span_id: Option<[u8; 8]>,
}

/// Extract requested span IDs from an event's trace context.
///
/// The event does not carry its own span object, so the incoming trace
/// context determines the span's own IDs (trace continuation).
#[inline]
#[must_use]
pub(super) fn parse_requested_ids(trace_context: &EventTraceContext) -> RequestedIds {
    RequestedIds {
        trace_id: decode_trace_id(&trace_context.trace_id),
        span_id: decode_span_id(&trace_context.span_id),
    }
}

/// Generate a random 16-byte trace ID (never all-zero).
#[inline]
#[must_use]
pub(super) fn generate_trace_id() -> [u8; 16] {
    loop {
        let id: [u8; 16] = rand::random();
        if id != [0; 16] {
            return id;
        }
    }
}

/// Generate a random 8-byte span ID (never all-zero).
#[inline]
#[must_use]
pub(super) fn generate_span_id() -> [u8; 8] {
    loop {
        let id: [u8; 8] = rand::random();
        if id != [0; 8] {
            return id;
        }
    }
}

/// Most started spans kept per sink before the oldest is evicted (65536).
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const MAX_ACTIVE_SPANS: std::num::NonZeroUsize =
    std::num::NonZeroUsize::MIN.saturating_add(65_535);

/// Correlation context: tracks active spans per host sink instance.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct CorrelationContext {
    /// Active spans: `span_key` -> started span
    active_spans: lru::LruCache<String, Span>,
}

impl CorrelationContext {
    #[inline]
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            active_spans: lru::LruCache::new(MAX_ACTIVE_SPANS),
        }
    }

    /// Store a started span under its key, evicting the oldest entry when the
    /// cache is full. Returns the evicted span, if any.
    #[inline]
    pub(super) fn insert_span(&mut self, key: impl Into<String>, span: Span) -> Option<Span> {
        self.active_spans
            .push(key.into(), span)
            .map(|(_, evicted)| evicted)
    }

    #[inline]
    pub(super) fn remove_span(&mut self, key: &str) -> Option<Span> {
        self.active_spans.pop(key)
    }

    #[inline]
    pub(crate) fn get_span(&mut self, key: &str) -> Option<&Span> {
        self.active_spans.get(key)
    }
}

impl Default for CorrelationContext {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}
