use ferron_http::HttpContext;
use ferron_http::access_log::{CustomAccessLogField, custom_access_log_fields};
use ferron_http::span::HttpContextSpanExt;
use ferron_http::trace_context;
use ferron_observability::{
    Event, LogAttributeValue, LogEvent, LogLevel, MetricAttributeValue, MetricEvent, MetricType,
    MetricValue, TraceAttributeValue,
};

use crate::config::CacheZoneId;
use crate::policy::CacheScope;
use crate::store::{CacheStore, StoreStats};

use super::key::cache_key_fingerprint;

const LOG_TARGET: &str = "ferron-http-cache";

/// Everything one cache outcome needs to report: request/store/eviction
/// metrics, span attributes, and access-log fields.
pub(super) struct CacheOutcome<'a> {
    /// Result label for the span attribute and access-log field
    /// (`hit`, `stale`, `miss`, `bypass`, `revalidate`, `purge`, ...).
    pub(super) result: &'static str,
    pub(super) zone_id: &'a CacheZoneId,
    /// Cache key the access-log fingerprint is derived from.
    pub(super) key: &'a str,
    pub(super) scope: Option<CacheScope>,
    /// Store size for the entries gauge; `Some` also emits the request counter.
    pub(super) items: Option<usize>,
    /// A response was stored in the cache: (scope, status code).
    pub(super) stored: Option<(CacheScope, u16)>,
    pub(super) evictions: Option<StoreStats>,
    /// Extra span detail attribute (`response-too-large`, bypass reason, ...).
    pub(super) detail: Option<&'a str>,
    pub(super) key_uri: Option<&'a str>,
    pub(super) key_method: Option<&'a str>,
    pub(super) bypass_reason: Option<&'a str>,
    /// Vary cookies that were part of the entry key.
    pub(super) evaluated_cookies: Option<&'a [String]>,
    /// Singleflight wait in ms; also marks the request as coalesced.
    pub(super) coalesced_wait_ms: Option<f64>,
    /// Emits the `coalesced=false` marker for upstream-bound requests.
    pub(super) mark_uncoalesced: bool,
    /// Metric label when it differs from the span/log label.
    pub(super) metric_result: Option<&'static str>,
}

impl<'a> CacheOutcome<'a> {
    /// An outcome with only its result, zone, and key; every other field is
    /// unset.
    pub(super) const fn new(result: &'static str, zone_id: &'a CacheZoneId, key: &'a str) -> Self {
        Self {
            result,
            zone_id,
            key,
            scope: None,
            items: None,
            stored: None,
            evictions: None,
            detail: None,
            key_uri: None,
            key_method: None,
            bypass_reason: None,
            evaluated_cookies: None,
            coalesced_wait_ms: None,
            mark_uncoalesced: false,
            metric_result: None,
        }
    }
}

/// Report a cache outcome: metrics first, then span attributes, then
/// access-log fields.
#[inline]
pub(super) fn report(ctx: &mut HttpContext, outcome: &CacheOutcome<'_>) {
    emit_outcome_metrics(ctx, outcome);
    record_outcome_span_attributes(ctx, outcome);
    record_outcome_access_log_fields(ctx, outcome);
}

/// Emits the eviction, store, and request metrics for an outcome.
fn emit_outcome_metrics(ctx: &HttpContext, outcome: &CacheOutcome<'_>) {
    let CacheOutcome {
        result,
        zone_id,
        scope,
        items,
        stored,
        evictions,
        detail,
        bypass_reason,
        metric_result,
        ..
    } = *outcome;

    let metric_result = metric_result.unwrap_or(result);

    if let Some(stats) = evictions {
        emit_eviction_metrics(ctx, zone_id, stats);
    }
    if let Some((scope, status)) = stored {
        emit_store_metric(ctx, zone_id, scope, status);
    }
    if let Some(items) = items {
        // Attach the same policy reason already surfacing in access logs
        // and trace spans to the aggregate metric too, but only for
        // miss/bypass: the reason set is small and bounded (`not-cacheable`,
        // `zero-ttl`, `private-no-identity`, `request-only-if-cached`, ...),
        // so this stays safe for high-cardinality metric backends while
        // finally letting a dashboard answer "why did misses spike" without
        // grepping individual access log lines.
        let metric_reason = if metric_result == "miss" || metric_result == "bypass" {
            detail.or(bypass_reason)
        } else {
            None
        };
        emit_request_metric(ctx, zone_id, metric_result, scope, items, metric_reason);
    }
}

/// Records an outcome in the request span.
fn record_outcome_span_attributes(ctx: &mut HttpContext, outcome: &CacheOutcome<'_>) {
    let CacheOutcome {
        result,
        zone_id,
        scope,
        detail,
        key_uri,
        key_method,
        bypass_reason,
        evaluated_cookies,
        ..
    } = *outcome;

    let sa = ctx.get_span_attributes();
    sa.insert(
        "ferron.cache.result",
        TraceAttributeValue::String(result.to_string()),
    );
    sa.insert(
        "ferron.cache.zone",
        TraceAttributeValue::String(zone_id.label().to_string()),
    );
    if let Some(scope) = scope {
        sa.insert(
            "ferron.cache.scope",
            TraceAttributeValue::String(scope.as_str().to_string()),
        );
    }
    if let Some(detail) = detail {
        sa.insert(
            "ferron.cache.detail",
            TraceAttributeValue::String(detail.to_string()),
        );
    }
    if let Some(uri) = key_uri {
        sa.insert(
            "ferron.cache.key.uri",
            TraceAttributeValue::String(uri.to_string()),
        );
    }
    if let Some(method) = key_method {
        sa.insert(
            "ferron.cache.key.method",
            TraceAttributeValue::String(method.to_string()),
        );
    }
    if let Some(reason) = bypass_reason {
        sa.insert(
            "ferron.cache.bypass_reason",
            TraceAttributeValue::String(reason.to_string()),
        );
    }
    if let Some(cookies) = evaluated_cookies {
        sa.insert(
            "ferron.cache.key.evaluated_cookies",
            TraceAttributeValue::String(cookies.join(";")),
        );
    }
}

/// Records an outcome in the access log fields.
fn record_outcome_access_log_fields(ctx: &mut HttpContext, outcome: &CacheOutcome<'_>) {
    let CacheOutcome {
        result,
        zone_id,
        key,
        detail,
        bypass_reason,
        coalesced_wait_ms,
        mark_uncoalesced,
        ..
    } = *outcome;

    let log_fields = custom_access_log_fields(ctx);
    log_fields.insert(
        "ferron.cache.result".into(),
        CustomAccessLogField::String(result.into()),
    );
    log_fields.insert(
        "ferron.cache.zone".into(),
        CustomAccessLogField::String(zone_id.label().to_string()),
    );
    log_fields.insert(
        "ferron.cache.key_fingerprint".into(),
        CustomAccessLogField::String(cache_key_fingerprint(key)),
    );
    // Surface the same policy reason already attached to the trace span
    // attribute (`ferron.cache.detail`) so it is also queryable after the
    // fact from access logs, without needing a live trace/DEBUG log capture.
    if let Some(detail) = detail {
        log_fields.insert(
            "ferron.cache.detail".into(),
            CustomAccessLogField::String(detail.to_string()),
        );
    }
    if let Some(reason) = bypass_reason {
        log_fields.insert(
            "ferron.cache.bypass_reason".into(),
            CustomAccessLogField::String(reason.to_string()),
        );
    }
    if let Some(wait_ms) = coalesced_wait_ms {
        log_fields.insert(
            "ferron.cache.coalesced".into(),
            CustomAccessLogField::Bool(true),
        );
        log_fields.insert(
            "ferron.cache.coalesce_wait_duration_ms".into(),
            CustomAccessLogField::F64(wait_ms),
        );
    } else if mark_uncoalesced {
        log_fields.insert(
            "ferron.cache.coalesced".into(),
            CustomAccessLogField::Bool(false),
        );
        log_fields.insert(
            "ferron.cache.coalesce_wait_duration_ms".into(),
            CustomAccessLogField::F64(0.0),
        );
    }
}

#[inline]
pub(super) fn emit_request_metric(
    ctx: &HttpContext,
    zone_id: &CacheZoneId,
    result: &'static str,
    scope: Option<CacheScope>,
    items: usize,
    reason: Option<&str>,
) {
    let mut attrs = vec![
        (
            "ferron.cache.zone",
            MetricAttributeValue::String(zone_id.label().to_string()),
        ),
        (
            "ferron.cache.result",
            MetricAttributeValue::StaticStr(result),
        ),
    ];
    if let Some(scope) = scope {
        attrs.push((
            "ferron.cache.scope",
            MetricAttributeValue::StaticStr(scope.as_str()),
        ));
    }
    // Bounded label: `reason` only ever comes from the small closed set of
    // policy/bypass reason strings (see policy::mod and run_helpers), so
    // this cannot blow up cardinality the way a raw key or URL would.
    if let Some(reason) = reason {
        attrs.push((
            "ferron.cache.reason",
            MetricAttributeValue::String(reason.to_string()),
        ));
    }
    ctx.events.emit(Event::Metric(MetricEvent {
        name: "ferron.cache.requests",
        attributes: attrs,
        ty: MetricType::Counter,
        value: MetricValue::U64(1),
        unit: Some("{request}"),
        description: Some("Number of cache lookups handled by the HTTP cache."),
        trace_context: trace_context::current_event_trace_context(ctx),
    }));
    ctx.events.emit(Event::Metric(MetricEvent {
        name: "ferron.cache.entries",
        attributes: vec![(
            "ferron.cache.zone",
            MetricAttributeValue::String(zone_id.label().to_string()),
        )],
        ty: MetricType::Gauge,
        value: MetricValue::U64(items as u64),
        unit: Some("{entry}"),
        description: Some("Number of entries currently stored in the HTTP cache."),
        trace_context: trace_context::current_event_trace_context(ctx),
    }));
}

#[inline]
pub(super) fn emit_store_metric(
    ctx: &HttpContext,
    zone_id: &CacheZoneId,
    scope: CacheScope,
    status_code: u16,
) {
    ctx.events.emit(Event::Metric(MetricEvent {
        name: "ferron.cache.stores",
        attributes: vec![
            (
                "ferron.cache.zone",
                MetricAttributeValue::String(zone_id.label().to_string()),
            ),
            (
                "ferron.cache.scope",
                MetricAttributeValue::StaticStr(scope.as_str()),
            ),
            (
                "http.response.status_code",
                MetricAttributeValue::I64(i64::from(status_code)),
            ),
        ],
        ty: MetricType::Counter,
        value: MetricValue::U64(1),
        unit: Some("{response}"),
        description: Some("Number of responses stored in the HTTP cache."),
        trace_context: trace_context::current_event_trace_context(ctx),
    }));
}

/// Wait-site helper: reports singleflight deduplication activity. Called
/// directly at the coalescing wait site, not through `report`.
#[inline]
pub(super) fn emit_singleflight_metrics(ctx: &HttpContext, store: &CacheStore) {
    ctx.events.emit(Event::Metric(MetricEvent {
        name: "ferron.cache.coalesced_requests",
        attributes: Vec::new(),
        ty: MetricType::Counter,
        value: MetricValue::U64(1),
        unit: Some("{request}"),
        description: Some(
            "Number of requests intercepted by the singleflight deduplication layer.",
        ),
        trace_context: trace_context::current_event_trace_context(ctx),
    }));
    ctx.events.emit(Event::Metric(MetricEvent {
        name: "ferron.cache.singleflight_active_locks",
        attributes: Vec::new(),
        ty: MetricType::Gauge,
        value: MetricValue::U64(store.active_locks() as u64),
        unit: Some("{lock}"),
        description: Some(
            "Number of active in-flight upstream fetches coordinated by singleflight.",
        ),
        trace_context: trace_context::current_event_trace_context(ctx),
    }));
}

#[inline]
pub(super) fn emit_eviction_metrics(ctx: &HttpContext, zone_id: &CacheZoneId, stats: StoreStats) {
    if stats.expired_evictions > 0 {
        ctx.events.emit(Event::Metric(MetricEvent {
            name: "ferron.cache.evictions",
            attributes: vec![
                (
                    "ferron.cache.zone",
                    MetricAttributeValue::String(zone_id.label().to_string()),
                ),
                (
                    "ferron.cache.reason",
                    MetricAttributeValue::StaticStr("expired"),
                ),
            ],
            ty: MetricType::Counter,
            value: MetricValue::U64(stats.expired_evictions as u64),
            unit: Some("{entry}"),
            description: Some("Number of cache entries evicted from the HTTP cache."),
            trace_context: trace_context::current_event_trace_context(ctx),
        }));
        ctx.events.emit(Event::Log(LogEvent {
            level: LogLevel::Debug,
            target: LOG_TARGET,
            message: format!(
                "Evicted {} expired cache entries from zone {}",
                stats.expired_evictions,
                zone_id.label()
            ),
            summary: "Cache entries evicted".into(),
            attributes: vec![
                (
                    "eviction.reason",
                    LogAttributeValue::String("ttl_expired".into()),
                ),
                (
                    "eviction.count",
                    LogAttributeValue::I64(
                        i64::try_from(stats.expired_evictions).unwrap_or(i64::MAX),
                    ),
                ),
                (
                    "ferron.cache.zone",
                    LogAttributeValue::String(zone_id.label().to_string()),
                ),
            ],
            trace_context: trace_context::current_event_trace_context(ctx),
        }));
    }
    if stats.size_evictions > 0 {
        ctx.events.emit(Event::Metric(MetricEvent {
            name: "ferron.cache.evictions",
            attributes: vec![
                (
                    "ferron.cache.zone",
                    MetricAttributeValue::String(zone_id.label().to_string()),
                ),
                (
                    "ferron.cache.reason",
                    MetricAttributeValue::StaticStr("size"),
                ),
            ],
            ty: MetricType::Counter,
            value: MetricValue::U64(stats.size_evictions as u64),
            unit: Some("{entry}"),
            description: Some("Number of cache entries evicted from the HTTP cache."),
            trace_context: trace_context::current_event_trace_context(ctx),
        }));
        ctx.events.emit(Event::Log(LogEvent {
            level: LogLevel::Debug,
            target: LOG_TARGET,
            message: format!(
                "Evicted {} cache entries (capacity) from zone {}",
                stats.size_evictions,
                zone_id.label()
            ),
            summary: "Cache entries evicted".into(),
            attributes: vec![
                (
                    "eviction.reason",
                    LogAttributeValue::String("capacity_reached_lru".into()),
                ),
                (
                    "eviction.count",
                    LogAttributeValue::I64(i64::try_from(stats.size_evictions).unwrap_or(i64::MAX)),
                ),
                (
                    "ferron.cache.zone",
                    LogAttributeValue::String(zone_id.label().to_string()),
                ),
            ],
            trace_context: trace_context::current_event_trace_context(ctx),
        }));
    }
}
