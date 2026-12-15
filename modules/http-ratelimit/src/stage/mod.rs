//! Rate limiting pipeline stage.
//!
//! Evaluates `rate_limit` configuration rules against each request.
//! If any rule's bucket is exhausted, the request is rejected with a 429
//! (or configured) status code and a `Retry-After` header.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ferron_core::cast::{f64_to_i64_saturating, f64_to_u64_saturating, u64_to_f64};
use ferron_core::pipeline::{PipelineError, Stage};
use ferron_core::registry::StageConstraint;
use ferron_http::abuse::{AbuseEvent, AbuseEventType, get_global_abuse_recorder};
use ferron_http::access_log::{CustomAccessLogField, custom_access_log_fields};
use ferron_http::span::HttpContextSpanExt;
use ferron_http::trace_context::current_event_trace_context;
use ferron_http::{HttpContext, HttpResponse};
use ferron_observability::{
    Event, LogAttributeValue, LogEvent, LogLevel, MetricAttributeValue, MetricEvent, MetricType,
    MetricValue, TraceAttributeValue,
};
use http::{HeaderMap, HeaderValue};
use parking_lot::Mutex;

use crate::backends::{
    BackendError, MemoryBackend, RateLimitBackendKind, RateLimitDecision, RedisBackend,
};
use crate::config::{
    BackendConfig, BackendType, RateLimitConfig, RateLimitZoneId, parse_backend_config,
    parse_rate_limit_config, resolve_zone_id,
};
use crate::key_extractor::KeyExtractor;
use dashmap::DashMap;
use rustc_hash::FxBuildHasher;

/// Suppression window for rejection transition logs: after logging a
/// rejection for a key, further rejections for the same key stay silent
/// until this window elapses. Bounds log volume under rejection storms.
const REJECTION_LOG_SUPPRESSION_SECS: u64 = 60;
/// Cap on keys tracked for rejection-log suppression; entries older than
/// the suppression window are evicted opportunistically past this bound.
const MAX_REJECTION_LOG_KEYS: usize = 10_000;

/// Shared rate limit engine that manages backends per scope.
///
/// The engine is created once during module loading and shared across all
/// stage invocations. It maintains one backend per unique
/// (zone, rule fingerprint, backend fingerprint) triple so that hosts in
/// different zones get isolated state and different Redis URLs don't share
/// clients.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct RateLimitEngine {
    /// Backends keyed by (`zone_id`, rule fingerprint, backend fingerprint).
    backends: Mutex<HashMap<(RateLimitZoneId, String, String), Arc<RateLimitBackendKind>>>,
    /// Last rejection-log time per (zone, rule fingerprint, lookup key).
    /// Bounds transition-log volume: a key logs at most once per
    /// suppression window while it stays over limit.
    rejection_logs: DashMap<(String, String, String), Instant, FxBuildHasher>,
}

impl RateLimitEngine {
    /// Create a new empty rate limit engine.
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            backends: Mutex::new(HashMap::new()),
            rejection_logs: DashMap::with_hasher(FxBuildHasher),
        }
    }

    /// Fingerprint identifying a rule's bucket parameters.
    fn rule_fingerprint(config: &RateLimitConfig) -> String {
        let key_type = match &config.key {
            KeyExtractor::RemoteAddress => "ip",
            KeyExtractor::Uri => "uri",
            KeyExtractor::Header(name) => name.as_str(),
        };
        format!(
            "cap:{}|rate:{}|ttl:{}|max:{}|key:{}",
            config.rate + config.burst,
            config.rate,
            config.bucket_ttl_secs,
            config.max_buckets,
            key_type
        )
    }

    /// Namespaced key for distributed backends.
    ///
    /// Memory backends are already sharded per rule, so they use the raw
    /// user key. Redis keys embed zone + fingerprint to isolate rules sharing
    /// one server.
    fn namespaced_key(zone_id: &RateLimitZoneId, fingerprint: &str, user_key: &str) -> String {
        format!("{}:{}:{}", zone_id.label(), fingerprint, user_key)
    }

    /// Get or create a backend for the given rule, zone and backend config.
    fn get_or_create_backend(
        &self,
        config: &RateLimitConfig,
        zone_id: &RateLimitZoneId,
        backend_config: &BackendConfig,
    ) -> Result<Arc<RateLimitBackendKind>, BackendError> {
        let fingerprint = Self::rule_fingerprint(config);
        let backend_fp = backend_config.fingerprint();
        let key = (zone_id.clone(), fingerprint, backend_fp);

        // Fast path under lock: clone Arc if present.
        {
            let backends = self.backends.lock();
            if let Some(existing) = backends.get(&key) {
                return Ok(existing.clone());
            }
        }

        let backend: RateLimitBackendKind = match backend_config.backend_type {
            BackendType::Memory => RateLimitBackendKind::Memory(MemoryBackend::new(
                config.rate + config.burst,
                u64_to_f64(config.rate),
                config.bucket_ttl_secs,
                config.max_buckets,
            )),
            BackendType::Redis => {
                if backend_config.url.is_empty() {
                    return Err(BackendError::Config(
                        "missing `url` for redis backend".into(),
                    ));
                }
                let redis = RedisBackend::new(
                    &backend_config.url,
                    backend_config.key_prefix.clone(),
                    backend_config.timeout,
                )?;
                RateLimitBackendKind::Redis(redis)
            }
        };

        // Another task may have inserted while we built the client.
        Ok(self
            .backends
            .lock()
            .entry(key)
            .or_insert_with(|| Arc::new(backend))
            .clone())
    }

    /// Decide whether a rejection for this key may be logged.
    ///
    /// Returns true for the first observed rejection and at most once per
    /// suppression window afterwards, so a key stuck over limit cannot spam
    /// the observability pipeline. Callers that opt into `log_rejections`
    /// bypass this and log every rejection.
    fn should_log_rejection(&self, zone: &str, fingerprint: &str, lookup_key: &str) -> bool {
        use dashmap::mapref::entry::Entry;
        // Opportunistically evict stale suppression entries past the cap.
        // This must happen before taking the entry below: `len`/`retain`
        // lock every shard and would deadlock against the entry guard.
        if self.rejection_logs.len() >= MAX_REJECTION_LOG_KEYS {
            let now = Instant::now();
            let window = Duration::from_secs(REJECTION_LOG_SUPPRESSION_SECS);
            self.rejection_logs
                .retain(|_, logged_at| now.duration_since(*logged_at) < window);
        }
        let key = (
            zone.to_string(),
            fingerprint.to_string(),
            lookup_key.to_string(),
        );
        let now = Instant::now();

        // Read-lock fast path
        if let Some(logged_at) = self.rejection_logs.get(&key)
            && now.duration_since(*logged_at.value()).as_secs() < REJECTION_LOG_SUPPRESSION_SECS
        {
            return false;
        }

        match self.rejection_logs.entry(key) {
            Entry::Occupied(mut slot) => {
                if now.duration_since(*slot.get()).as_secs() >= REJECTION_LOG_SUPPRESSION_SECS {
                    slot.insert(now);
                    true
                } else {
                    false
                }
            }
            Entry::Vacant(slot) => {
                slot.insert(now);
                true
            }
        }
    }

    /// Check all rate limit rules against the current request.
    ///
    /// Returns `Some(response)` if any rule is exhausted, or `None` if all rules pass.
    #[expect(
        clippy::future_not_send,
        reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime and never move between threads"
    )]
    async fn check_rate_limits(&self, ctx: &mut HttpContext) -> Option<HttpResponse> {
        let rules = parse_rate_limit_config(&ctx.configuration);
        if rules.is_empty() {
            return None;
        }

        // Resolve zone and backend once per request. `rate_limit_backend` blocks are
        // inherited like other directives: host/location without its own
        // block inherits the global one; absent means in-memory.
        let zone_id = resolve_zone_id(&ctx.configuration, ctx.hostname.as_deref());
        let backend_config = parse_backend_config(&ctx.configuration);
        let backend_label = backend_config.backend_type.label().to_string();

        for config in &rules {
            let scope = RuleScope {
                zone_id: &zone_id,
                config,
                backend_label: &backend_label,
                fail_open: backend_config.fail_open,
            };
            match self.check_rule(ctx, &scope, &backend_config).await {
                RuleOutcome::Passed => {}
                RuleOutcome::Denied(response) => return Some(response),
            }
        }

        None
    }

    /// Checks one rule: consumes a token (throttling if configured) and records the result.
    #[expect(
        clippy::future_not_send,
        reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime and never move between threads"
    )]
    async fn check_rule(
        &self,
        ctx: &mut HttpContext,
        scope: &RuleScope<'_>,
        backend_config: &BackendConfig,
    ) -> RuleOutcome {
        let config = scope.config;
        let Some(key) = config.key.extract(ctx) else {
            return RuleOutcome::Passed;
        };

        let backend = match self.get_or_create_backend(config, scope.zone_id, backend_config) {
            Ok(b) => b,
            Err(e) => {
                // Invalid backend config (e.g. redis without URL).
                return Self::backend_failure(ctx, scope, &e, false);
            }
        };

        let fingerprint = Self::rule_fingerprint(config);
        let lookup_key = match &*backend {
            RateLimitBackendKind::Memory(_) => key.clone(),
            RateLimitBackendKind::Redis(_) => {
                Self::namespaced_key(scope.zone_id, &fingerprint, &key)
            }
        };
        let request = TokenRequest {
            lookup_key: &lookup_key,
            capacity: config.rate + config.burst,
            refill_rate: u64_to_f64(config.rate),
        };

        // Attempt to consume one token, mapping backend errors.
        let consumed = match &*backend {
            RateLimitBackendKind::Memory(memory) => memory.try_consume(request.lookup_key).await,
            RateLimitBackendKind::Redis(redis) => {
                redis
                    .try_consume(
                        request.lookup_key,
                        request.capacity,
                        request.refill_rate,
                        config.bucket_ttl_secs,
                    )
                    .await
            }
        };
        let decision = match consumed {
            Ok(d) => d,
            Err(BackendError::AtCapacity) => {
                Self::emit_at_capacity(ctx, scope);
                return RuleOutcome::Denied(Self::make_response(config.deny_status, 1.0));
            }
            Err(e @ (BackendError::Unavailable(_) | BackendError::Config(_))) => {
                Self::emit_backend_error(
                    ctx,
                    scope.zone_id,
                    config,
                    scope.backend_label,
                    &e.to_string(),
                );
                if scope.fail_open {
                    Self::emit_allowed(ctx, scope.zone_id, config, scope.backend_label, false);
                    return RuleOutcome::Passed;
                }
                // Fail-closed: deny. Documented for high-security endpoints.
                Self::emit_rejected_for_backend_error(
                    ctx,
                    scope.zone_id,
                    config,
                    scope.backend_label,
                );
                return RuleOutcome::Denied(Self::make_response(config.deny_status, 1.0));
            }
        };

        // Attempt to consume one token, with throttle handling.
        let (allowed, throttled, retry_after) = if config.throttle {
            match Self::throttle(ctx, scope, &backend, &request, &decision).await {
                ThrottleStep::Consumed {
                    allowed,
                    throttled,
                    retry_after,
                } => (allowed, throttled, retry_after),
                ThrottleStep::Finished(outcome) => return outcome,
            }
        } else {
            (decision.allowed, false, decision.retry_after_secs)
        };
        if !allowed {
            self.emit_rejection(ctx, scope, key, &fingerprint, &lookup_key, retry_after);
            return RuleOutcome::Denied(Self::make_response(config.deny_status, retry_after));
        }

        Self::emit_passed(ctx, scope, throttled);
        RuleOutcome::Passed
    }

    /// Records a backend failure, then allows the request (fail-open) or denies it.
    fn backend_failure(
        ctx: &mut HttpContext,
        scope: &RuleScope<'_>,
        error: &BackendError,
        throttled: bool,
    ) -> RuleOutcome {
        Self::emit_backend_error(
            ctx,
            scope.zone_id,
            scope.config,
            scope.backend_label,
            &error.to_string(),
        );
        if scope.fail_open {
            Self::emit_allowed(
                ctx,
                scope.zone_id,
                scope.config,
                scope.backend_label,
                throttled,
            );
            return RuleOutcome::Passed;
        }
        RuleOutcome::Denied(Self::make_response(scope.config.deny_status, 1.0))
    }

    /// Waits for a token on a throttled rule.
    ///
    /// For Redis, throttle is a single sleep + single retry (never a busy
    /// loop), per agreed semantics. In memory, the bucket's blocking consume is used.
    ///
    /// Returns the consume result, or the rule's final outcome on a backend error.
    #[expect(
        clippy::future_not_send,
        reason = "the throttle sleep may use zincio timers, which belong to one thread-per-core runtime and never move between threads"
    )]
    async fn throttle(
        ctx: &mut HttpContext,
        scope: &RuleScope<'_>,
        backend: &RateLimitBackendKind,
        request: &TokenRequest<'_>,
        decision: &RateLimitDecision,
    ) -> ThrottleStep {
        let deny = || {
            ThrottleStep::Finished(RuleOutcome::Denied(Self::make_response(
                scope.config.deny_status,
                1.0,
            )))
        };
        let consumed = |allowed, throttled, retry_after| ThrottleStep::Consumed {
            allowed,
            throttled,
            retry_after,
        };
        if decision.allowed {
            return consumed(true, false, 0.0);
        }
        match backend {
            RateLimitBackendKind::Redis(redis) => {
                let wait = decision.retry_after_secs.clamp(0.0, 30.0);
                if wait > 0.0 {
                    sleep_for_throttle(std::time::Duration::from_secs_f64(wait)).await;
                }
                match redis
                    .try_consume(
                        request.lookup_key,
                        request.capacity,
                        request.refill_rate,
                        scope.config.bucket_ttl_secs,
                    )
                    .await
                {
                    Ok(second) if second.allowed => consumed(true, true, 0.0),
                    Ok(second) => consumed(false, true, second.retry_after_secs),
                    Err(BackendError::AtCapacity) => deny(),
                    Err(e) => ThrottleStep::Finished(Self::backend_failure(ctx, scope, &e, true)),
                }
            }
            RateLimitBackendKind::Memory(memory) => {
                // In-memory: delegate to the bucket's blocking consume.
                match memory.consume_throttled(request.lookup_key).await {
                    Ok(was_throttled) => consumed(true, was_throttled, 0.0),
                    Err(BackendError::AtCapacity) => deny(),
                    Err(e) => ThrottleStep::Finished(Self::backend_failure(ctx, scope, &e, true)),
                }
            }
        }
    }

    /// Records a rejection because the bucket registry is at capacity.
    fn emit_at_capacity(ctx: &mut HttpContext, scope: &RuleScope<'_>) {
        // Registry at capacity, apply backpressure
        ctx.events.emit(Event::Log(LogEvent {
            level: LogLevel::Warn,
            target: "ferron-http-ratelimit",
            message: "Rate limit registry at capacity — applying backpressure".into(),
            summary: "Rate limit registry at capacity".into(),
            attributes: vec![],
            trace_context: ferron_http::trace_context::current_event_trace_context(ctx),
        }));
        ctx.events.emit(Event::Metric(MetricEvent {
            name: "ferron.ratelimit.rejected",
            attributes: scope.metric_attributes(),
            ty: MetricType::Counter,
            value: MetricValue::U64(1),
            unit: Some("{request}"),
            description: Some("Requests rejected due to rate limit registry at capacity."),
            trace_context: current_event_trace_context(ctx),
        }));
        scope.insert_span_attributes(ctx, "rejected");
        let log_fields = custom_access_log_fields(ctx);
        log_fields.insert(
            "ferron.ratelimit.result".into(),
            CustomAccessLogField::String("rejected".into()),
        );
        log_fields.insert(
            "ferron.ratelimit.zone".into(),
            CustomAccessLogField::String(scope.zone_id.label().to_string()),
        );
    }

    /// Records a rejection because the bucket is exhausted, and reports it to abuse protection.
    fn emit_rejection(
        &self,
        ctx: &mut HttpContext,
        scope: &RuleScope<'_>,
        key: String,
        fingerprint: &str,
        lookup_key: &str,
        retry_after: f64,
    ) {
        let config = scope.config;
        let zone_id = scope.zone_id;
        // Per-request rejection logs would spam the observability
        // pipeline under rejection storms. Log the first rejection
        // per key per suppression window instead; full per-request
        // logs remain available via `log_rejections`. The raw key is
        // only included in the opt-in log since it can identify a
        // client (IP or user identifier).
        if config.log_rejections {
            ctx.events.emit(Event::Log(LogEvent {
                level: LogLevel::Debug,
                message: format!(
                    "Rate limit bucket exhausted for key \"{}\" (type: {})",
                    key,
                    key_type_label(&config.key)
                ),
                summary: "Rate limit bucket exhausted".into(),
                target: "ferron-ratelimit",
                attributes: vec![
                    (
                        "ferron.ratelimit.zone",
                        LogAttributeValue::String(zone_id.label().to_string()),
                    ),
                    ("ferron.ratelimit.key", LogAttributeValue::String(key)),
                    (
                        "ferron.ratelimit.key_type",
                        LogAttributeValue::String(key_type_label(&config.key).to_string()),
                    ),
                ],
                trace_context: ferron_http::trace_context::current_event_trace_context(ctx),
            }));
        } else if self.should_log_rejection(zone_id.label(), fingerprint, lookup_key) {
            ctx.events.emit(Event::Log(LogEvent {
                level: LogLevel::Info,
                message: format!(
                    "Rate limit rejecting requests in zone \"{}\" ({} req/s exceeded; further rejections for this key suppressed for {REJECTION_LOG_SUPPRESSION_SECS}s)",
                    zone_id.label(),
                    config.rate,
                ),
                summary: "Rate limit rejecting key".into(),
                target: "ferron-ratelimit",
                attributes: vec![
                    (
                        "ferron.ratelimit.zone",
                        LogAttributeValue::String(zone_id.label().to_string()),
                    ),
                    (
                        "ferron.ratelimit.key_type",
                        LogAttributeValue::String(key_type_label(&config.key).to_string()),
                    ),
                    (
                        "ferron.ratelimit.backend",
                        LogAttributeValue::String(scope.backend_label.to_string()),
                    ),
                    (
                        "ferron.ratelimit.limit",
                        LogAttributeValue::I64(rate_as_i64(config.rate)),
                    ),
                ],
                trace_context: ferron_http::trace_context::current_event_trace_context(ctx),
            }));
        }
        ctx.events.emit(Event::Metric(MetricEvent {
            name: "ferron.ratelimit.rejected",
            attributes: scope.metric_attributes(),
            ty: MetricType::Counter,
            value: MetricValue::U64(1),
            unit: Some("{request}"),
            description: Some("Requests rejected due to exhausted rate limit buckets."),
            trace_context: current_event_trace_context(ctx),
        }));

        // Emit abuse event so the abuse protection module can track
        // repeated rate limit violations and potentially ban the IP.
        if let (Some(recorder), Some(ip)) = (
            get_global_abuse_recorder(),
            ctx.remote_address.map(|a| a.ip()),
        ) {
            let abuse_event = AbuseEvent::new(
                AbuseEventType::RateLimitExceeded,
                ip,
                format!("Rate limit {} req/s exceeded", config.rate),
                50,
            );
            recorder.record_event(&abuse_event, ctx);
        }

        scope.insert_span_attributes(ctx, "rejected");
        ctx.get_span_attributes().insert(
            "ferron.ratelimit.retry_after_secs",
            TraceAttributeValue::I64(f64_to_i64_saturating(retry_after.ceil())),
        );
        let log_fields = custom_access_log_fields(ctx);
        log_fields.insert(
            "ferron.ratelimit.result".into(),
            CustomAccessLogField::String("rejected".into()),
        );
        log_fields.insert(
            "ferron.ratelimit.zone".into(),
            CustomAccessLogField::String(zone_id.label().to_string()),
        );
        log_fields.insert(
            "ferron.ratelimit.retry_after_secs".into(),
            CustomAccessLogField::U64(f64_to_u64_saturating(retry_after.ceil())),
        );
    }

    /// Records a request that got a token (possibly after throttling).
    fn emit_passed(ctx: &mut HttpContext, scope: &RuleScope<'_>, throttled: bool) {
        // Token consumed successfully, emit allowed counter
        ctx.events.emit(Event::Metric(MetricEvent {
            name: "ferron.ratelimit.allowed",
            attributes: scope.metric_attributes(),
            ty: MetricType::Counter,
            value: MetricValue::U64(1),
            unit: Some("{request}"),
            description: Some("Requests that passed rate limiting."),
            trace_context: current_event_trace_context(ctx),
        }));
        if throttled {
            ctx.events.emit(Event::Metric(MetricEvent {
                name: "ferron.ratelimit.throttled",
                attributes: scope.metric_attributes(),
                ty: MetricType::Counter,
                value: MetricValue::U64(1),
                unit: Some("{request}"),
                description: Some("Requests that were throttled by rate limiting."),
                trace_context: current_event_trace_context(ctx),
            }));
        }
        scope.insert_span_attributes(ctx, if throttled { "throttled" } else { "allowed" });
        let log_fields = custom_access_log_fields(ctx);
        log_fields.insert(
            "ferron.ratelimit.result".into(),
            CustomAccessLogField::String("allowed".into()),
        );
        log_fields.insert(
            "ferron.ratelimit.zone".into(),
            CustomAccessLogField::String(scope.zone_id.label().to_string()),
        );
    }

    /// Emit `ferron.ratelimit.backend_errors` and a WARN log for Redis failures.
    fn emit_backend_error(
        ctx: &mut HttpContext,
        zone_id: &RateLimitZoneId,
        config: &RateLimitConfig,
        backend_label: &str,
        error: &str,
    ) {
        ctx.events.emit(Event::Log(LogEvent {
            level: LogLevel::Warn,
            target: "ferron-http-ratelimit",
            message: format!("Rate limit backend error: {error}"),
            summary: "Rate limit backend error".into(),
            attributes: vec![
                (
                    "ferron.ratelimit.zone",
                    LogAttributeValue::String(zone_id.label().to_string()),
                ),
                (
                    "ferron.ratelimit.backend",
                    LogAttributeValue::String(backend_label.to_string()),
                ),
                (
                    "error.message",
                    LogAttributeValue::String(error.to_string()),
                ),
            ],
            trace_context: current_event_trace_context(ctx),
        }));
        ctx.events.emit(Event::Metric(MetricEvent {
            name: "ferron.ratelimit.backend_errors",
            attributes: vec![
                (
                    "ferron.ratelimit.zone",
                    MetricAttributeValue::String(zone_id.label().to_string()),
                ),
                (
                    "ferron.ratelimit.key_type",
                    MetricAttributeValue::String(key_type_label(&config.key).to_string()),
                ),
                (
                    "ferron.ratelimit.backend",
                    MetricAttributeValue::String(backend_label.to_string()),
                ),
            ],
            ty: MetricType::Counter,
            value: MetricValue::U64(1),
            unit: Some(ERROR_UNIT),
            description: Some("Rate limit backend errors (e.g. Redis unavailable)."),
            trace_context: current_event_trace_context(ctx),
        }));
        let sa = ctx.get_span_attributes();
        sa.insert(
            "ferron.ratelimit.backend",
            TraceAttributeValue::String(backend_label.to_string()),
        );
        sa.insert(
            "ferron.ratelimit.backend_error",
            TraceAttributeValue::String(error.to_string()),
        );
    }

    /// Emit an `allowed` decision after a fail-open backend error.
    fn emit_allowed(
        ctx: &mut HttpContext,
        zone_id: &RateLimitZoneId,
        config: &RateLimitConfig,
        backend_label: &str,
        throttled: bool,
    ) {
        ctx.events.emit(Event::Metric(MetricEvent {
            name: "ferron.ratelimit.allowed",
            attributes: vec![
                (
                    "ferron.ratelimit.zone",
                    MetricAttributeValue::String(zone_id.label().to_string()),
                ),
                (
                    "ferron.ratelimit.key_type",
                    MetricAttributeValue::String(key_type_label(&config.key).to_string()),
                ),
                (
                    "ferron.ratelimit.backend",
                    MetricAttributeValue::String(backend_label.to_string()),
                ),
            ],
            ty: MetricType::Counter,
            value: MetricValue::U64(1),
            unit: Some("{request}"),
            description: Some("Requests that passed rate limiting."),
            trace_context: current_event_trace_context(ctx),
        }));
        let sa = ctx.get_span_attributes();
        sa.insert(
            "ferron.ratelimit.result",
            TraceAttributeValue::String(if throttled {
                "throttled".to_string()
            } else {
                "allowed".to_string()
            }),
        );
        sa.insert(
            "ferron.ratelimit.zone",
            TraceAttributeValue::String(zone_id.label().to_string()),
        );
        sa.insert(
            "ferron.ratelimit.backend",
            TraceAttributeValue::String(backend_label.to_string()),
        );
        let log_fields = custom_access_log_fields(ctx);
        log_fields.insert(
            "ferron.ratelimit.result".into(),
            CustomAccessLogField::String("allowed".into()),
        );
        log_fields.insert(
            "ferron.ratelimit.zone".into(),
            CustomAccessLogField::String(zone_id.label().to_string()),
        );
    }

    /// Emit a `rejected` span/metrics for fail-closed backend errors.
    fn emit_rejected_for_backend_error(
        ctx: &mut HttpContext,
        zone_id: &RateLimitZoneId,
        config: &RateLimitConfig,
        backend_label: &str,
    ) {
        ctx.events.emit(Event::Metric(MetricEvent {
            name: "ferron.ratelimit.rejected",
            attributes: vec![
                (
                    "ferron.ratelimit.zone",
                    MetricAttributeValue::String(zone_id.label().to_string()),
                ),
                (
                    "ferron.ratelimit.key_type",
                    MetricAttributeValue::String(key_type_label(&config.key).to_string()),
                ),
                (
                    "ferron.ratelimit.backend",
                    MetricAttributeValue::String(backend_label.to_string()),
                ),
            ],
            ty: MetricType::Counter,
            value: MetricValue::U64(1),
            unit: Some("{request}"),
            description: Some("Requests rejected due to rate limit backend errors."),
            trace_context: current_event_trace_context(ctx),
        }));
        let sa = ctx.get_span_attributes();
        sa.insert(
            "ferron.ratelimit.result",
            TraceAttributeValue::String("rejected".to_string()),
        );
        sa.insert(
            "ferron.ratelimit.zone",
            TraceAttributeValue::String(zone_id.label().to_string()),
        );
        sa.insert(
            "ferron.ratelimit.backend",
            TraceAttributeValue::String(backend_label.to_string()),
        );
    }

    fn make_response(status: u16, retry_after_secs: f64) -> HttpResponse {
        let retry_after_value = f64_to_u64_saturating(retry_after_secs.ceil().max(1.0));

        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::RETRY_AFTER,
            HeaderValue::from(retry_after_value),
        );
        HttpResponse::BuiltinError(status, Some(headers))
    }
}

/// Unit of the backend error counter, kept out of `emit_backend_error` because a literal
/// `{error}` next to an `error` binding looks like a missed format argument.
const ERROR_UNIT: &str = "{error}";

/// Result of checking one rule.
enum RuleOutcome {
    /// The rule let the request through (or failed open).
    Passed,
    /// The rule denied the request with this response.
    Denied(HttpResponse),
}

/// Result of waiting for a token on a throttled rule.
enum ThrottleStep {
    /// The backend answered; the rule continues with this result.
    Consumed {
        allowed: bool,
        throttled: bool,
        retry_after: f64,
    },
    /// A backend error already decided the rule.
    Finished(RuleOutcome),
}

/// The rule being checked, with the per-request zone and backend it applies to.
struct RuleScope<'a> {
    zone_id: &'a RateLimitZoneId,
    config: &'a RateLimitConfig,
    backend_label: &'a str,
    fail_open: bool,
}

impl RuleScope<'_> {
    /// Zone, key type and backend attributes shared by the rate limit counters.
    fn metric_attributes(&self) -> Vec<(&'static str, MetricAttributeValue)> {
        vec![
            (
                "ferron.ratelimit.zone",
                MetricAttributeValue::String(self.zone_id.label().to_string()),
            ),
            (
                "ferron.ratelimit.key_type",
                MetricAttributeValue::String(key_type_label(&self.config.key).to_string()),
            ),
            (
                "ferron.ratelimit.backend",
                MetricAttributeValue::String(self.backend_label.to_string()),
            ),
        ]
    }

    /// Records the result, zone, key type, backend and limit on the span.
    fn insert_span_attributes(&self, ctx: &mut HttpContext, result: &str) {
        let sa = ctx.get_span_attributes();
        sa.insert(
            "ferron.ratelimit.result",
            TraceAttributeValue::String(result.to_string()),
        );
        sa.insert(
            "ferron.ratelimit.zone",
            TraceAttributeValue::String(self.zone_id.label().to_string()),
        );
        sa.insert(
            "ferron.ratelimit.key_type",
            TraceAttributeValue::String(key_type_label(&self.config.key).to_string()),
        );
        sa.insert(
            "ferron.ratelimit.backend",
            TraceAttributeValue::String(self.backend_label.to_string()),
        );
        sa.insert(
            "ferron.ratelimit.limit",
            TraceAttributeValue::I64(rate_as_i64(self.config.rate)),
        );
    }
}

/// One token request against a backend bucket.
struct TokenRequest<'a> {
    lookup_key: &'a str,
    capacity: u64,
    refill_rate: f64,
}

/// The rate as a log/trace attribute; rates above `i64::MAX` saturate.
fn rate_as_i64(rate: u64) -> i64 {
    i64::try_from(rate).unwrap_or(i64::MAX)
}

/// Returns a human-readable label for the key extractor type.
const fn key_type_label(key: &KeyExtractor) -> &'static str {
    match key {
        KeyExtractor::RemoteAddress => "ip",
        KeyExtractor::Uri => "uri",
        KeyExtractor::Header(_) => "header",
    }
}

/// Sleep that works on both primary (`zincio`) and secondary/tests (`tokio`).
#[expect(
    clippy::future_not_send,
    reason = "the throttle sleep may use zincio timers, which belong to one thread-per-core runtime and never move between threads"
)]
async fn sleep_for_throttle(duration: std::time::Duration) {
    if tokio::runtime::Handle::try_current().is_ok() {
        tokio::time::sleep(duration).await;
    } else {
        zincio::time::sleep(duration).await;
    }
}

impl Default for RateLimitEngine {
    fn default() -> Self {
        Self::new()
    }
}

/// Pipeline stage that enforces rate limit rules from configuration.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct RateLimitStage {
    engine: Arc<RateLimitEngine>,
}

impl RateLimitStage {
    /// Create a new rate limit stage with the shared engine.
    pub(crate) const fn new(engine: Arc<RateLimitEngine>) -> Self {
        Self { engine }
    }
}

#[async_trait::async_trait(?Send)]
impl Stage<HttpContext> for RateLimitStage {
    fn name(&self) -> &'static str {
        "rate_limit"
    }

    fn constraints(&self) -> Vec<StageConstraint> {
        // Run after client_ip is resolved (so remote_address is accurate),
        // and before the main request handler.
        vec![
            StageConstraint::After("client_ip_from_header".to_string()),
            StageConstraint::Before("cache".to_string()),
            StageConstraint::Before("reverse_proxy".to_string()),
        ]
    }

    fn is_applicable(
        &self,
        config: Option<&ferron_core::config::ServerConfigurationBlock>,
    ) -> bool {
        config.is_some_and(|c| c.has_directive("rate_limit"))
    }

    #[inline]
    async fn run(&self, ctx: &mut HttpContext) -> Result<bool, PipelineError> {
        if let Some(response) = self.engine.check_rate_limits(ctx).await {
            ctx.res = Some(response);
            return Ok(false); // response is ready
        }

        Ok(true) // Continue to next stage
    }
}

#[cfg(test)]
mod tests;
