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

use crate::backends::runtime::sleep_for_throttle;
use crate::backends::{MemoryBackend, RateLimitDecision, RedisBackend, RedisBackendError};
use crate::config::{
    BackendConfig, RateLimitConfig, RateLimitZoneId, RedisConfig, parse_backend_config,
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
    /// In-memory backends by zone and rule fingerprint.
    memory_backends: Mutex<RuleBackends<MemoryBackend>>,
    /// Redis backends by backend fingerprint, zone and rule fingerprint.
    redis_backends: Mutex<HashMap<String, RuleBackends<Arc<RedisBackend>>>>,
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
            memory_backends: Mutex::new(HashMap::new()),
            redis_backends: Mutex::new(HashMap::new()),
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
            config.rate.get() + config.burst,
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

    /// Get or create the in-memory backend for the given rule and zone.
    fn memory_backend(
        &self,
        config: &RateLimitConfig,
        zone_id: &RateLimitZoneId,
        fingerprint: &str,
    ) -> MemoryBackend {
        let mut backends = self.memory_backends.lock();
        if let Some(existing) = find_rule_backend(&backends, zone_id, fingerprint) {
            return existing.clone();
        }
        let backend = MemoryBackend::new(
            config.rate.get() + config.burst,
            u64_to_f64(config.rate.get()),
            config.bucket_ttl_secs,
            config.max_buckets,
        );
        backends
            .entry(zone_id.clone())
            .or_default()
            .insert(fingerprint.to_owned(), backend.clone());
        backend
    }

    /// Get or create the Redis backend for the given rule, zone and Redis settings.
    fn redis_backend(
        &self,
        zone_id: &RateLimitZoneId,
        fingerprint: &str,
        redis_config: &RedisConfig,
    ) -> Result<Arc<RedisBackend>, RedisBackendError> {
        let backend_fingerprint = redis_config.fingerprint();

        // Fast path under lock: clone Arc if present.
        if let Some(existing) = self
            .redis_backends
            .lock()
            .get(&backend_fingerprint)
            .and_then(|backends| find_rule_backend(backends, zone_id, fingerprint))
        {
            return Ok(existing.clone());
        }

        if redis_config.url.is_empty() {
            return Err(RedisBackendError::MissingUrl);
        }
        let backend = RedisBackend::new(
            &redis_config.url,
            redis_config.key_prefix.clone(),
            redis_config.timeout,
        )?;

        // Another task may have inserted while we built the client.
        Ok(self
            .redis_backends
            .lock()
            .entry(backend_fingerprint)
            .or_default()
            .entry(zone_id.clone())
            .or_default()
            .entry(fingerprint.to_owned())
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
        let backend_label = backend_config.label();

        for config in &rules {
            let scope = RuleScope {
                zone_id: &zone_id,
                config,
                backend_label,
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
        let Some(key) = scope.config.key.extract(ctx) else {
            return RuleOutcome::Passed;
        };
        let fingerprint = Self::rule_fingerprint(scope.config);
        match backend_config {
            BackendConfig::Memory => self.check_memory_rule(ctx, scope, &fingerprint, &key).await,
            BackendConfig::Redis(redis_config) => {
                self.check_redis_rule(ctx, scope, redis_config, &fingerprint, &key)
                    .await
            }
        }
    }

    /// Checks one rule against the in-memory backend.
    ///
    /// A throttled rule waits in the bucket's blocking consume until a token is available.
    #[expect(
        clippy::future_not_send,
        reason = "the throttle sleep may use zincio timers, which belong to one thread-per-core runtime and never move between threads"
    )]
    async fn check_memory_rule(
        &self,
        ctx: &mut HttpContext,
        scope: &RuleScope<'_>,
        fingerprint: &str,
        key: &str,
    ) -> RuleOutcome {
        let config = scope.config;
        let backend = self.memory_backend(config, scope.zone_id, fingerprint);

        let Ok(decision) = backend.try_consume(key) else {
            Self::emit_at_capacity(ctx, scope);
            return RuleOutcome::Denied(Self::make_response(config.deny_status, 1.0));
        };
        let outcome = match decision {
            RateLimitDecision::Allowed => TokenOutcome::Taken { throttled: false },
            RateLimitDecision::Denied { .. } if config.throttle => {
                let Ok(throttled) = backend.consume_throttled(key).await else {
                    return RuleOutcome::Denied(Self::make_response(config.deny_status, 1.0));
                };
                TokenOutcome::Taken { throttled }
            }
            RateLimitDecision::Denied { retry_after_secs } => {
                TokenOutcome::Refused { retry_after_secs }
            }
        };
        self.record_outcome(ctx, scope, key, fingerprint, key, outcome)
    }

    /// Checks one rule against a Redis backend.
    ///
    /// A throttled rule sleeps once for the reported retry time and retries once;
    /// it never busy-loops.
    #[expect(
        clippy::future_not_send,
        reason = "the throttle sleep may use zincio timers, which belong to one thread-per-core runtime and never move between threads"
    )]
    async fn check_redis_rule(
        &self,
        ctx: &mut HttpContext,
        scope: &RuleScope<'_>,
        redis_config: &RedisConfig,
        fingerprint: &str,
        key: &str,
    ) -> RuleOutcome {
        let config = scope.config;
        let fail_open = redis_config.fail_open;
        let backend = match self.redis_backend(scope.zone_id, fingerprint, redis_config) {
            Ok(b) => b,
            Err(e) => {
                // Invalid backend config (e.g. redis without URL).
                return Self::backend_failure(ctx, scope, fail_open, &e, false);
            }
        };

        let lookup_key = Self::namespaced_key(scope.zone_id, fingerprint, key);
        let request = TokenRequest {
            lookup_key: &lookup_key,
            capacity: config.rate.get() + config.burst,
            refill_rate: u64_to_f64(config.rate.get()),
            ttl_secs: config.bucket_ttl_secs,
        };

        // Attempt to consume one token, mapping backend errors.
        let decision = match request.send(&backend).await {
            Ok(decision) => decision,
            Err(error) => {
                Self::emit_backend_error(ctx, scope, &error.to_string());
                if fail_open {
                    Self::emit_allowed(ctx, scope, false);
                    return RuleOutcome::Passed;
                }
                // Fail-closed: deny. Documented for high-security endpoints.
                Self::emit_rejected_for_backend_error(ctx, scope);
                return RuleOutcome::Denied(Self::make_response(config.deny_status, 1.0));
            }
        };
        let outcome = match decision {
            RateLimitDecision::Allowed => TokenOutcome::Taken { throttled: false },
            RateLimitDecision::Denied { retry_after_secs } if config.throttle => {
                let wait = retry_after_secs.clamp(0.0, 30.0);
                if wait > 0.0 {
                    sleep_for_throttle(std::time::Duration::from_secs_f64(wait)).await;
                }
                match request.send(&backend).await {
                    Ok(RateLimitDecision::Allowed) => TokenOutcome::Taken { throttled: true },
                    Ok(RateLimitDecision::Denied { retry_after_secs }) => {
                        TokenOutcome::Refused { retry_after_secs }
                    }
                    Err(e) => return Self::backend_failure(ctx, scope, fail_open, &e, true),
                }
            }
            RateLimitDecision::Denied { retry_after_secs } => {
                TokenOutcome::Refused { retry_after_secs }
            }
        };
        self.record_outcome(ctx, scope, key, fingerprint, &lookup_key, outcome)
    }

    /// Records whether the rule took a token, and turns a refusal into the deny response.
    fn record_outcome(
        &self,
        ctx: &mut HttpContext,
        scope: &RuleScope<'_>,
        key: &str,
        fingerprint: &str,
        lookup_key: &str,
        outcome: TokenOutcome,
    ) -> RuleOutcome {
        match outcome {
            TokenOutcome::Taken { throttled } => {
                Self::emit_passed(ctx, scope, throttled);
                RuleOutcome::Passed
            }
            TokenOutcome::Refused { retry_after_secs } => {
                self.emit_rejection(ctx, scope, key, fingerprint, lookup_key, retry_after_secs);
                RuleOutcome::Denied(Self::make_response(
                    scope.config.deny_status,
                    retry_after_secs,
                ))
            }
        }
    }

    /// Records a backend failure, then allows the request (fail-open) or denies it.
    fn backend_failure(
        ctx: &mut HttpContext,
        scope: &RuleScope<'_>,
        fail_open: bool,
        error: &RedisBackendError,
        throttled: bool,
    ) -> RuleOutcome {
        Self::emit_backend_error(ctx, scope, &error.to_string());
        if fail_open {
            Self::emit_allowed(ctx, scope, throttled);
            return RuleOutcome::Passed;
        }
        RuleOutcome::Denied(Self::make_response(scope.config.deny_status, 1.0))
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
        key: &str,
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
                    (
                        "ferron.ratelimit.key",
                        LogAttributeValue::String(key.to_owned()),
                    ),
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
                        LogAttributeValue::I64(rate_as_i64(config.rate.get())),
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
    fn emit_backend_error(ctx: &mut HttpContext, scope: &RuleScope<'_>, error: &str) {
        let zone_id = scope.zone_id;
        let backend_label = scope.backend_label;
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
            attributes: scope.metric_attributes(),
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
    fn emit_allowed(ctx: &mut HttpContext, scope: &RuleScope<'_>, throttled: bool) {
        let zone_id = scope.zone_id;
        let backend_label = scope.backend_label;
        ctx.events.emit(Event::Metric(MetricEvent {
            name: "ferron.ratelimit.allowed",
            attributes: scope.metric_attributes(),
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
    fn emit_rejected_for_backend_error(ctx: &mut HttpContext, scope: &RuleScope<'_>) {
        let zone_id = scope.zone_id;
        let backend_label = scope.backend_label;
        ctx.events.emit(Event::Metric(MetricEvent {
            name: "ferron.ratelimit.rejected",
            attributes: scope.metric_attributes(),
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

/// Backends by zone, then by rule fingerprint, so a lookup borrows both keys.
type RuleBackends<V> = HashMap<RateLimitZoneId, HashMap<String, V>>;

fn find_rule_backend<'a, V>(
    backends: &'a RuleBackends<V>,
    zone_id: &RateLimitZoneId,
    fingerprint: &str,
) -> Option<&'a V> {
    backends.get(zone_id)?.get(fingerprint)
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

/// Whether a rule took a token for the request.
#[derive(Clone, Copy)]
enum TokenOutcome {
    /// A token was taken, after a throttle wait when `throttled`.
    Taken { throttled: bool },
    /// No token was available.
    Refused { retry_after_secs: f64 },
}

/// The rule being checked, with the per-request zone and backend it applies to.
struct RuleScope<'a> {
    zone_id: &'a RateLimitZoneId,
    config: &'a RateLimitConfig,
    backend_label: &'static str,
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
            TraceAttributeValue::I64(rate_as_i64(self.config.rate.get())),
        );
    }
}

/// One token request against a Redis bucket.
struct TokenRequest<'a> {
    lookup_key: &'a str,
    capacity: u64,
    refill_rate: f64,
    ttl_secs: u64,
}

impl TokenRequest<'_> {
    async fn send(&self, backend: &RedisBackend) -> Result<RateLimitDecision, RedisBackendError> {
        backend
            .try_consume(
                self.lookup_key,
                self.capacity,
                self.refill_rate,
                self.ttl_secs,
            )
            .await
    }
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
