use std::borrow::Cow;
use std::sync::Arc;

use ferron_core::pipeline::StageOutcome;
use ferron_http::HttpContext;
use ferron_http::access_log::{CustomAccessLogField, custom_access_log_fields};
use ferron_http::span::HttpContextSpanExt;
use ferron_http::trace_context::current_event_trace_context;
use ferron_observability::TraceAttributeValue;
use ferron_observability::{MetricAttributeValue, MetricEvent, MetricType, MetricValue};
use parking_lot::RwLock;

use crate::ProxyState;
use crate::config::ProxyConfig;
use crate::metrics::ProxyMetrics;
use crate::types::circuit::circuit_breaker_state_label;
use crate::types::error::ProxyError;
use crate::types::retry_budget::SharedRetryBudget;
use crate::types::upstream::ResolvedUpstream;
use crate::upstream::circuit::emit_circuit_metric;
use crate::upstream::flapping::emit_flapping_metric;
use crate::upstream::lb::p2c_ewma;
use crate::upstream::lb::{ConsistentHashRing, LoadBalancerAlgorithmInner};

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ReverseProxyStage {
    pub state: Arc<ProxyState>,
}

#[async_trait::async_trait(?Send)]
impl ferron_core::pipeline::Stage<HttpContext> for ReverseProxyStage {
    #[inline]
    fn name(&self) -> &'static str {
        "reverse_proxy"
    }

    #[inline]
    fn is_applicable(
        &self,
        config: Option<&ferron_core::config::ServerConfigurationBlock>,
    ) -> bool {
        config.is_some_and(|c| c.has_directive("proxy"))
    }

    #[inline]
    async fn run(
        &self,
        ctx: &mut HttpContext,
    ) -> Result<ferron_core::pipeline::StageOutcome, ferron_core::pipeline::PipelineError> {
        let entries = ctx.configuration.get_entries("proxy", false);
        if entries.is_empty() {
            return Ok(StageOutcome::Continue);
        }

        let config_key = config_key(ctx);

        // Here, the configuration wouldn't be cached, because of dynamic upstream resolution...
        let mut config = match crate::config::parse_proxy_config(ctx) {
            Ok(Some(cfg)) => cfg,
            Ok(None) => return Ok(StageOutcome::Continue),
            Err(e) => {
                log_config_error(ctx, &e);
                return Ok(StageOutcome::Continue);
            }
        };

        // Spawn health check task for this config if needed. The task reports
        // through the sink of the host that owns the upstream.
        self.state.ensure_health_check_task(
            &config_key,
            &config.upstreams,
            ctx.events.clone(),
            config.metrics_resolved_ip,
            config.ca_bundle.as_ref(),
        );

        let (algorithm, ring) = self.algorithm_for(&config_key, &config);

        // Capture HTTP method before execute_proxy() consumes ctx.req
        let captured_method = ctx
            .req
            .as_ref()
            .map(|r| crate::proxy::categorize_http_method(r.method()));
        let captured_idempotent = ctx.req.as_ref().map(|r| r.method().is_idempotent());

        let retry_budget = config.retry_budget.as_ref().map(|budget_config| {
            self.state
                .retry_budget_states
                .get_or_insert_with(&config_key, || {
                    SharedRetryBudget::new(
                        budget_config.max_tokens,
                        budget_config.refill_rate,
                        budget_config.max_retry_rate,
                    )
                })
        });

        let conn_manager = self.state.get_conn_manager();

        let shared = crate::proxy::ProxyShared {
            cm: &conn_manager,
            circuit_breaker_state: Arc::clone(&self.state.circuit_breaker_state),
            flapping_state: Arc::clone(&self.state.flapping_state),
            algorithm: &algorithm,
            ring: &ring,
            conn_state: Some(&self.state.conn_state),
            ewma_state: Some(&self.state.ewma_state),
            health_check_state: Some(&self.state.active_health_check_state),
            retry_budget: retry_budget.as_ref(),
        };
        let result = crate::proxy::execute_proxy(ctx, &mut config, &shared).await;

        let (response, mut metrics) = match result {
            Ok((resp, m)) => (resp, m),
            Err(e) => {
                report_proxy_error(ctx, &e);
                return Ok(StageOutcome::Stop);
            }
        };

        metrics.request_method = captured_method;
        metrics.method_idempotent = captured_idempotent;

        if let Some(ref budget) = retry_budget {
            metrics.retry_budget_tokens = Some(budget.available_tokens());
        }

        ctx.res = Some(response);

        self.report_metrics(ctx, &config, &algorithm, &metrics);

        if let Some(backend) = metrics.final_selected_backend.as_ref() {
            crate::metrics::inject_upstream_state_span_attributes(
                ctx,
                backend,
                &self.state.circuit_breaker_state,
                &self.state.flapping_state,
                &self.state.active_health_check_state,
                &self.state.conn_state,
                config.circuit_breaker.slow_start_duration,
            );
        }

        Ok(StageOutcome::Stop)
    }

    #[inline]
    async fn run_inverse(
        &self,
        _ctx: &mut HttpContext,
    ) -> Result<(), ferron_core::pipeline::PipelineError> {
        Ok(())
    }
}

/// Cache key for a request's proxy configuration.
fn config_key(ctx: &HttpContext) -> Vec<usize> {
    // Use the layer Arc pointer identities as a cache key.
    // When config is reloaded, new Arc pointers are created.
    ctx.configuration
        .layers
        .iter()
        .filter_map(|arc| {
            if arc.has_directive("proxy") {
                Some(Arc::as_ptr(arc) as usize)
            } else {
                None
            }
        })
        .collect()
}

type MetricAttributes = Vec<(&'static str, MetricAttributeValue)>;

/// The fixed parts of one metric: everything except attributes and value.
struct MetricSpec {
    name: &'static str,
    ty: MetricType,
    unit: &'static str,
    description: &'static str,
}

/// Emit one metric event with the current trace context.
fn emit_metric(
    ctx: &HttpContext,
    spec: MetricSpec,
    attributes: MetricAttributes,
    value: MetricValue,
) {
    ctx.events
        .emit(ferron_observability::Event::Metric(MetricEvent {
            name: spec.name,
            attributes,
            ty: spec.ty,
            value,
            unit: Some(spec.unit),
            description: Some(spec.description),
            trace_context: current_event_trace_context(ctx),
        }));
}

/// Histogram metric type with the given bucket boundaries.
const fn histogram(buckets: &'static [f64]) -> MetricType {
    MetricType::Histogram(Some(Cow::Borrowed(buckets)))
}

/// Log a proxy configuration parse error.
fn log_config_error(ctx: &HttpContext, e: &impl std::fmt::Display) {
    ctx.events.emit(ferron_observability::Event::Log(
        ferron_observability::LogEvent {
            target: "ferron-proxy",
            level: ferron_observability::LogLevel::Error,
            message: format!("Proxy config error: {e}"),
            summary: "Reverse proxy config error".into(),
            attributes: vec![(
                "error.message",
                ferron_observability::LogAttributeValue::String(e.to_string()),
            )],
            trace_context: current_event_trace_context(ctx),
        },
    ));
}

/// Log a proxy failure, emit the failure metric and set the built-in error response.
fn report_proxy_error(ctx: &mut HttpContext, e: &ProxyError) {
    ctx.events.emit(ferron_observability::Event::Log(
        ferron_observability::LogEvent {
            target: "ferron-proxy",
            level: ferron_observability::LogLevel::Error,
            message: format!("Proxy error: {e}"),
            summary: e.summary().into(),
            attributes: vec![
                (
                    "error.type",
                    ferron_observability::LogAttributeValue::String(e.error_type().to_string()),
                ),
                (
                    "error.message",
                    ferron_observability::LogAttributeValue::String(e.to_string()),
                ),
            ],
            trace_context: current_event_trace_context(ctx),
        },
    ));
    let status_code = e.http_status_hint().map_or(502, |sh| sh.as_u16());
    crate::metrics::emit_proxy_failure_metric(
        ctx,
        status_code,
        e.error_type(),
        current_event_trace_context(ctx),
    );
    ctx.res = Some(ferron_http::HttpResponse::BuiltinError(status_code, None));
    ctx.get_span_attributes().insert(
        "http.response.status_code",
        TraceAttributeValue::I64(i64::from(status_code)),
    );
    ctx.get_span_attributes().insert(
        "error.type",
        TraceAttributeValue::String(e.error_type().to_string()),
    );
}

/// URL and optional Unix socket path attributes for a backend.
fn backend_attributes(backend: &ResolvedUpstream) -> MetricAttributes {
    let mut attrs = Vec::with_capacity(4);
    attrs.push((
        "ferron.proxy.backend_url",
        MetricAttributeValue::String(backend.proxy_to.clone()),
    ));
    if let Some(ref unix_path) = backend.proxy_unix {
        attrs.push((
            "ferron.proxy.backend_unix_path",
            MetricAttributeValue::String(unix_path.clone()),
        ));
    }
    attrs
}

/// Emit one "selected" counter per backend tried for this request.
fn emit_selected_backend_metrics(ctx: &HttpContext, metrics: &ProxyMetrics, resolved_ip: bool) {
    for backend in &metrics.selected_backends {
        let mut attrs = backend_attributes(backend);
        attrs.extend(crate::metrics::resolved_ip_attrs(resolved_ip, backend));
        emit_metric(
            ctx,
            MetricSpec {
                name: "ferron.proxy.backends.selected",
                ty: MetricType::Counter,
                unit: crate::metrics::UNIT_BACKEND,
                description: "Number of times a backend server was selected.",
            },
            attrs,
            MetricValue::U64(1),
        );
    }
}

/// Attributes describing the finally selected backend, or none if no backend was selected.
fn upstream_attributes(metrics: &ProxyMetrics, resolved_ip: bool) -> MetricAttributes {
    metrics
        .final_selected_backend
        .as_ref()
        .map_or_else(Vec::new, |backend| {
            let mut attrs = backend_attributes(backend);
            attrs.extend(crate::metrics::resolved_ip_attrs(resolved_ip, backend));
            attrs
        })
}

/// Emit circuit breaker state gauges (and unhealthy events for open circuits).
fn emit_circuit_state_metrics(ctx: &HttpContext, metrics: &ProxyMetrics, resolved_ip: bool) {
    let mut circuit_state_metrics = metrics.circuit_breaker_metrics.clone();
    if !resolved_ip {
        let mut csm_duptrack: rustc_hash::FxHashSet<(String, Option<String>)> =
            rustc_hash::FxHashSet::default();
        // closed > half-open > open > unspecified
        circuit_state_metrics.sort_unstable_by_key(|(_, s)| {
            // Reverse, so it's descending, not ascending
            std::cmp::Reverse(s.and_then(|s| match s.0 {
                crate::types::circuit::CIRCUIT_BREAKER_STATUS_CLOSED => Some(2),
                crate::types::circuit::CIRCUIT_BREAKER_STATUS_OPEN => Some(0),
                crate::types::circuit::CIRCUIT_BREAKER_STATUS_HALFOPEN => Some(1),
                _ => None,
            }))
        });
        circuit_state_metrics
            .retain(|(u, _)| csm_duptrack.insert((u.proxy_to.clone(), u.proxy_unix.clone())));
    }
    for (backend, state) in circuit_state_metrics
        .into_iter()
        .filter_map(|(u, s)| s.map(|s| (u, s.0)))
    {
        emit_circuit_metric(
            &ctx.events,
            &backend,
            "ferron.proxy.circuit.state",
            ferron_observability::MetricType::Gauge,
            ferron_observability::MetricValue::U64(u64::from(state)),
            current_event_trace_context(ctx),
            resolved_ip,
        );
        if state == crate::types::circuit::CIRCUIT_BREAKER_STATUS_OPEN {
            // The metrics above are logged only when circuit breaker state changes.
            // Code below executes when the circuit breaker is opened.
            // Therefore, emit a backend unhealthy event here.
            crate::metrics::emit_backend_unhealthy(
                &ctx.events,
                &backend,
                "circuit_breaker",
                current_event_trace_context(ctx),
                resolved_ip,
            );
        }
    }
}

/// Emit circuit breaker flapping gauges.
fn emit_flapping_state_metrics(ctx: &HttpContext, metrics: &ProxyMetrics, resolved_ip: bool) {
    let mut flapping_state_metrics = metrics.circuit_breaker_metrics.clone();
    if !resolved_ip {
        let mut fsm_duptrack: rustc_hash::FxHashSet<(String, Option<String>)> =
            rustc_hash::FxHashSet::default();
        // Some(true) > Some(false) > None
        // Also, Reverse, so it's descending, not ascending
        flapping_state_metrics
            .sort_unstable_by_key(|(_, s)| std::cmp::Reverse(s.and_then(|s| s.1)));
        flapping_state_metrics
            .retain(|(u, _)| fsm_duptrack.insert((u.proxy_to.clone(), u.proxy_unix.clone())));
    }
    for (backend, flapping) in flapping_state_metrics
        .into_iter()
        .filter_map(|(u, s)| s.and_then(|s| s.1).map(|s| (u, s)))
    {
        emit_flapping_metric(
            &ctx.events,
            &backend,
            u64::from(flapping),
            current_event_trace_context(ctx),
            resolved_ip,
        );
    }
}

/// Emit the request counter and the per-request backend, handshake and pool-wait counters.
fn emit_request_metrics(
    ctx: &HttpContext,
    metrics: &ProxyMetrics,
    upstream_attrs: &MetricAttributes,
) {
    // Emit request counter with connection reuse flag and status code
    let mut request_attrs = Vec::with_capacity(4);
    request_attrs.extend(upstream_attrs.iter().cloned());
    request_attrs.push((
        "ferron.proxy.connection_reused",
        MetricAttributeValue::Bool(metrics.connection_reused),
    ));
    if let Some(status) = metrics.status_code {
        request_attrs.push((
            "http.response.status_code",
            MetricAttributeValue::I64(i64::from(status)),
        ));
    }
    emit_metric(
        ctx,
        MetricSpec {
            name: "ferron.proxy.requests",
            ty: MetricType::Counter,
            unit: "{request}",
            description: "Number of reverse proxy requests.",
        },
        request_attrs,
        MetricValue::U64(1),
    );

    let selected_backends_len = metrics.selected_backends.len();
    if selected_backends_len > 0 {
        emit_metric(
            ctx,
            MetricSpec {
                name: "ferron.proxy.backends.selected_per_request",
                ty: MetricType::Counter,
                unit: crate::metrics::UNIT_BACKEND,
                description: "Number of backends selected for a request (including retries).",
            },
            upstream_attrs.clone(),
            MetricValue::U64(selected_backends_len as u64),
        );
    }

    if metrics.tls_handshake_failures > 0 {
        emit_metric(
            ctx,
            MetricSpec {
                name: "ferron.proxy.tls_handshake_failures",
                ty: MetricType::Counter,
                unit: "{handshake}",
                description: "TLS handshake failures with upstream backends.",
            },
            upstream_attrs.clone(),
            MetricValue::U64(metrics.tls_handshake_failures),
        );
    }

    if metrics.pool_waits > 0 {
        emit_metric(
            ctx,
            MetricSpec {
                name: "ferron.proxy.pool.waits",
                ty: MetricType::Counter,
                unit: "{wait}",
                description: "Times the connection pool was exhausted and a request had to wait.",
            },
            upstream_attrs.clone(),
            MetricValue::U64(metrics.pool_waits),
        );
    }
}

/// Emit the pool-wait, upstream and TLS handshake duration histograms.
fn emit_timing_metrics(
    ctx: &HttpContext,
    metrics: &ProxyMetrics,
    upstream_attrs: &MetricAttributes,
) {
    let timings = [
        (
            metrics.pool_wait_time_secs,
            "ferron.proxy.pool.wait_time",
            crate::metrics::PROXY_POOL_BUCKETS,
            "Duration spent waiting for a pooled connection.",
        ),
        (
            metrics.upstream_time_secs,
            "ferron.proxy.upstream.duration",
            crate::metrics::PROXY_POOL_BUCKETS,
            "Duration of upstream request-response.",
        ),
        (
            metrics.tls_handshake_time_secs,
            "ferron.proxy.tls.handshake_time",
            crate::metrics::PROXY_TLS_BUCKETS,
            "TLS handshake duration for upstream connection.",
        ),
    ];
    for (secs, name, buckets, description) in timings {
        if secs > 0.0 {
            emit_metric(
                ctx,
                MetricSpec {
                    name,
                    ty: histogram(buckets),
                    unit: "s",
                    description,
                },
                upstream_attrs.clone(),
                MetricValue::F64(secs),
            );
        }
    }
}

/// Emit one "excluded" counter per backend skipped during selection, by reason.
fn emit_excluded_backend_metrics(ctx: &HttpContext, metrics: &ProxyMetrics, resolved_ip: bool) {
    for (backends, reason) in [
        (&metrics.excluded_circuit_open, "circuit_open"),
        (&metrics.excluded_already_tried, "already_tried"),
        (&metrics.excluded_overloaded, "overloaded"),
    ] {
        for backend in backends {
            crate::metrics::emit_backend_excluded(
                &ctx.events,
                backend,
                reason,
                current_event_trace_context(ctx),
                resolved_ip,
            );
        }
    }
}

/// Upstream attributes plus the request method and its idempotency, when known.
fn retry_attributes(metrics: &ProxyMetrics, upstream_attrs: &MetricAttributes) -> MetricAttributes {
    let mut attrs = upstream_attrs.clone();
    if let Some(method) = metrics.request_method {
        attrs.push((
            "http.request.method",
            MetricAttributeValue::StaticStr(method),
        ));
    }
    if let Some(idempotent) = metrics.method_idempotent {
        attrs.push((
            "ferron.proxy.method_idempotent",
            MetricAttributeValue::Bool(idempotent),
        ));
    }
    attrs
}

/// Emit retry counters and retry budget metrics.
fn emit_retry_metrics(
    ctx: &HttpContext,
    metrics: &ProxyMetrics,
    upstream_attrs: &MetricAttributes,
) {
    if metrics.retry_count > 0 {
        let mut retry_attrs = retry_attributes(metrics, upstream_attrs);
        emit_metric(
            ctx,
            MetricSpec {
                name: "ferron.proxy.retry.count",
                ty: MetricType::Counter,
                unit: "{attempt}",
                description: "Number of retry attempts during backend selection.",
            },
            retry_attrs.clone(),
            MetricValue::U64(metrics.retry_count),
        );
        retry_attrs.push(("ferron.proxy.retry.final", MetricAttributeValue::Bool(true)));
        emit_metric(
            ctx,
            MetricSpec {
                name: "ferron.proxy.retry.final",
                ty: MetricType::Gauge,
                unit: "{request}",
                description: "Indicates the request succeeded after a retry (1) or required no retries (0).",
            },
            retry_attrs,
            MetricValue::U64(1),
        );
    }

    if metrics.same_upstream_retry_count > 0 {
        emit_metric(
            ctx,
            MetricSpec {
                name: "ferron.proxy.same_upstream_retry.count",
                ty: MetricType::Counter,
                unit: "{attempt}",
                description: "Number of same-upstream retry attempts for a request.",
            },
            retry_attributes(metrics, upstream_attrs),
            MetricValue::U64(metrics.same_upstream_retry_count),
        );
    }

    if metrics.retry_budget_exhausted {
        emit_metric(
            ctx,
            MetricSpec {
                name: "ferron.proxy.retry.budget_exhausted",
                ty: MetricType::Counter,
                unit: "{request}",
                description: "Number of requests where retry was refused due to retry budget exhaustion.",
            },
            upstream_attrs.clone(),
            MetricValue::U64(1),
        );
    }
    if let Some(tokens) = metrics.retry_budget_tokens {
        emit_metric(
            ctx,
            MetricSpec {
                name: "ferron.proxy.retry.budget_tokens_available",
                ty: MetricType::Gauge,
                unit: "{token}",
                description: "Current available retry budget tokens.",
            },
            upstream_attrs.clone(),
            MetricValue::F64(tokens),
        );
    }
}

/// Emit pool hit/miss, truncated-response, connect latency and TTFB metrics.
fn emit_pool_metrics(ctx: &HttpContext, metrics: &ProxyMetrics, upstream_attrs: &MetricAttributes) {
    let counters = [
        (
            metrics.pool_hit,
            "ferron.proxy.pool.hit",
            "{request}",
            "A pooled connection was available immediately.",
        ),
        (
            metrics.pool_miss,
            "ferron.proxy.pool.miss",
            "{request}",
            "No pooled connection was available; a new connection was established.",
        ),
        (
            metrics.upstream_response_truncated,
            "ferron.proxy.upstream.response_truncated",
            crate::metrics::UNIT_RESPONSE,
            "Upstream responses that ended before the declared Content-Length.",
        ),
    ];
    for (happened, name, unit, description) in counters {
        if happened {
            emit_metric(
                ctx,
                MetricSpec {
                    name,
                    ty: MetricType::Counter,
                    unit,
                    description,
                },
                upstream_attrs.clone(),
                MetricValue::U64(1),
            );
        }
    }

    let latencies = [
        (
            metrics.connect_time_secs,
            "ferron.proxy.connect.latency",
            "Duration of TCP/TLS connection establishment to the upstream.",
        ),
        (
            metrics.ttfb_secs,
            "ferron.proxy.ttfb",
            "Time from request send to first byte of response headers received.",
        ),
    ];
    for (secs, name, description) in latencies {
        if secs > 0.0 {
            emit_metric(
                ctx,
                MetricSpec {
                    name,
                    ty: histogram(crate::metrics::PROXY_POOL_BUCKETS),
                    unit: "s",
                    description,
                },
                upstream_attrs.clone(),
                MetricValue::F64(secs),
            );
        }
    }
}

/// Record per-request proxy span attributes.
fn record_span_attributes(ctx: &mut HttpContext, metrics: &ProxyMetrics) {
    let sa = ctx.get_span_attributes();
    if let Some(status) = metrics.status_code {
        sa.insert(
            "http.response.status_code",
            TraceAttributeValue::I64(i64::from(status)),
        );
    }
    sa.insert(
        "ferron.proxy.connection_reused",
        TraceAttributeValue::Bool(metrics.connection_reused),
    );
    sa.insert(
        "ferron.proxy.retry_count",
        TraceAttributeValue::I64(i64::try_from(metrics.retry_count).unwrap_or(i64::MAX)),
    );
    sa.insert(
        "ferron.proxy.same_upstream_retry_count",
        TraceAttributeValue::I64(
            i64::try_from(metrics.same_upstream_retry_count).unwrap_or(i64::MAX),
        ),
    );
    if metrics.retry_budget_exhausted {
        sa.insert(
            "ferron.proxy.retry_budget_exhausted",
            TraceAttributeValue::Bool(true),
        );
    }
    if let Some(backend) = metrics.final_selected_backend.as_ref() {
        sa.insert(
            "ferron.proxy.backend_url",
            TraceAttributeValue::String(backend.proxy_to.clone()),
        );
        if let Some(ref unix_path) = backend.proxy_unix {
            sa.insert(
                "ferron.proxy.backend_unix_path",
                TraceAttributeValue::String(unix_path.clone()),
            );
        }
    }
}

impl ReverseProxyStage {
    /// Record access log fields, emit all per-request metrics and set span attributes.
    fn report_metrics(
        &self,
        ctx: &mut HttpContext,
        config: &ProxyConfig,
        algorithm: &LoadBalancerAlgorithmInner,
        metrics: &ProxyMetrics,
    ) {
        self.record_access_log_fields(ctx, metrics);
        emit_selected_backend_metrics(ctx, metrics, config.metrics_resolved_ip);

        let upstream_attrs = upstream_attributes(metrics, config.metrics_resolved_ip);

        // Emit per-request circuit breaker state gauges
        if config.circuit_breaker.enabled {
            emit_circuit_state_metrics(ctx, metrics, config.metrics_resolved_ip);
            if config.circuit_breaker.flapping_transitions != 0 {
                // If flapping transitions are set to 0, flapping detection would be disabled...
                emit_flapping_state_metrics(ctx, metrics, config.metrics_resolved_ip);
            }
        }

        emit_request_metrics(ctx, metrics, &upstream_attrs);
        emit_timing_metrics(ctx, metrics, &upstream_attrs);
        emit_excluded_backend_metrics(ctx, metrics, config.metrics_resolved_ip);
        emit_retry_metrics(ctx, metrics, &upstream_attrs);
        emit_pool_metrics(ctx, metrics, &upstream_attrs);
        self.emit_selected_backend_lb_metrics(ctx, metrics, algorithm, &upstream_attrs);
        record_span_attributes(ctx, metrics);
    }

    /// Look up (or create) the cached load balancer algorithm and hash ring for a config.
    fn algorithm_for(
        &self,
        config_key: &[usize],
        config: &ProxyConfig,
    ) -> (
        Arc<LoadBalancerAlgorithmInner>,
        Arc<RwLock<ConsistentHashRing>>,
    ) {
        self.state.algorithms.load().get(config_key).map_or_else(
            || {
                self.state
                    .algorithms
                    .load()
                    .entry(config_key.to_vec())
                    .or_insert_with(|| {
                        (
                            Arc::new(config.algorithm.clone().into()),
                            // Blank upstream list for now
                            Arc::new(RwLock::new(ConsistentHashRing::new(&[]))),
                        )
                    })
                    .clone()
            },
            |algo| algo.clone(),
        )
    }

    /// Add the selected backend's details to the custom access log fields.
    fn record_access_log_fields(&self, ctx: &mut HttpContext, metrics: &ProxyMetrics) {
        let Some(backend) = metrics.final_selected_backend.as_ref() else {
            return;
        };
        let log_fields = custom_access_log_fields(ctx);
        log_fields.insert(
            "ferron.proxy.backend_url".into(),
            CustomAccessLogField::String(backend.proxy_to.clone()),
        );
        if let Some(ref resolved_ip) = backend.connect_to {
            log_fields.insert(
                "ferron.proxy.backend_resolved_ip".into(),
                CustomAccessLogField::String(resolved_ip.to_string()),
            );
        }
        log_fields.insert(
            "ferron.proxy.dns_status".into(),
            CustomAccessLogField::String(backend.dns_status.as_label().to_string()),
        );
        if let Some(ref unix_path) = backend.proxy_unix {
            log_fields.insert(
                "ferron.proxy.backend_unix_path".into(),
                CustomAccessLogField::String(unix_path.clone()),
            );
        }
        log_fields.insert(
            "ferron.proxy.connection_reused".into(),
            CustomAccessLogField::Bool(metrics.connection_reused),
        );
        log_fields.insert(
            "ferron.proxy.retry_count".into(),
            CustomAccessLogField::U64(metrics.retry_count),
        );
        log_fields.insert(
            "ferron.proxy.same_upstream_retry_count".into(),
            CustomAccessLogField::U64(metrics.same_upstream_retry_count),
        );
        log_fields.insert(
            "ferron.proxy.retry_budget_exhausted".into(),
            CustomAccessLogField::Bool(metrics.retry_budget_exhausted),
        );
        // Inject circuit breaker state for the selected backend
        if let Some(cb_state) = self.state.circuit_breaker_state.get(backend) {
            let status = cb_state.status.load(std::sync::atomic::Ordering::Relaxed);
            log_fields.insert(
                "ferron.proxy.circuit_breaker_state".into(),
                CustomAccessLogField::String(circuit_breaker_state_label(status).to_string()),
            );
        }
    }

    /// Emit active-connection and P2C+EWMA diagnostics for the selected backend.
    fn emit_selected_backend_lb_metrics(
        &self,
        ctx: &HttpContext,
        metrics: &ProxyMetrics,
        algorithm: &LoadBalancerAlgorithmInner,
        upstream_attrs: &MetricAttributes,
    ) {
        let Some(backend) = metrics.final_selected_backend.as_ref() else {
            return;
        };
        let active_conns = self
            .state
            .conn_state
            .get(backend)
            .map_or(0, |e| Arc::strong_count(e.value()) - 1);
        emit_metric(
            ctx,
            MetricSpec {
                name: "ferron.proxy.lb.active_connections",
                ty: MetricType::Gauge,
                unit: "{connection}",
                description: "Active tracked connections for the selected backend.",
            },
            upstream_attrs.clone(),
            MetricValue::U64(active_conns as u64),
        );

        // Emit P2C+EWMA adaptive load balancing diagnostics for the selected backend
        if let LoadBalancerAlgorithmInner::P2cEwma(params) = algorithm {
            // Backend EWMA latency gauge
            let ewma_latency = p2c_ewma::get_decayed_ewma(&self.state.ewma_state, backend, params);
            emit_metric(
                ctx,
                MetricSpec {
                    name: "ferron.proxy.lb.ewma_latency",
                    ty: MetricType::Gauge,
                    unit: "s",
                    description: "Current EWMA response latency for the selected backend.",
                },
                upstream_attrs.clone(),
                MetricValue::F64(ewma_latency),
            );

            // Backend warm-up state gauge
            let warming_up = p2c_ewma::is_warming_up(&self.state.ewma_state, backend);
            emit_metric(
                ctx,
                MetricSpec {
                    name: "ferron.proxy.lb.warmup_state",
                    ty: MetricType::Gauge,
                    unit: crate::metrics::UNIT_STATE,
                    description: "Whether the selected backend is still in EWMA warm-up phase (1 = warming up, 0 = settled).",
                },
                upstream_attrs.clone(),
                MetricValue::U64(u64::from(warming_up)),
            );
        }

        if let Some(&selected_score) = metrics.candidate_scores.first() {
            emit_metric(
                ctx,
                MetricSpec {
                    name: "ferron.proxy.lb.score",
                    ty: MetricType::Gauge,
                    unit: "{score}",
                    description: "Combined load-balancer selection score for the selected backend. Lower is more preferred.",
                },
                upstream_attrs.clone(),
                MetricValue::F64(selected_score),
            );
        }
    }
}
