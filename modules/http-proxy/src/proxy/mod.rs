//! Core proxy logic: request transformation, TLS, connection establishment, and forwarding.

mod affinity;
mod connect;
mod ext_connect;
mod pool;
mod request;
mod response;
mod tls;

use std::sync::Arc;

use ferron_http::{HttpContext, HttpResponse};
use ferron_observability::{Event, LogAttributeValue, LogEvent, LogLevel};
use http::StatusCode;
use parking_lot::RwLock;

use crate::config::ProxyConfig;
use crate::connections::ConnectionManager;
use crate::proxy::affinity::extract_affinity_key;
use crate::types::circuit::CircuitBreakerStateMap;
use crate::types::error::ProxyError;
use crate::types::flapping::FlappingStateMap;
use crate::types::health::HealthCheckStateMap;
use crate::types::retry_budget::SharedRetryBudget;
use crate::types::upstream::ResolvedUpstream;
use crate::types::ConnectionsTrackState;
use crate::upstream::circuit::{CircuitBreaker, CircuitBreakerHalfOpenTimeoutGuard};
use crate::upstream::lb::{ConsistentHashRing, EwmaStateMap, LoadBalancerAlgorithmInner};
use crate::upstream::{
    record_backend_response, record_backend_transport_failure, BackendSet, SelectionOutcome,
};
use crate::ProxyMetrics;

use self::affinity::maybe_set_affinity_cookie;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use self::tls::cached_tls_config;
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use self::tls::clear_tls_client_config_cache;

const LOG_TARGET: &str = "ferron-http-proxy";

/// Sleep for the configured retry interval plus up to 25% jitter.
///
/// Uses the primary `zincio` runtime (see CONTRIBUTING.md runtime note).
/// Zero interval disables waiting.
#[inline]
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn sleep_retry_interval(interval: std::time::Duration) {
    if interval.is_zero() {
        return;
    }
    let base_ms = u64::try_from(interval.as_millis()).unwrap_or(u64::MAX);
    let jitter_ms = if base_ms > 0 {
        rand::random_range(0..=base_ms / 4)
    } else {
        0
    };
    zincio::time::sleep(interval + std::time::Duration::from_millis(jitter_ms)).await;
}

/// Categorize an HTTP method into a bounded set for metric labels.
///
/// Standard methods are kept as-is; unknown methods are collapsed into `_other`
/// to prevent high-cardinality label explosion from custom/fuzzed HTTP methods.
#[inline]
#[must_use]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const fn categorize_http_method(method: &http::Method) -> &'static str {
    match *method {
        http::Method::GET => "GET",
        http::Method::HEAD => "HEAD",
        http::Method::POST => "POST",
        http::Method::PUT => "PUT",
        http::Method::DELETE => "DELETE",
        http::Method::CONNECT => "CONNECT",
        http::Method::OPTIONS => "OPTIONS",
        http::Method::TRACE => "TRACE",
        http::Method::PATCH => "PATCH",
        _ => "_other",
    }
}

/// Shared proxy state one request reads and updates.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ProxyShared<'a> {
    /// Connection pool manager.
    pub cm: &'a ConnectionManager,
    /// Circuit breaker state per upstream.
    pub circuit_breaker_state: CircuitBreakerStateMap,
    /// Flapping detection state per upstream.
    pub flapping_state: FlappingStateMap,
    /// Load balancing algorithm state for this configuration.
    pub algorithm: &'a LoadBalancerAlgorithmInner,
    /// Consistent hash ring for affinity.
    pub ring: &'a RwLock<ConsistentHashRing>,
    /// Connection tracking state, for connection-aware algorithms.
    pub conn_state: Option<&'a ConnectionsTrackState>,
    /// EWMA latency state, for P2C+EWMA.
    pub ewma_state: Option<&'a EwmaStateMap>,
    /// Active health check state.
    pub health_check_state: Option<&'a HealthCheckStateMap>,
    /// Retry budget, if configured.
    pub retry_budget: Option<&'a SharedRetryBudget>,
}

/// Values every backend attempt of one request needs.
struct RequestScope<'a> {
    config: &'a ProxyConfig,
    shared: &'a ProxyShared<'a>,
    /// Whether the client already sent the affinity cookie.
    cookie_set: bool,
    affinity_key: Option<&'a [u8]>,
    upstream_count: usize,
}

/// How one backend's attempts ended.
enum BackendOutcome {
    /// A response for the client is ready.
    Respond(HttpResponse),
    /// The backend failed; try another one.
    Failover,
}

/// Emits an error log with no attributes.
fn emit_error(ctx: &HttpContext, message: &'static str) {
    ctx.events.emit(Event::Log(LogEvent {
        level: LogLevel::Error,
        message: message.to_string(),
        summary: message.into(),
        target: LOG_TARGET,
        attributes: Vec::new(),
        trace_context: ferron_http::trace_context::current_event_trace_context(ctx),
    }));
}

/// Emits a warning about a failed attempt on `upstream`.
fn emit_attempt_warning(
    ctx: &HttpContext,
    upstream: &ResolvedUpstream,
    error: &ProxyError,
    message: String,
    summary: &'static str,
) {
    ctx.events.emit(Event::Log(LogEvent {
        level: LogLevel::Warn,
        message,
        summary: summary.into(),
        target: LOG_TARGET,
        attributes: vec![
            (
                "upstream.address",
                LogAttributeValue::String(upstream.proxy_to.clone()),
            ),
            (
                "error.message",
                LogAttributeValue::String(error.to_string()),
            ),
        ],
        trace_context: ferron_http::trace_context::current_event_trace_context(ctx),
    }));
}

/// Takes a retry token from the budget, if one is configured.
///
/// Returns the 503 response (with `Retry-After`) to send when the budget is
/// exhausted, or `None` when the retry may go ahead.
fn take_retry_token(
    scope: &RequestScope<'_>,
    ctx: &HttpContext,
    upstream: &ResolvedUpstream,
    error: &ProxyError,
    metrics: &mut ProxyMetrics,
) -> Option<HttpResponse> {
    let budget = scope.shared.retry_budget?;
    if budget.try_consume_retry_token() {
        budget.record_retry();
        return None;
    }
    metrics.retry_budget_exhausted = true;
    emit_attempt_warning(
        ctx,
        upstream,
        error,
        format!(
            "Reverse proxy: retry budget exhausted — upstream: {url}: {error}",
            url = upstream.proxy_to,
        ),
        "Reverse proxy: retry budget exhausted",
    );
    let retry_after_secs = budget.time_until_available(1);
    let retry_after_value =
        ferron_core::cast::f64_to_u64_saturating(retry_after_secs.ceil().clamp(1.0, 3600.0));
    let mut headers = http::HeaderMap::new();
    headers.insert(
        http::header::RETRY_AFTER,
        http::HeaderValue::from(retry_after_value),
    );
    Some(HttpResponse::BuiltinError(503, Some(headers)))
}

/// Records a successful backend response and finishes the client response.
fn finish_success(
    scope: &RequestScope<'_>,
    ctx: &HttpContext,
    backend_set: &mut BackendSet<'_>,
    upstream: &Arc<ResolvedUpstream>,
    metrics: &ProxyMetrics,
    resp: HttpResponse,
) -> HttpResponse {
    let config = scope.config;
    if let Some(status) = metrics.status_code {
        let changed = record_backend_response(
            Some(&scope.shared.circuit_breaker_state),
            Some(&scope.shared.flapping_state),
            &config.circuit_breaker,
            upstream,
            status,
            Some(metrics.upstream_time_secs),
            &ctx.events,
            ferron_http::trace_context::current_event_trace_context(ctx),
            config.metrics_resolved_ip,
        );
        if changed {
            backend_set.mark_circuit_state_changed(upstream.clone());
        }
    }

    if metrics.upstream_time_secs > 0.0 {
        if let (LoadBalancerAlgorithmInner::P2cEwma(ewma_params), Some(ewma_state)) =
            (scope.shared.algorithm, scope.shared.ewma_state)
        {
            crate::upstream::lb::p2c_ewma::update_ewma(
                ewma_state,
                upstream,
                metrics.upstream_time_secs,
                ewma_params,
            );
        }
    }

    let resp = if scope.cookie_set {
        resp
    } else {
        maybe_set_affinity_cookie(
            resp,
            config.affinity.as_ref(),
            scope
                .affinity_key
                .map(|k| String::from_utf8_lossy(k).to_string()),
        )
    };

    if let Some(budget) = scope.shared.retry_budget {
        budget.record_request();
    }
    resp
}

/// Logs a final backend failure and builds the error response for it.
fn failure_response(
    ctx: &HttpContext,
    upstream: &ResolvedUpstream,
    e: &ProxyError,
) -> HttpResponse {
    let status = e.http_status_hint().unwrap_or(StatusCode::BAD_GATEWAY);
    let reason = match status {
        StatusCode::SERVICE_UNAVAILABLE => "Service unavailable",
        StatusCode::GATEWAY_TIMEOUT => "Gateway timeout",
        _ => "Bad gateway",
    };
    let attrs = vec![
        (
            "upstream.address",
            LogAttributeValue::String(upstream.proxy_to.clone()),
        ),
        (
            "http.response.status_code",
            LogAttributeValue::I64(i64::from(status.as_u16())),
        ),
        (
            "error.type",
            LogAttributeValue::String(e.error_type().to_string()),
        ),
        ("error.message", LogAttributeValue::String(e.to_string())),
    ];
    ctx.events.emit(Event::Log(LogEvent {
        level: LogLevel::Error,
        message: format!(
            "Reverse proxy: {reason} — upstream: {url}: {err}",
            url = upstream.proxy_to,
            err = e
        ),
        summary: e.summary().into(),
        target: LOG_TARGET,
        attributes: attrs,
        trace_context: ferron_http::trace_context::current_event_trace_context(ctx),
    }));
    HttpResponse::BuiltinError(status.as_u16(), None)
}

/// Handles a failed attempt: records it, then decides between a same-upstream
/// retry (`None`), a failover, or a final response.
#[expect(
    clippy::too_many_arguments,
    reason = "the attempt's state is split between borrowed request scope, backend set, metrics and loop counters; bundling them would only move the list"
)]
fn handle_attempt_failure(
    scope: &RequestScope<'_>,
    ctx: &HttpContext,
    backend_set: &mut BackendSet<'_>,
    upstream: &Arc<ResolvedUpstream>,
    e: &ProxyError,
    metrics: &mut ProxyMetrics,
    reused_before: bool,
    same_upstream_attempt: &mut u32,
) -> Option<BackendOutcome> {
    let config = scope.config;
    // Stale pooled connections (e.g. Apache graceful reload or
    // Compose recreate closing idle keepalives) fail once with
    // SendRequestError and succeed on a fresh connection. Don't
    // count that first reused failure toward the breaker when a
    // same-upstream retry will be attempted; it is forgiven if
    // the retry succeeds. Subsequent failures are recorded.
    let reused_this_attempt = metrics.connection_reused && !reused_before;
    let can_retry_same =
        *same_upstream_attempt < config.max_retries_per_upstream && ctx.req.is_some();
    let is_stale_reuse =
        reused_this_attempt && can_retry_same && matches!(e, ProxyError::SendRequestError(_));
    if !is_stale_reuse {
        let changed = record_backend_transport_failure(
            Some(&scope.shared.circuit_breaker_state),
            Some(&scope.shared.flapping_state),
            &config.circuit_breaker,
            upstream,
            &ctx.events,
            ferron_http::trace_context::current_event_trace_context(ctx),
            config.metrics_resolved_ip,
        );
        if changed {
            backend_set.mark_circuit_state_changed(upstream.clone());
        }
    }

    // First, try to retry the same upstream on intermittent failures.
    // Only idempotent/replayable requests (ctx.req still present after
    // body recycle in send_via_wrapper) are retried.
    if can_retry_same {
        if let Some(response) = take_retry_token(scope, ctx, upstream, e, metrics) {
            return Some(BackendOutcome::Respond(response));
        }
        *same_upstream_attempt += 1;
        metrics.same_upstream_retry_count += 1;
        metrics.retry_count += 1;
        emit_attempt_warning(
            ctx,
            upstream,
            e,
            format!(
                "Reverse proxy: backend failed, retrying same upstream ({}/{}) — upstream: {url}: {err}",
                same_upstream_attempt,
                config.max_retries_per_upstream,
                url = upstream.proxy_to,
                err = e
            ),
            "Reverse proxy: retrying same upstream",
        );
        return None;
    }

    // Same-upstream retries exhausted, try another backend if enabled.
    // Only charge the retry budget when a failover can actually
    // be attempted. Otherwise the failure turns into a 502
    // without consuming budget or emitting budget metrics.
    let can_failover = config.retry_connection
        && backend_set.available_count() > 0
        && metrics.selected_backends.len() < scope.upstream_count
        && ctx.req.is_some();
    if can_failover {
        if let Some(response) = take_retry_token(scope, ctx, upstream, e, metrics) {
            return Some(BackendOutcome::Respond(response));
        }
        metrics.retry_count += 1;
        emit_attempt_warning(
            ctx,
            upstream,
            e,
            format!(
                "Reverse proxy: backend failed, retrying with another — upstream: {url}: {err}",
                url = upstream.proxy_to,
                err = e
            ),
            "Reverse proxy: retrying with another backend",
        );
        return Some(BackendOutcome::Failover);
    }

    // No retry or no more backends...
    Some(BackendOutcome::Respond(failure_response(ctx, upstream, e)))
}

/// Sends the request to one selected backend, retrying it while allowed.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn proxy_to_backend(
    scope: &RequestScope<'_>,
    ctx: &mut HttpContext,
    backend_set: &mut BackendSet<'_>,
    selected: SelectionOutcome,
    metrics: &mut ProxyMetrics,
) -> Result<BackendOutcome, ProxyError> {
    let config = scope.config;
    let shared = scope.shared;
    let mut circuit_timeout_guard = CircuitBreakerHalfOpenTimeoutGuard::new(
        Some(&shared.circuit_breaker_state),
        &selected.upstream,
        ctx.events.clone(),
        ferron_http::trace_context::current_event_trace_context(ctx),
        config.metrics_resolved_ip,
    );

    // Stage span attributes for the selected backend before any network
    // I/O. The post-request injection in `ReverseProxyStage` never runs
    // when a pipeline timeout cancels this future, so without this the
    // timed-out `reverse_proxy` span would carry no backend context.
    crate::metrics::inject_selected_backend_span_attributes(ctx, &selected.upstream);
    if let (Some(health_check_state), Some(conn_state)) =
        (shared.health_check_state, shared.conn_state)
    {
        crate::metrics::inject_upstream_state_span_attributes(
            ctx,
            &selected.upstream,
            &shared.circuit_breaker_state,
            &shared.flapping_state,
            health_check_state,
            conn_state,
            config.circuit_breaker.slow_start_duration,
        );
    }

    let proxy_request_url: http::Uri = selected
        .upstream
        .proxy_to
        .parse()
        .map_err(|_| ProxyError::InvalidUpstreamUrl(selected.upstream.proxy_to.clone()))?;
    let target = pool::PoolTarget {
        config,
        cm: shared.cm,
        upstream: selected.upstream.clone(),
        proxy_url: &proxy_request_url,
        client_ip: config
            .proxy_header
            .and_then(|_| ctx.remote_address.map(|a| a.ip())),
        local_limit: shared.cm.get_local_limit(&selected.upstream),
        idle_timeout: selected.upstream.idle_timeout,
        is_https: proxy_request_url.scheme_str() == Some("https"),
    };

    // Same-upstream retry loop: retry the selected backend on transport failure
    // before falling back to another backend via retry_connection.
    let mut same_upstream_attempt: u32 = 0;
    loop {
        let tracker_for_attempt = selected.tracker.clone();
        let reused_before = metrics.connection_reused;
        let outcome =
            match pool::try_send_with_pool(ctx, &target, tracker_for_attempt, metrics).await {
                Ok(resp) => BackendOutcome::Respond(finish_success(
                    scope,
                    ctx,
                    backend_set,
                    &selected.upstream,
                    metrics,
                    resp,
                )),
                Err(e) => {
                    let Some(outcome) = handle_attempt_failure(
                        scope,
                        ctx,
                        backend_set,
                        &selected.upstream,
                        &e,
                        metrics,
                        reused_before,
                        &mut same_upstream_attempt,
                    ) else {
                        sleep_retry_interval(config.retry_interval).await;
                        continue; // retry same upstream
                    };
                    outcome
                }
            };
        if let BackendOutcome::Respond(_) = outcome {
            circuit_timeout_guard.cancel();
            metrics.circuit_breaker_metrics = backend_set.get_circuit_metrics();
        }
        return Ok(outcome);
    }
}

/// Main proxy execution.
///
/// Returns the HTTP response and collected metrics for post-request emission.
///
/// # Errors
///
/// Returns an error when a selected upstream URL cannot be parsed.
/// Backend failures become error responses, not errors.
#[inline]
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) async fn execute_proxy(
    ctx: &mut HttpContext,
    config: &mut ProxyConfig,
    shared: &ProxyShared<'_>,
) -> Result<(HttpResponse, ProxyMetrics), ProxyError> {
    let upstreams = crate::upstream::resolve_upstreams(std::mem::take(&mut config.upstreams)).await;
    let config: &ProxyConfig = config;
    for upstream in &upstreams {
        if let Some(limit) = upstream.limit {
            shared.cm.set_local_limit(upstream.clone(), limit);
        }
    }

    let mut metrics = ProxyMetrics::new();

    if upstreams.is_empty() {
        emit_error(ctx, "Reverse proxy: no healthy upstream backends available");
        return Ok((HttpResponse::BuiltinError(502, None), metrics));
    }

    let affinity = extract_affinity_key(config.affinity.as_ref(), ctx);
    let cookie_set = affinity.as_ref().is_some_and(|(_, c)| *c);
    let affinity_key = affinity.map(|(k, _)| k);
    let scope = RequestScope {
        config,
        shared,
        cookie_set,
        affinity_key: affinity_key.as_deref(),
        upstream_count: upstreams.len(),
    };

    let event_sink = ctx.events.clone();
    let mut backend_set = BackendSet::new(
        &upstreams,
        shared.algorithm,
        shared.conn_state,
        shared.ewma_state,
        shared.health_check_state,
        CircuitBreaker::new(
            Some(&shared.circuit_breaker_state),
            Some(&shared.flapping_state),
            &config.circuit_breaker,
            &event_sink,
            ferron_http::trace_context::current_event_trace_context(ctx),
            config.metrics_resolved_ip,
        ),
        config.affinity.as_ref().map(|t| &t.affinity_type),
        affinity_key.as_deref(),
        shared.ring,
        config.metrics_resolved_ip,
    );

    // Backend selection loop, retries on connection failure when retry_connection is enabled
    loop {
        // Select upstream via load balancing (tracker already initialized inside)
        let Some(mut selected) = backend_set.next_backend() else {
            emit_error(ctx, "Reverse proxy: all upstream backends are unhealthy");
            let exclusions = backend_set.take_exclusions();
            metrics
                .excluded_already_tried
                .extend(exclusions.already_tried);
            metrics
                .excluded_circuit_open
                .extend(exclusions.circuit_open);
            metrics.excluded_overloaded.extend(exclusions.overloaded);
            return Ok((HttpResponse::BuiltinError(503, None), metrics));
        };

        metrics.selected_backends.insert(selected.upstream.clone());
        metrics.final_selected_backend = Some(selected.upstream.clone());
        metrics.candidate_scores = std::mem::take(&mut selected.candidate_scores);
        let exclusions = std::mem::take(&mut selected.exclusions);
        metrics
            .excluded_already_tried
            .extend(exclusions.already_tried);
        metrics
            .excluded_circuit_open
            .extend(exclusions.circuit_open);
        metrics.excluded_overloaded.extend(exclusions.overloaded);

        match proxy_to_backend(&scope, ctx, &mut backend_set, selected, &mut metrics).await? {
            BackendOutcome::Respond(response) => return Ok((response, metrics)),
            BackendOutcome::Failover => {}
        }
    }
}
