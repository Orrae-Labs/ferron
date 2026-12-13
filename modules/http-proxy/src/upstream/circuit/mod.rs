//! Circuit breaker implementation for protecting upstream backends.

mod tests;

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::config::CircuitBreakerConfig;
use crate::types::circuit::{
    CircuitBreakerState, CircuitBreakerStateMap, CIRCUIT_BREAKER_STATUS_CLOSED,
    CIRCUIT_BREAKER_STATUS_HALFOPEN, CIRCUIT_BREAKER_STATUS_OPEN,
};
use crate::types::flapping::FlappingStateMap;
use crate::types::upstream::ResolvedUpstream;

/// A view over the circuit-breaker state and configuration for one request.
///
/// Pure reads (`is_available`, `is_open`, `state`) never mutate state;
/// `try_acquire` performs the state transitions and emits events.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct CircuitBreaker<'a> {
    state: Option<&'a CircuitBreakerStateMap>,
    flapping_state: Option<&'a FlappingStateMap>,
    config: &'a CircuitBreakerConfig,
    event_sink: &'a ferron_observability::CompositeEventSink,
    event_trace_context: Option<ferron_observability::EventTraceContext>,
    metrics_resolved_ip: bool,
}

impl<'a> CircuitBreaker<'a> {
    #[inline]
    #[must_use]
    pub(crate) const fn new(
        state: Option<&'a CircuitBreakerStateMap>,
        flapping_state: Option<&'a FlappingStateMap>,
        config: &'a CircuitBreakerConfig,
        event_sink: &'a ferron_observability::CompositeEventSink,
        event_trace_context: Option<ferron_observability::EventTraceContext>,
        metrics_resolved_ip: bool,
    ) -> Self {
        Self {
            state,
            flapping_state,
            config,
            event_sink,
            event_trace_context,
            metrics_resolved_ip,
        }
    }

    /// The underlying state map, used by the load-balancer selectors.
    #[inline]
    #[must_use]
    pub(super) const fn state(&self) -> Option<&'a CircuitBreakerStateMap> {
        self.state
    }

    /// The slow-start duration from the circuit-breaker configuration.
    #[inline]
    #[must_use]
    pub(super) const fn slow_start_duration(&self) -> Duration {
        self.config.slow_start_duration
    }

    /// Whether a backend is currently available for new circuit-breaker traffic.
    #[inline]
    #[must_use]
    pub(super) fn is_available(&self, upstream: &Arc<ResolvedUpstream>) -> bool {
        if !self.config.enabled {
            return true;
        }

        let Some(state) = self.state.and_then(|s| s.get(upstream)) else {
            return true;
        };

        match state.status.load(Ordering::Relaxed) {
            CIRCUIT_BREAKER_STATUS_CLOSED => true,
            CIRCUIT_BREAKER_STATUS_OPEN => state
                .opened_at
                .read()
                .is_some_and(|opened_at| opened_at.elapsed() >= self.config.open_duration),
            CIRCUIT_BREAKER_STATUS_HALFOPEN => !state.half_open_in_flight.load(Ordering::Relaxed),
            _ => false,
        }
    }

    /// The current circuit breaker state for a specific upstream, if enabled
    /// (state and optional flapping state)
    #[inline]
    #[must_use]
    pub(super) fn upstream_state(
        &self,
        upstream: &Arc<ResolvedUpstream>,
    ) -> Option<(u8, Option<bool>)> {
        let circuit_breaker_state = self
            .config
            .enabled
            .then_some(self.state)
            .flatten()
            .and_then(|s| s.get(upstream))
            .map(|s| s.status.load(Ordering::Relaxed));
        circuit_breaker_state.map(|s| {
            let flapping_state = (self.config.flapping_transitions > 0)
                .then_some(self.flapping_state)
                .flatten()
                .and_then(|s| s.get(upstream))
                .map(|s| s.is_flapping());
            (s, flapping_state)
        })
    }

    /// Whether a backend's circuit breaker is currently in the open state.
    #[inline]
    #[must_use]
    pub(super) fn is_open(&self, upstream: &Arc<ResolvedUpstream>) -> bool {
        self.config
            .enabled
            .then_some(self.state)
            .flatten()
            .and_then(|s| s.get(upstream))
            .is_some_and(|s| s.status.load(Ordering::Relaxed) == CIRCUIT_BREAKER_STATUS_OPEN)
    }

    /// Record a circuit breaker slot acquisition attempt.
    ///
    /// The decision is delegated to [`Self::is_available`]: backends that
    /// are unavailable (closed-circuit cooldown, half-open slot busy) are
    /// rejected without any state transitions. Otherwise the state machine
    /// advances (open -> half-open) and the acquisition is emitted.
    ///
    /// Returns whether the acquisition was successful, and whether the state has been changed
    #[inline]
    #[must_use]
    pub(super) fn try_acquire(&self, upstream: &Arc<ResolvedUpstream>) -> (bool, bool) {
        if !self.is_available(upstream) {
            return (false, false);
        }

        if !self.config.enabled {
            return (true, false);
        }

        let Some(circuit_breaker_state) = self.state else {
            return (true, false);
        };

        let mut new_state = false;
        let state = circuit_breaker_state.get(upstream).unwrap_or_else(|| {
            let mut state = circuit_breaker_state
                .entry(upstream.clone())
                .or_insert_with(|| {
                    new_state = true;
                    crate::types::circuit::CircuitBreakerState::default()
                });
            state.recent_failures = new_recent_failures(self.config.max_fails);
            state.downgrade()
        });

        match state.status.load(Ordering::Relaxed) {
            CIRCUIT_BREAKER_STATUS_CLOSED => (true, new_state),
            CIRCUIT_BREAKER_STATUS_OPEN => {
                let Some(opened_at) = self.open_period_elapsed(&state) else {
                    return (false, new_state);
                };
                self.enter_half_open(&state, upstream, opened_at);
                (true, true)
            }
            CIRCUIT_BREAKER_STATUS_HALFOPEN => (
                !state.half_open_in_flight.swap(true, Ordering::Relaxed),
                new_state,
            ),
            _ => (false, new_state), // Possibly corrupted state
        }
    }

    /// For an open circuit, the time it opened, if the open period has elapsed.
    ///
    /// A missing open time (a rare edge case) is reset to now, so the circuit stays open.
    fn open_period_elapsed(&self, state: &CircuitBreakerState) -> Option<Instant> {
        let mut opened_at_ref = state.opened_at.upgradable_read();
        if opened_at_ref.is_none() {
            opened_at_ref.with_upgraded(|r| {
                // Double check, to not overwrite the instant
                if r.is_none() {
                    *r = Some(Instant::now());
                }
            });
        }
        let opened_at = *opened_at_ref;
        drop(opened_at_ref);
        // `None` here means something else cleared the value; the circuit stays closed to new traffic
        opened_at.filter(|opened_at| opened_at.elapsed() >= self.config.open_duration)
    }

    /// Move an open circuit to half-open and emit the transition events.
    fn enter_half_open(
        &self,
        state: &CircuitBreakerState,
        upstream: &Arc<ResolvedUpstream>,
        opened_at: Instant,
    ) {
        state
            .status
            .store(CIRCUIT_BREAKER_STATUS_HALFOPEN, Ordering::Relaxed);
        *state.opened_at.write() = None;
        state.half_open_in_flight.store(true, Ordering::Relaxed);
        state.half_open_pass_count.store(0, Ordering::Relaxed);
        // Clear slow-start recovery timestamp; the circuit is re-entering
        // half-open, so the slow-start penalty should not apply.
        if let Some(ref recovery_at) = state.slow_start_recovery_at {
            *recovery_at.write() = None;
        }
        crate::upstream::flapping::record_circuit_transition(
            self.flapping_state,
            self.config,
            upstream,
            self.event_sink,
            self.event_trace_context.clone(),
        );
        let (mut log_attributes, upstream_id) = crate::upstream::health_upstream_attrs(upstream);
        log_attributes.push((
            "ferron.proxy.circuit.open_duration_ms",
            ferron_observability::LogAttributeValue::I64(
                i64::try_from(opened_at.elapsed().as_millis()).unwrap_or(i64::MAX),
            ),
        ));
        self.event_sink.emit(ferron_observability::Event::Log(
            ferron_observability::LogEvent {
                level: ferron_observability::LogLevel::Info,
                message: format!(
                    "Upstream {upstream_id} circuit transitioned to half-open after {:?}",
                    opened_at.elapsed()
                ),
                summary: "Upstream circuit transitioned to half-open".into(),
                target: crate::LOG_TARGET,
                attributes: log_attributes,
                trace_context: self.event_trace_context.clone(),
            },
        ));
        emit_circuit_transition_metric(
            self.event_sink,
            upstream,
            Some(CIRCUIT_BREAKER_STATUS_OPEN),
            CIRCUIT_BREAKER_STATUS_HALFOPEN,
            self.event_trace_context.clone(),
            self.metrics_resolved_ip,
        );
        emit_circuit_metric(
            self.event_sink,
            upstream,
            "ferron.proxy.circuit.open_total",
            ferron_observability::MetricType::UpDownCounter,
            ferron_observability::MetricValue::I64(-1),
            self.event_trace_context.clone(),
            self.metrics_resolved_ip,
        );
    }

    /// Move a circuit to the open state and emit the transition events.
    ///
    /// `old_status` is the state left, or `None` for a circuit created by this failure.
    fn open_circuit(
        &self,
        state: &CircuitBreakerState,
        upstream: &Arc<ResolvedUpstream>,
        now: Instant,
        old_status: Option<u8>,
        (message, summary): (impl FnOnce(&str) -> String, &'static str),
    ) {
        state
            .status
            .store(CIRCUIT_BREAKER_STATUS_OPEN, Ordering::Relaxed);
        state.half_open_in_flight.store(false, Ordering::Relaxed);
        state.half_open_pass_count.store(0, Ordering::Relaxed);
        if let Some(rf) = &state.recent_failures {
            while rf.pop().is_some() {}
        }
        *state.opened_at.write() = Some(now);
        crate::upstream::flapping::record_circuit_transition(
            self.flapping_state,
            self.config,
            upstream,
            self.event_sink,
            self.event_trace_context.clone(),
        );
        let (log_attributes, upstream_id) = crate::upstream::health_upstream_attrs(upstream);
        self.event_sink.emit(ferron_observability::Event::Log(
            ferron_observability::LogEvent {
                level: ferron_observability::LogLevel::Warn,
                message: message(&upstream_id),
                summary: summary.into(),
                target: crate::LOG_TARGET,
                attributes: log_attributes,
                trace_context: self.event_trace_context.clone(),
            },
        ));
        emit_circuit_transition_metric(
            self.event_sink,
            upstream,
            old_status,
            CIRCUIT_BREAKER_STATUS_OPEN,
            self.event_trace_context.clone(),
            self.metrics_resolved_ip,
        );
        emit_circuit_metric(
            self.event_sink,
            upstream,
            "ferron.proxy.circuit.open_total",
            ferron_observability::MetricType::UpDownCounter,
            ferron_observability::MetricValue::I64(1),
            self.event_trace_context.clone(),
            self.metrics_resolved_ip,
        );
    }
}

/// Capacity of the failure timestamp queue: the failure that opens the
/// circuit is not stored, so one less than `max_fails`.
fn failure_window_capacity(max_fails: u64) -> usize {
    usize::try_from(max_fails)
        .unwrap_or(usize::MAX)
        .saturating_sub(1)
}

/// A fresh failure timestamp queue, or `None` when one failure opens the circuit.
fn new_recent_failures(
    max_fails: u64,
) -> Option<Arc<crossbeam_queue::ArrayQueue<std::time::Instant>>> {
    (max_fails > 1).then(|| {
        Arc::new(crossbeam_queue::ArrayQueue::new(failure_window_capacity(
            max_fails,
        )))
    })
}

/// Record a transport-level backend failure.
#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn record_backend_transport_failure(
    circuit_breaker_state: Option<&CircuitBreakerStateMap>,
    flapping_state: Option<&crate::types::flapping::FlappingStateMap>,
    circuit_breaker: &CircuitBreakerConfig,
    upstream: &Arc<ResolvedUpstream>,
    event_sink: &ferron_observability::CompositeEventSink,
    event_trace_context: Option<ferron_observability::EventTraceContext>,
    metrics_resolved_ip: bool,
) -> bool {
    record_circuit_breaker_failure(
        circuit_breaker_state,
        flapping_state,
        circuit_breaker,
        upstream,
        event_sink,
        event_trace_context,
        metrics_resolved_ip,
    )
}

/// Record an upstream response for the circuit breaker state machine.
#[inline]
#[expect(
    clippy::too_many_arguments,
    reason = "mirrors `record_backend_transport_failure` plus the response status and timing; callers pass state they already hold separately"
)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn record_backend_response(
    circuit_breaker_state: Option<&CircuitBreakerStateMap>,
    flapping_state: Option<&crate::types::flapping::FlappingStateMap>,
    circuit_breaker: &CircuitBreakerConfig,
    upstream: &Arc<ResolvedUpstream>,
    status: u16,
    upstream_time_secs: Option<f64>,
    event_sink: &ferron_observability::CompositeEventSink,
    trace_context: Option<ferron_observability::EventTraceContext>,
    metrics_resolved_ip: bool,
) -> bool {
    let is_5xx_failure = circuit_breaker.record_5xx && (500..600).contains(&status);
    let is_latency_failure = circuit_breaker.latency_threshold.is_some_and(|threshold| {
        upstream_time_secs.is_some_and(|t| std::time::Duration::from_secs_f64(t) > threshold)
    });

    if is_5xx_failure || is_latency_failure {
        record_circuit_breaker_failure(
            circuit_breaker_state,
            flapping_state,
            circuit_breaker,
            upstream,
            event_sink,
            trace_context,
            metrics_resolved_ip,
        )
    } else {
        record_circuit_breaker_success(
            circuit_breaker_state,
            flapping_state,
            circuit_breaker,
            upstream,
            event_sink,
            trace_context,
            metrics_resolved_ip,
        )
    }
}

#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn emit_circuit_metric(
    event_sink: &ferron_observability::CompositeEventSink,
    upstream: &Arc<ResolvedUpstream>,
    name: &'static str,
    metric_type: ferron_observability::MetricType,
    value: ferron_observability::MetricValue,
    trace_context: Option<ferron_observability::EventTraceContext>,
    metrics_resolved_ip: bool,
) {
    use ferron_observability::{Event, MetricAttributeValue, MetricEvent};

    let mut attributes = Vec::with_capacity(4);
    attributes.push((
        "ferron.proxy.backend_url",
        MetricAttributeValue::String(upstream.proxy_to.clone()),
    ));
    if let Some(ref unix_path) = upstream.proxy_unix {
        attributes.push((
            "ferron.proxy.backend_unix_path",
            MetricAttributeValue::String(unix_path.clone()),
        ));
    }
    if metrics_resolved_ip {
        if let Some(ref resolved_ip) = upstream.connect_to {
            attributes.push((
                "ferron.proxy.backend_resolved_ip",
                MetricAttributeValue::String(resolved_ip.to_string()),
            ));
        }
    }
    // Keep the attribute set identical to the one the per-request proxy metrics
    // use, otherwise the same metric name is exported as two distinct series.
    // The DNS outcome has a bounded set of values, so it does not raise
    // cardinality the way the resolved address does.
    attributes.push((
        "ferron.proxy.dns_status",
        MetricAttributeValue::String(upstream.dns_status.as_label().to_string()),
    ));
    event_sink.emit(Event::Metric(MetricEvent {
        name,
        attributes,
        ty: metric_type,
        value,
        unit: Some("{circuit}"),
        description: Some("Circuit breaker state and transitions for upstream backends."),
        trace_context,
    }));
}

#[inline]
fn emit_circuit_transition_metric(
    event_sink: &ferron_observability::CompositeEventSink,
    upstream: &Arc<ResolvedUpstream>,
    old_state: Option<u8>,
    new_state: u8,
    trace_context: Option<ferron_observability::EventTraceContext>,
    metrics_resolved_ip: bool,
) {
    use ferron_observability::{Event, MetricAttributeValue, MetricEvent};

    let mut attributes = Vec::with_capacity(5);
    attributes.push((
        "ferron.proxy.backend_url",
        MetricAttributeValue::String(upstream.proxy_to.clone()),
    ));
    if let Some(ref unix_path) = upstream.proxy_unix {
        attributes.push((
            "ferron.proxy.backend_unix_path",
            MetricAttributeValue::String(unix_path.clone()),
        ));
    }
    if metrics_resolved_ip {
        if let Some(ref resolved_ip) = upstream.connect_to {
            attributes.push((
                "ferron.proxy.backend_resolved_ip",
                MetricAttributeValue::String(resolved_ip.to_string()),
            ));
        }
    }
    // Keep the attribute set identical to the one the per-request proxy metrics
    // use, otherwise the same metric name is exported as two distinct series.
    // The DNS outcome has a bounded set of values, so it does not raise
    // cardinality the way the resolved address does.
    attributes.push((
        "ferron.proxy.dns_status",
        MetricAttributeValue::String(upstream.dns_status.as_label().to_string()),
    ));

    if let Some(old_state) = old_state {
        let mut old_attributes = attributes.clone();
        old_attributes.push((
            "ferron.proxy.upstream.circuit_state",
            MetricAttributeValue::StaticStr(crate::types::circuit::circuit_breaker_state_label(
                old_state,
            )),
        ));

        event_sink.emit(Event::Metric(MetricEvent {
            name: "ferron.proxy.circuit.partial_state",
            attributes: old_attributes,
            ty: ferron_observability::MetricType::UpDownCounter,
            value: ferron_observability::MetricValue::I64(-1),
            unit: Some("{circuit}"),
            description: Some("Number of circuit breakers in each state for each backend."),
            trace_context: trace_context.clone(),
        }));
    }

    let mut new_attributes = attributes;
    new_attributes.push((
        "ferron.proxy.upstream.circuit_state",
        MetricAttributeValue::StaticStr(crate::types::circuit::circuit_breaker_state_label(
            new_state,
        )),
    ));

    event_sink.emit(Event::Metric(MetricEvent {
        name: "ferron.proxy.circuit.partial_state",
        attributes: new_attributes,
        ty: ferron_observability::MetricType::UpDownCounter,
        value: ferron_observability::MetricValue::I64(1),
        unit: Some("{circuit}"),
        description: Some("Number of circuit breakers in each state for each backend."),
        trace_context,
    }));
}

#[inline]
fn record_circuit_breaker_failure(
    circuit_breaker_state: Option<&CircuitBreakerStateMap>,
    flapping_state: Option<&crate::types::flapping::FlappingStateMap>,
    circuit_breaker: &CircuitBreakerConfig,
    upstream: &Arc<ResolvedUpstream>,
    event_sink: &ferron_observability::CompositeEventSink,
    event_trace_context: Option<ferron_observability::EventTraceContext>,
    metrics_resolved_ip: bool,
) -> bool {
    if !circuit_breaker.enabled {
        return false;
    }

    let Some(circuit_breaker_state) = circuit_breaker_state else {
        return false;
    };

    let now = std::time::Instant::now();
    let mut new_state = false;
    let state = circuit_breaker_state
        .get(upstream)
        .filter(|state| {
            // Keep the existing entry only when its failure queue matches `max_fails`
            let recent_failures_would_some = circuit_breaker.max_fails > 1;
            if recent_failures_would_some {
                state.recent_failures.as_ref().is_some_and(|q| {
                    q.capacity() == failure_window_capacity(circuit_breaker.max_fails)
                })
            } else {
                state.recent_failures.is_none()
            }
        })
        .unwrap_or_else(|| {
            let mut state = circuit_breaker_state
                .entry(upstream.clone())
                .or_insert_with(|| {
                    new_state = true;
                    crate::types::circuit::CircuitBreakerState::default()
                });
            state.recent_failures = new_recent_failures(circuit_breaker.max_fails);
            state.downgrade()
        });

    let breaker = CircuitBreaker::new(
        Some(circuit_breaker_state),
        flapping_state,
        circuit_breaker,
        event_sink,
        event_trace_context,
        metrics_resolved_ip,
    );

    match state.status.load(Ordering::Relaxed) {
        CIRCUIT_BREAKER_STATUS_HALFOPEN => {
            breaker.open_circuit(
                &state,
                upstream,
                now,
                Some(CIRCUIT_BREAKER_STATUS_HALFOPEN),
                (
                    |upstream_id| {
                        format!(
                            "Upstream {upstream_id} circuit reopened after a half-open trial failure"
                        )
                    },
                    "Upstream circuit reopened after half-open trial failure",
                ),
            );
            true
        }
        CIRCUIT_BREAKER_STATUS_OPEN => {
            *state.opened_at.write() = Some(now);
            new_state
        }
        CIRCUIT_BREAKER_STATUS_CLOSED
            if state.recent_failures.as_ref().is_none_or(|rf| {
                rf.force_push(now)
                    .is_some_and(|timestamp| now.duration_since(timestamp) < circuit_breaker.window)
            }) =>
        {
            breaker.open_circuit(
                &state,
                upstream,
                now,
                (!new_state).then_some(CIRCUIT_BREAKER_STATUS_CLOSED),
                (
                    |upstream_id| {
                        format!(
                            "Upstream {upstream_id} circuit opened after {} failures within {:?}",
                            circuit_breaker.max_fails, circuit_breaker.window
                        )
                    },
                    "Upstream circuit opened",
                ),
            );
            true
        }
        _ => new_state,
    }
}

#[inline]
fn record_circuit_breaker_success(
    circuit_breaker_state: Option<&CircuitBreakerStateMap>,
    flapping_state: Option<&crate::types::flapping::FlappingStateMap>,
    circuit_breaker: &CircuitBreakerConfig,
    upstream: &Arc<ResolvedUpstream>,
    event_sink: &ferron_observability::CompositeEventSink,
    event_trace_context: Option<ferron_observability::EventTraceContext>,
    metrics_resolved_ip: bool,
) -> bool {
    if !circuit_breaker.enabled {
        return false;
    }

    let Some(circuit_breaker_state) = circuit_breaker_state else {
        return false;
    };

    // Fast path: bail if not in HALFOPEN state.
    if circuit_breaker_state
        .get(upstream)
        .is_none_or(|s| s.status.load(Ordering::Relaxed) != CIRCUIT_BREAKER_STATUS_HALFOPEN)
    {
        return false;
    }

    let Some(state) = circuit_breaker_state.get(upstream) else {
        return false;
    };

    state.half_open_in_flight.store(false, Ordering::Relaxed);
    let half_open_pass_count = state.half_open_pass_count.fetch_add(1, Ordering::Relaxed) + 1;

    if half_open_pass_count >= circuit_breaker.consecutive_passes {
        state
            .status
            .store(CIRCUIT_BREAKER_STATUS_CLOSED, Ordering::Relaxed);
        *state.opened_at.write() = None;
        state.half_open_pass_count.store(0, Ordering::Relaxed);
        if let Some(rf) = &state.recent_failures {
            while rf.pop().is_some() {}
        }
        // Record slow-start recovery timestamp so the LB applies a decaying
        // virtual connection penalty, preventing thundering herd.
        if circuit_breaker.slow_start_duration > Duration::ZERO {
            if let Some(ssra) = &state.slow_start_recovery_at {
                *ssra.write() = Some(Instant::now());
            } else {
                drop(state);
                if let Some(mut state) = circuit_breaker_state.get_mut(upstream) {
                    let recovery_at = state
                        .slow_start_recovery_at
                        .get_or_insert_with(|| Arc::new(parking_lot::RwLock::new(None)));
                    *recovery_at.write() = Some(Instant::now());
                }
            }
        }
        crate::upstream::flapping::record_circuit_transition(
            flapping_state,
            circuit_breaker,
            upstream,
            event_sink,
            event_trace_context.clone(),
        );
        let (log_attributes, upstream_id) = crate::upstream::health_upstream_attrs(upstream);
        event_sink.emit(ferron_observability::Event::Log(
            ferron_observability::LogEvent {
                level: ferron_observability::LogLevel::Info,
                message: format!(
                    "Upstream {upstream_id} circuit closed after {} successful half-open request(s)",
                    circuit_breaker.consecutive_passes
                ),
                summary: "Upstream circuit closed".into(),
                target: crate::LOG_TARGET,
                attributes: log_attributes,
                trace_context: event_trace_context.clone(),
            },
        ));
        emit_circuit_transition_metric(
            event_sink,
            upstream,
            Some(CIRCUIT_BREAKER_STATUS_HALFOPEN),
            CIRCUIT_BREAKER_STATUS_CLOSED,
            event_trace_context.clone(),
            metrics_resolved_ip,
        );
        emit_circuit_metric(
            event_sink,
            upstream,
            "ferron.proxy.circuit.open_total",
            ferron_observability::MetricType::UpDownCounter,
            ferron_observability::MetricValue::I64(-1),
            event_trace_context,
            metrics_resolved_ip,
        );
        return true;
    }

    false
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct CircuitBreakerHalfOpenTimeoutGuard<'a> {
    state: Option<&'a CircuitBreakerStateMap>,
    upstream: &'a Arc<ResolvedUpstream>,
    event_sink: ferron_observability::CompositeEventSink,
    event_trace_context: Option<ferron_observability::EventTraceContext>,
    metrics_resolved_ip: bool,
}

impl<'a> CircuitBreakerHalfOpenTimeoutGuard<'a> {
    #[inline]
    #[must_use]
    pub(crate) const fn new(
        state: Option<&'a CircuitBreakerStateMap>,
        upstream: &'a Arc<ResolvedUpstream>,
        event_sink: ferron_observability::CompositeEventSink,
        event_trace_context: Option<ferron_observability::EventTraceContext>,
        metrics_resolved_ip: bool,
    ) -> Self {
        Self {
            state,
            upstream,
            event_sink,
            event_trace_context,
            metrics_resolved_ip,
        }
    }

    #[inline]
    pub(crate) const fn cancel(&mut self) {
        self.state = None;
    }
}

impl Drop for CircuitBreakerHalfOpenTimeoutGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        if let Some(state_map) = self.state {
            if let Some(state) = state_map.get(self.upstream) {
                if state.status.load(Ordering::Relaxed) == CIRCUIT_BREAKER_STATUS_HALFOPEN {
                    state.half_open_in_flight.store(false, Ordering::Relaxed);
                    let (log_attributes, upstream_id) =
                        crate::upstream::health_upstream_attrs(self.upstream);
                    self.event_sink.emit(ferron_observability::Event::Log(
                        ferron_observability::LogEvent {
                            level: ferron_observability::LogLevel::Warn,
                            message: format!(
                                "Upstream {upstream_id} half-open trial timed out, releasing slot"
                            ),
                            summary: "Upstream half-open trial timed out".into(),
                            target: crate::LOG_TARGET,
                            attributes: log_attributes,
                            trace_context: self.event_trace_context.clone(),
                        },
                    ));
                    emit_circuit_metric(
                        &self.event_sink,
                        self.upstream,
                        "ferron.proxy.circuit.half_open_timeouts",
                        ferron_observability::MetricType::Counter,
                        ferron_observability::MetricValue::U64(1),
                        self.event_trace_context.clone(),
                        self.metrics_resolved_ip,
                    );
                }
            }
        }
    }
}
