use std::sync::Arc;
use std::time::{Duration, Instant};

use ferron_core::cast::usize_to_f64;
use ferron_observability::{
    CompositeEventSink, Event, MetricAttributeValue, MetricEvent, MetricType, MetricValue,
};

cfg_select! {
    target_os = "linux" => {
        mod linux;
        use self::linux::read_process_state;
    }
    windows => {
        mod windows;
        use self::windows::read_process_state;
    }
}

/// Signed difference `current - previous` of two gauge readings, saturating at
/// the `i64` bounds instead of wrapping.
fn signed_delta(current: u64, previous: u64) -> i64 {
    if current >= previous {
        i64::try_from(current - previous).unwrap_or(i64::MAX)
    } else {
        i64::try_from(previous - current).map_or(i64::MIN, |decrease| -decrease)
    }
}

/// Tracks the previous state of process metrics for delta calculations.
struct ProcessState {
    instant: Instant,
    previous_cpu_user_time: f64,
    previous_cpu_system_time: f64,
    previous_rss: u64,
    previous_vms: u64,
    previous_fds_open: usize,
}

impl Default for ProcessState {
    fn default() -> Self {
        Self {
            instant: Instant::now(),
            previous_cpu_user_time: 0.0,
            previous_cpu_system_time: 0.0,
            previous_rss: 0,
            previous_vms: 0,
            previous_fds_open: 0,
        }
    }
}

/// A point-in-time snapshot of process metrics.
struct ProcessStateSnapshot {
    cpu_user_time: f64,
    cpu_system_time: f64,
    rss: u64,
    vms: u64,
    /// `None` on platforms without a Unix file descriptor count.
    fds_open: Option<usize>,
}

/// Runs the background process metrics collection loop.
///
/// Collects metrics every 1 second and emits them through the composite event sink.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(super)` is the narrowest scope that reaches the caller in the crate root; `pub` would trip `unreachable_pub`"
)]
pub(super) async fn collect_process_metrics(
    event_sink: Arc<CompositeEventSink>,
    cancel_token: tokio_util::sync::CancellationToken,
) {
    let parallelism = num_cpus::get();

    let mut state = ProcessState::default();

    loop {
        tokio::select! {
            () = cancel_token.cancelled() => break,
            () = tokio::time::sleep(Duration::from_secs(1)) => {}
        }

        let Some(snapshot) = read_process_state() else {
            continue;
        };

        let cpu_user_time_increase = snapshot.cpu_user_time - state.previous_cpu_user_time;
        let cpu_system_time_increase = snapshot.cpu_system_time - state.previous_cpu_system_time;
        let fd_increase = snapshot.fds_open.map(|fds_open| {
            let increase = signed_delta(
                u64::try_from(fds_open).unwrap_or(u64::MAX),
                u64::try_from(state.previous_fds_open).unwrap_or(u64::MAX),
            );
            state.previous_fds_open = fds_open;
            increase
        });
        state.previous_cpu_user_time = snapshot.cpu_user_time;
        state.previous_cpu_system_time = snapshot.cpu_system_time;

        let rss_diff = signed_delta(snapshot.rss, state.previous_rss);
        let vms_diff = signed_delta(snapshot.vms, state.previous_vms);
        state.previous_rss = snapshot.rss;
        state.previous_vms = snapshot.vms;

        let elapsed = state.instant.elapsed().as_secs_f64();
        state.instant = Instant::now();

        // Avoid division by zero (shouldn't happen with 1s interval, but be safe)
        if elapsed <= 0.0 {
            continue;
        }

        let cpu_user_utilization = cpu_user_time_increase / (elapsed * usize_to_f64(parallelism));
        let cpu_system_utilization =
            cpu_system_time_increase / (elapsed * usize_to_f64(parallelism));

        emit_metrics(
            &event_sink,
            &MetricDeltas {
                cpu_user_time_increase,
                cpu_system_time_increase,
                cpu_user_utilization,
                cpu_system_utilization,
                rss_diff,
                vms_diff,
                fd_increase,
            },
        );
    }
}

/// Values computed for one collection interval.
struct MetricDeltas {
    cpu_user_time_increase: f64,
    cpu_system_time_increase: f64,
    cpu_user_utilization: f64,
    cpu_system_utilization: f64,
    rss_diff: i64,
    vms_diff: i64,
    fd_increase: Option<i64>,
}

fn emit_metrics(event_sink: &CompositeEventSink, deltas: &MetricDeltas) {
    let &MetricDeltas {
        cpu_user_time_increase,
        cpu_system_time_increase,
        cpu_user_utilization,
        cpu_system_utilization,
        rss_diff,
        vms_diff,
        fd_increase,
    } = deltas;
    event_sink.emit(Event::Metric(MetricEvent {
        name: "process.cpu.time",
        attributes: vec![("cpu.mode", MetricAttributeValue::String("user".to_string()))],
        ty: MetricType::Counter,
        value: MetricValue::F64(cpu_user_time_increase),
        unit: Some("s"),
        description: Some("Total CPU seconds broken down by different states."),
        trace_context: None,
    }));

    event_sink.emit(Event::Metric(MetricEvent {
        name: "process.cpu.time",
        attributes: vec![(
            "cpu.mode",
            MetricAttributeValue::String("system".to_string()),
        )],
        ty: MetricType::Counter,
        value: MetricValue::F64(cpu_system_time_increase),
        unit: Some("s"),
        description: Some("Total CPU seconds broken down by different states."),
        trace_context: None,
    }));

    event_sink.emit(Event::Metric(MetricEvent {
        name: "process.cpu.utilization",
        attributes: vec![("cpu.mode", MetricAttributeValue::String("user".to_string()))],
        ty: MetricType::Gauge,
        value: MetricValue::F64(cpu_user_utilization),
        unit: Some("1"),
        description: Some(
            "Difference in process.cpu.time since the last measurement, \
             divided by the elapsed time and number of CPUs available to the process.",
        ),
        trace_context: None,
    }));

    event_sink.emit(Event::Metric(MetricEvent {
        name: "process.cpu.utilization",
        attributes: vec![(
            "cpu.mode",
            MetricAttributeValue::String("system".to_string()),
        )],
        ty: MetricType::Gauge,
        value: MetricValue::F64(cpu_system_utilization),
        unit: Some("1"),
        description: Some(
            "Difference in process.cpu.time since the last measurement, \
             divided by the elapsed time and number of CPUs available to the process.",
        ),
        trace_context: None,
    }));

    event_sink.emit(Event::Metric(MetricEvent {
        name: "process.memory.usage",
        attributes: vec![],
        ty: MetricType::UpDownCounter,
        value: MetricValue::I64(rss_diff),
        unit: Some("By"),
        description: Some("The amount of physical memory in use."),
        trace_context: None,
    }));

    event_sink.emit(Event::Metric(MetricEvent {
        name: "process.memory.virtual",
        attributes: vec![],
        ty: MetricType::UpDownCounter,
        value: MetricValue::I64(vms_diff),
        unit: Some("By"),
        description: Some("The amount of committed virtual memory."),
        trace_context: None,
    }));

    if let Some(fd_increase) = fd_increase {
        event_sink.emit(Event::Metric(MetricEvent {
            name: "process.unix.file_descriptor.count",
            attributes: vec![],
            ty: MetricType::UpDownCounter,
            value: MetricValue::I64(fd_increase),
            unit: Some("{file_descriptor}"),
            description: Some("Number of unix file descriptors in use by the process."),
            trace_context: None,
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::signed_delta;

    #[test]
    fn signed_delta_is_the_difference_inside_i64() {
        assert_eq!(signed_delta(10, 3), 7);
        assert_eq!(signed_delta(3, 10), -7);
        assert_eq!(signed_delta(5, 5), 0);
    }

    #[test]
    fn signed_delta_saturates_instead_of_wrapping() {
        assert_eq!(signed_delta(u64::MAX, 0), i64::MAX);
        assert_eq!(signed_delta(0, u64::MAX), i64::MIN);
    }
}
