//! Linux process metrics collection using procfs.
//!
//! Collects CPU time, CPU utilization, memory usage, and virtual memory
//! metrics for the current process by reading `/proc/self/stat`.

use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::signed_delta;

use ferron_core::cast::{u64_to_f64, usize_to_f64};
use ferron_observability::{
    CompositeEventSink, Event, MetricAttributeValue, MetricEvent, MetricType, MetricValue,
};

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

/// Reads the current process state from `/proc/self/stat`.
fn read_process_state() -> Option<ProcessStateSnapshot> {
    let process = match procfs::process::Process::myself() {
        Ok(s) => s,
        Err(e) => {
            // Log at debug level; this is expected to fail occasionally during startup
            ferron_core::log_debug!("Failed to read process stats: {}", e);
            return None;
        }
    };
    let stat = match process.stat() {
        Ok(s) => s,
        Err(e) => {
            // Log at debug level; this is expected to fail occasionally during startup
            ferron_core::log_debug!("Failed to read process stats: {}", e);
            return None;
        }
    };

    let tps = u64_to_f64(procfs::ticks_per_second());
    Some(ProcessStateSnapshot {
        cpu_user_time: u64_to_f64(stat.utime) / tps,
        cpu_system_time: u64_to_f64(stat.stime) / tps,
        rss: stat.rss * procfs::page_size(),
        vms: stat.vsize,
        fds_open: process.fd_count().unwrap_or(0),
    })
}

/// A point-in-time snapshot of process metrics from `/proc/self/stat`.
struct ProcessStateSnapshot {
    cpu_user_time: f64,
    cpu_system_time: f64,
    rss: u64,
    vms: u64,
    fds_open: usize,
}

/// Runs the background process metrics collection loop.
///
/// Collects metrics every 1 second and emits them through the composite event sink.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) async fn collect_process_metrics(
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
        let fd_increase = signed_delta(
            u64::try_from(snapshot.fds_open).unwrap_or(u64::MAX),
            u64::try_from(state.previous_fds_open).unwrap_or(u64::MAX),
        );
        state.previous_cpu_user_time = snapshot.cpu_user_time;
        state.previous_cpu_system_time = snapshot.cpu_system_time;
        state.previous_fds_open = snapshot.fds_open;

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
    fd_increase: i64,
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
