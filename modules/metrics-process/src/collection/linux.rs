use ferron_core::cast::u64_to_f64;
use procfs::WithCurrentSystemInfo;

use super::ProcessStateSnapshot;

pub(super) fn read_process_state() -> Option<ProcessStateSnapshot> {
    let process = match procfs::process::Process::myself() {
        Ok(s) => s,
        Err(e) => {
            ferron_core::log_debug!("Failed to read process stats: {}", e);
            return None;
        }
    };
    let stat = match process.stat() {
        Ok(s) => s,
        Err(e) => {
            ferron_core::log_debug!("Failed to read process stats: {}", e);
            return None;
        }
    };

    let tps = u64_to_f64(procfs::ticks_per_second());
    Some(ProcessStateSnapshot {
        cpu_user_time: u64_to_f64(stat.utime) / tps,
        cpu_system_time: u64_to_f64(stat.stime) / tps,
        rss: stat.rss_bytes().get(),
        vms: stat.vsize,
        fds_open: Some(process.fd_count().unwrap_or(0)),
    })
}
