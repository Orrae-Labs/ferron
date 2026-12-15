use ferron_core::cast::u64_to_f64;
use windows::Win32::Foundation::{FILETIME, HANDLE};
use windows::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};

use super::ProcessStateSnapshot;

fn filetime_to_seconds(ft: FILETIME) -> f64 {
    let total_100ns = u64::from(ft.dwHighDateTime) << 32 | u64::from(ft.dwLowDateTime);
    u64_to_f64(total_100ns) / 10_000_000.0
}

pub(super) fn read_process_state() -> Option<ProcessStateSnapshot> {
    // SAFETY: `GetCurrentProcess` takes no arguments and returns a pseudo
    // handle for the calling process; it cannot fail and needs no cleanup.
    #[expect(unsafe_code, reason = "Win32 FFI call; no safe wrapper exists")]
    let process_handle: HANDLE = unsafe { GetCurrentProcess() };

    let mut creation_time = FILETIME::default();
    let mut exit_time = FILETIME::default();
    let mut kernel_time = FILETIME::default();
    let mut user_time = FILETIME::default();

    // SAFETY: `process_handle` is the current-process pseudo handle, which is
    // always valid, and each out pointer is a live, writable local `FILETIME`
    // that outlives the call.
    #[expect(unsafe_code, reason = "Win32 FFI call; no safe wrapper exists")]
    let times_result = unsafe {
        GetProcessTimes(
            process_handle,
            &raw mut creation_time,
            &raw mut exit_time,
            &raw mut kernel_time,
            &raw mut user_time,
        )
    };
    if let Err(e) = times_result {
        ferron_core::log_debug!("GetProcessTimes failed: {}", e);
        return None;
    }

    let user_seconds = filetime_to_seconds(user_time);
    let kernel_seconds = filetime_to_seconds(kernel_time);

    let Ok(pmc_size) = u32::try_from(std::mem::size_of::<PROCESS_MEMORY_COUNTERS>()) else {
        // The struct is a few dozen bytes, so this branch is never taken.
        ferron_core::log_debug!("PROCESS_MEMORY_COUNTERS size does not fit in u32");
        return None;
    };
    let mut pmc = PROCESS_MEMORY_COUNTERS::default();
    // SAFETY: `process_handle` is the current-process pseudo handle, `pmc` is a
    // live, writable `PROCESS_MEMORY_COUNTERS`, and `pmc_size` is its exact size.
    #[expect(unsafe_code, reason = "Win32 FFI call; no safe wrapper exists")]
    let memory_result = unsafe { GetProcessMemoryInfo(process_handle, &raw mut pmc, pmc_size) };
    if let Err(e) = memory_result {
        ferron_core::log_debug!("GetProcessMemoryInfo failed: {}", e);
        return None;
    }

    Some(ProcessStateSnapshot {
        cpu_user_time: user_seconds,
        cpu_system_time: kernel_seconds,
        rss: u64::try_from(pmc.WorkingSetSize).unwrap_or(u64::MAX),
        vms: u64::try_from(pmc.PagefileUsage).unwrap_or(u64::MAX),
        fds_open: None,
    })
}
