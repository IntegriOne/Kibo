#[cfg(windows)]
pub fn memory() -> Option<(u64, u64)> {
    use windows_sys::Win32::System::{
        ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS},
        SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX},
        Threading::GetCurrentProcess,
    };
    let mut counters = PROCESS_MEMORY_COUNTERS::default();
    let mut status = MEMORYSTATUSEX {
        dwLength: size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    // SAFETY: Both structures live through these synchronous calls. The process
    // pseudo-handle refers to this app and does not require CloseHandle.
    unsafe {
        if GlobalMemoryStatusEx(&mut status) == 0
            || K32GetProcessMemoryInfo(
                GetCurrentProcess(),
                &mut counters,
                size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
            ) == 0
        {
            return None;
        }
    }
    Some((counters.WorkingSetSize as u64, status.ullTotalPhys))
}
#[cfg(target_os = "linux")]
pub fn memory() -> Option<(u64, u64)> {
    fn bytes(path: &str, key: &str) -> Option<u64> {
        let text = std::fs::read_to_string(path).ok()?;
        let value = text.lines().find_map(|line| line.strip_prefix(key))?;
        value
            .split_whitespace()
            .next()?
            .parse::<u64>()
            .ok()?
            .checked_mul(1024)
    }
    Some((
        bytes("/proc/self/status", "VmRSS:")?,
        bytes("/proc/meminfo", "MemTotal:")?,
    ))
}

#[cfg(target_os = "macos")]
pub fn memory() -> Option<(u64, u64)> {
    let mut total = 0_u64;
    let mut bytes = size_of::<u64>();
    let mut info = std::mem::MaybeUninit::<libc::proc_taskinfo>::uninit();
    let len = size_of::<libc::proc_taskinfo>() as libc::c_int;
    // SAFETY: Both calls write to local buffers with the supplied byte
    // capacities. Read task info only after receiving the complete record.
    unsafe {
        if libc::sysctlbyname(
            c"hw.memsize".as_ptr(),
            (&raw mut total).cast(),
            &mut bytes,
            std::ptr::null_mut(),
            0,
        ) != 0
            || bytes != size_of::<u64>()
            || libc::proc_pidinfo(
                std::process::id() as libc::c_int,
                libc::PROC_PIDTASKINFO,
                0,
                info.as_mut_ptr().cast(),
                len,
            ) != len
        {
            return None;
        }
        Some((info.assume_init().pti_resident_size, total))
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
pub fn memory() -> Option<(u64, u64)> {
    None
}

#[cfg(all(test, any(windows, target_os = "linux", target_os = "macos")))]
#[test]
fn reports_process_and_physical_bytes() {
    let (resident, total) = memory().expect("desktop memory counters");
    assert!(resident > 0 && total > 0);
}
