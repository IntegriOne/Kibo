//! Dynamic system RAM budget (up to 80% of total physical RAM), automatic
//! LZ4 payload compression helpers, and body truncation footer formatting for
//! the proxy and repeater engines.
use std::sync::OnceLock;

/// Maximum share of total physical RAM the proxy may use before aggressively
/// compressing or throttling queued traffic.
pub const RAM_BUDGET_PERCENT: u64 = 80;

/// Hard upper bound for captured HTTP request and response bodies (10 GiB).
pub const MAX_BODY_LIMIT: u64 = 10 * 1024 * 1024 * 1024;

/// Minimum in-memory body capture floor so normal requests still succeed even
/// on low-RAM machines or under temporary memory pressure (16 MiB).
pub const MIN_BODY_CAPTURE_FLOOR: u64 = 16 * 1024 * 1024;

/// Payloads smaller than this threshold are left uncompressed to avoid wasted CPU.
pub const COMPRESS_MIN_BYTES: usize = 512;

/// Fallback total RAM assumption when OS memory queries fail (8 GiB).
const FALLBACK_TOTAL_RAM_BYTES: u64 = 8 * 1024 * 1024 * 1024;

/// Footer prefix appended to bodies truncated at the configured or RAM limit.
pub const TRUNCATED_MARKER_PREFIX: &str = "[... TRUNCATED: body exceeded limit of ";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum MemoryPressure {
    /// Below 60% of total RAM (plenty of headroom).
    Normal,
    /// Between 60% and 75% of total RAM (start compressing queued payloads).
    Elevated,
    /// At or above 75% of total RAM (compress aggressively and apply backpressure).
    High,
}

static TOTAL_RAM_CACHE: OnceLock<u64> = OnceLock::new();

/// Total physical RAM installed on the host machine (cached on first query).
pub fn total_system_ram_bytes() -> u64 {
    *TOTAL_RAM_CACHE.get_or_init(|| {
        let detected = query_total_ram_bytes();
        if detected >= 256 * 1024 * 1024 {
            detected
        } else {
            FALLBACK_TOTAL_RAM_BYTES
        }
    })
}

/// 80% of total physical system RAM.
pub fn ram_budget_bytes() -> u64 {
    total_system_ram_bytes().saturating_mul(RAM_BUDGET_PERCENT) / 100
}

/// Currently available physical RAM on the host (best-effort cross-platform).
pub fn available_system_ram_bytes() -> u64 {
    let total = total_system_ram_bytes();
    query_available_ram_bytes(total).min(total)
}

/// Current process resident memory usage in bytes (best-effort cross-platform).
pub fn process_rss_bytes() -> u64 {
    query_process_rss_bytes()
}

/// Snapshot of system memory pressure relative to the 80% budget.
pub fn memory_pressure() -> MemoryPressure {
    let total = total_system_ram_bytes();
    if total == 0 {
        return MemoryPressure::Normal;
    }
    let avail = available_system_ram_bytes();
    let used = total.saturating_sub(avail);
    let rss = process_rss_bytes();
    let effective_used = used.max(rss);
    let pct = effective_used.saturating_mul(100) / total;
    if pct >= 75 {
        MemoryPressure::High
    } else if pct >= 60 {
        MemoryPressure::Elevated
    } else {
        MemoryPressure::Normal
    }
}

/// Safe in-memory capture limit bounded by both `hard_cap` (e.g. 10 GiB) and
/// the remaining headroom inside the 80% RAM budget, with a 16 MiB floor.
pub fn effective_body_capture_limit(hard_cap: u64) -> usize {
    let budget = ram_budget_bytes();
    let avail = available_system_ram_bytes();
    let rss = process_rss_bytes();
    let budget_left = budget.saturating_sub(rss);
    // Keep at least 20% of system RAM free for the OS and UI.
    let reserve = total_system_ram_bytes().saturating_sub(budget);
    let os_headroom = avail.saturating_sub(reserve);
    let safe = budget_left
        .min(os_headroom)
        .max(MIN_BODY_CAPTURE_FLOOR.min(hard_cap))
        .min(hard_cap);
    usize::try_from(safe).unwrap_or(usize::MAX)
}

/// Format byte counts cleanly for truncation markers and metrics.
pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let value = bytes as f64;
    if value >= GIB {
        let g = value / GIB;
        if (g - g.round()).abs() < 0.05 {
            format!("{} GiB", g.round() as u64)
        } else {
            format!("{g:.1} GiB")
        }
    } else if value >= MIB {
        let m = value / MIB;
        if (m - m.round()).abs() < 0.05 {
            format!("{} MiB", m.round() as u64)
        } else {
            format!("{m:.1} MiB")
        }
    } else if value >= KIB {
        format!("{:.1} KiB", value / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Build the truncation notice appended at the bottom of oversized bodies.
pub fn truncation_marker(limit: u64, actual: Option<u64>) -> String {
    let limit_label = format_bytes(limit);
    match actual {
        Some(total) => format!(
            "\r\n\r\n{TRUNCATED_MARKER_PREFIX}{limit_label} (actual: {}, {} bytes) ...]",
            format_bytes(total),
            total
        ),
        None => format!("\r\n\r\n{TRUNCATED_MARKER_PREFIX}{limit_label} ...]"),
    }
}

/// Append a truncation footer marker to `body` (keeps existing captured prefix).
pub fn append_truncation_marker(body: &mut Vec<u8>, limit: u64, actual: Option<u64>) {
    let marker = truncation_marker(limit, actual);
    body.extend_from_slice(marker.as_bytes());
}

/// Fast safe pure-Rust LZ4 block compression. Returns `Some(compressed)` only
/// when the output is at least 10% smaller than the input.
pub fn compress_bytes(input: &[u8]) -> Option<Vec<u8>> {
    if input.len() < COMPRESS_MIN_BYTES {
        return None;
    }
    let compressed = lz4_flex::block::compress_prepend_size(input);
    if compressed.len() < input.len().saturating_mul(9) / 10 {
        Some(compressed)
    } else {
        None
    }
}

/// Bounded LZ4 decompression. Validates the prepended uncompressed length
/// against `max_out` before allocating.
pub fn decompress_bytes(compressed: &[u8], max_out: usize) -> Option<Vec<u8>> {
    if compressed.len() < 4 {
        return None;
    }
    let declared = u32::from_le_bytes([compressed[0], compressed[1], compressed[2], compressed[3]])
        as usize;
    if declared > max_out {
        return None;
    }
    let out = lz4_flex::block::decompress_size_prepended(compressed).ok()?;
    (out.len() <= max_out).then_some(out)
}

#[cfg(windows)]
fn query_memory_status() -> Option<windows_sys::Win32::System::SystemInformation::MEMORYSTATUSEX> {
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    // SAFETY: MEMORYSTATUSEX is a plain C struct initialized to zero with dwLength set.
    let mut status: MEMORYSTATUSEX = unsafe { std::mem::zeroed() };
    status.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
    let ok = unsafe { GlobalMemoryStatusEx(&mut status) };
    (ok != 0).then_some(status)
}

#[cfg(windows)]
fn query_total_ram_bytes() -> u64 {
    query_memory_status().map_or(FALLBACK_TOTAL_RAM_BYTES, |s| s.ullTotalPhys)
}

#[cfg(windows)]
fn query_available_ram_bytes(total: u64) -> u64 {
    query_memory_status().map_or(total / 2, |s| s.ullAvailPhys)
}

#[cfg(windows)]
fn query_process_rss_bytes() -> u64 {
    use windows_sys::Win32::System::{
        ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS},
        Threading::GetCurrentProcess,
    };
    // SAFETY: PROCESS_MEMORY_COUNTERS is a plain C struct initialized with cb set.
    let mut counters: PROCESS_MEMORY_COUNTERS = unsafe { std::mem::zeroed() };
    counters.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
    let ok = unsafe {
        GetProcessMemoryInfo(
            GetCurrentProcess(),
            &mut counters,
            std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        )
    };
    if ok != 0 {
        counters.WorkingSetSize as u64
    } else {
        0
    }
}

#[cfg(unix)]
fn query_total_ram_bytes() -> u64 {
    // SAFETY: sysconf with standard POSIX constants has no preconditions.
    let pages = unsafe { libc::sysconf(libc::_SC_PHYS_PAGES) };
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGE_SIZE) };
    if pages > 0 && page_size > 0 {
        (pages as u64).saturating_mul(page_size as u64)
    } else {
        FALLBACK_TOTAL_RAM_BYTES
    }
}

#[cfg(target_os = "linux")]
fn query_available_ram_bytes(total: u64) -> u64 {
    if let Ok(meminfo) = std::fs::read_to_string("/proc/meminfo") {
        for line in meminfo.lines() {
            if let Some(rest) = line.strip_prefix("MemAvailable:") {
                let kib = rest
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse::<u64>().ok());
                if let Some(kib) = kib {
                    return kib.saturating_mul(1024);
                }
            }
        }
    }
    // SAFETY: sysconf query with valid POSIX constants.
    let pages = unsafe { libc::sysconf(libc::_SC_AVPHYS_PAGES) };
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGE_SIZE) };
    if pages > 0 && page_size > 0 {
        (pages as u64).saturating_mul(page_size as u64)
    } else {
        total / 2
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn query_available_ram_bytes(total: u64) -> u64 {
    let rss = query_process_rss_bytes();
    total.saturating_sub(rss)
}

#[cfg(target_os = "linux")]
fn query_process_rss_bytes() -> u64 {
    let Ok(statm) = std::fs::read_to_string("/proc/self/statm") else {
        return 0;
    };
    let resident_pages = statm
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    // SAFETY: sysconf query with valid POSIX constant.
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGE_SIZE) };
    if page_size > 0 {
        resident_pages.saturating_mul(page_size as u64)
    } else {
        0
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn query_process_rss_bytes() -> u64 {
    // SAFETY: rusage is zero-initialized plain C struct passed to getrusage.
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) };
    if rc != 0 {
        return 0;
    }
    #[cfg(target_os = "macos")]
    {
        usage.ru_maxrss.max(0) as u64
    }
    #[cfg(not(target_os = "macos"))]
    {
        (usage.ru_maxrss.max(0) as u64).saturating_mul(1024)
    }
}

#[cfg(not(any(windows, unix)))]
fn query_total_ram_bytes() -> u64 {
    FALLBACK_TOTAL_RAM_BYTES
}

#[cfg(not(any(windows, unix)))]
fn query_available_ram_bytes(total: u64) -> u64 {
    total / 2
}

#[cfg(not(any(windows, unix)))]
fn query_process_rss_bytes() -> u64 {
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ram_budget_is_eighty_percent_of_positive_total() {
        let total = total_system_ram_bytes();
        let budget = ram_budget_bytes();
        assert!(total >= 256 * 1024 * 1024);
        assert_eq!(budget, total.saturating_mul(80) / 100);
        assert!(effective_body_capture_limit(MAX_BODY_LIMIT) >= MIN_BODY_CAPTURE_FLOOR as usize);
    }

    #[test]
    fn compress_and_decompress_round_trips_compressible_payload() {
        let sample = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
            .repeat(64)
            .into_bytes();
        let compressed = compress_bytes(&sample).expect("repetitive text compresses well");
        assert!(compressed.len() < sample.len() / 2);
        let restored = decompress_bytes(&compressed, sample.len()).unwrap();
        assert_eq!(restored, sample);
    }

    #[test]
    fn compress_skips_tiny_and_incompressible_payloads() {
        assert!(compress_bytes(b"tiny").is_none());
        // Pseudo-random bytes do not shrink by 10%.
        let mut x: u32 = 0x1234_5678;
        let noise: Vec<u8> = (0..2048)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                (x & 0xff) as u8
            })
            .collect();
        assert!(compress_bytes(&noise).is_none());
    }

    #[test]
    fn append_truncation_marker_writes_footer_with_human_limit() {
        let mut body = b"hello world".to_vec();
        append_truncation_marker(&mut body, MAX_BODY_LIMIT, Some(MAX_BODY_LIMIT + 42));
        let text = String::from_utf8(body).unwrap();
        assert!(text.starts_with("hello world\r\n\r\n"));
        assert!(text.contains(TRUNCATED_MARKER_PREFIX));
        assert!(text.contains("10 GiB"));
        assert!(text.ends_with("...]"));
    }
}
