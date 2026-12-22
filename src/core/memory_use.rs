//! Local process-tree memory accounting from core.MemoryUse.
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::collections::HashMap;
use std::{
    collections::HashSet,
    fs, io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, mpsc},
    thread,
    time::Duration,
};

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reading {
    pub app: u64,
    pub engine: u64,
    pub others: u64,
    pub data: u64,
    pub machine: u64,
    pub available: u64,
    pub whole: bool,
}

impl Reading {
    pub fn total(&self) -> u64 {
        self.app
            .saturating_add(self.engine)
            .saturating_add(self.others)
            .saturating_add(self.data)
    }
}

/// Reads the named `kB` entry from a `/proc` file and returns bytes.
pub fn field(file: &Path, name: &str) -> Option<u64> {
    let text = fs::read_to_string(file).ok()?;
    text.lines()
        .find_map(|line| line.strip_prefix(name))?
        .split_whitespace()
        .next()?
        .parse::<u64>()
        .ok()?
        .checked_mul(1024)
}

#[cfg(windows)]
fn windows_process_memory(pid: u32) -> Option<u64> {
    use windows_sys::Win32::{
        Foundation::CloseHandle,
        System::{
            ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS},
            Threading::{GetCurrentProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION},
        },
    };

    struct OwnedHandle(windows_sys::Win32::Foundation::HANDLE);
    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: OwnedHandle owns the kernel handle returned by OpenProcess.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    let me = std::process::id();
    let owned;
    let handle = if pid == me {
        // SAFETY: GetCurrentProcess returns a pseudo-handle valid for the current process.
        unsafe { GetCurrentProcess() }
    } else {
        // SAFETY: Query-limited handle requires no special privilege for child processes.
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if h.is_null() {
            return None;
        }
        owned = OwnedHandle(h);
        owned.0
    };

    let mut counters = PROCESS_MEMORY_COUNTERS::default();
    // SAFETY: `counters` is a valid out-parameter of size `size_of::<PROCESS_MEMORY_COUNTERS>()`.
    let ok = unsafe {
        K32GetProcessMemoryInfo(
            handle,
            &mut counters,
            std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        )
    };
    if ok == 0 {
        return None;
    }
    Some(counters.WorkingSetSize as u64)
}

#[cfg(windows)]
fn windows_machine_memory() -> Option<(u64, u64)> {
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    let mut status = MEMORYSTATUSEX {
        dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    // SAFETY: `status.dwLength` is initialized to the exact struct size.
    if unsafe { GlobalMemoryStatusEx(&mut status) } == 0 {
        return None;
    }
    Some((status.ullTotalPhys, status.ullAvailPhys))
}

#[cfg(target_os = "macos")]
fn ps_processes() -> HashMap<u32, (Option<u32>, u64)> {
    let mut out = HashMap::new();
    let Ok(output) = std::process::Command::new("ps")
        .args(["-A", "-o", "pid=,ppid=,rss="])
        .output()
    else {
        return out;
    };
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let mut parts = line.split_whitespace();
        let (Some(pid), Some(ppid), Some(rss)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        if let (Ok(pid), Ok(ppid), Ok(kb)) = (pid.parse(), ppid.parse(), rss.parse::<u64>()) {
            out.insert(pid, (Some(ppid), kb.saturating_mul(1024)));
        }
    }
    out
}

#[cfg(target_os = "linux")]
fn proc_processes() -> HashMap<u32, (Option<u32>, u64)> {
    let mut out = HashMap::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return out;
    };
    for entry in entries.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let dir = entry.path();
        let mem = field(&dir.join("smaps_rollup"), "Pss:")
            .or_else(|| field(&dir.join("status"), "VmRSS:"))
            .unwrap_or(0);
        let ppid = fs::read_to_string(dir.join("status"))
            .ok()
            .and_then(|text| {
                text.lines()
                    .find_map(|line| line.strip_prefix("PPid:"))
                    .and_then(|rest| rest.trim().parse::<u32>().ok())
            });
        out.insert(pid, (ppid, mem));
    }
    out
}

/// Returns `(total_physical_bytes, available_bytes)` when reported by the OS.
pub fn machine() -> (u64, u64) {
    #[cfg(target_os = "linux")]
    {
        let info = Path::new("/proc/meminfo");
        if let Some(total) = field(info, "MemTotal:") {
            return (total, field(info, "MemAvailable:").unwrap_or(0));
        }
    }
    #[cfg(windows)]
    {
        if let Some(pair) = windows_machine_memory() {
            return pair;
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = std::process::Command::new("sysctl")
            .args(["-n", "hw.memsize"])
            .output()
            && let Ok(total) = String::from_utf8_lossy(&out.stdout).trim().parse::<u64>()
        {
            return (total, 0);
        }
    }
    (0, 0)
}

/// Returns `true` when `dir` lives on an in-memory filesystem (`tmpfs` or `ramfs`).
#[cfg(target_os = "linux")]
pub fn in_memory(dir: &Path) -> bool {
    let Ok(target) = fs::canonicalize(dir) else {
        return false;
    };
    let Ok(mounts) = fs::read_to_string("/proc/mounts") else {
        return false;
    };
    let mut best: Option<(usize, &str)> = None;
    for line in mounts.lines() {
        let mut fields = line.split_whitespace();
        let (_dev, Some(mount_point), Some(fs_type)) =
            (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let mount_path = Path::new(mount_point);
        if target.starts_with(mount_path) {
            let depth = mount_point.len();
            if best.as_ref().is_none_or(|(best_len, _)| depth >= *best_len) {
                best = Some((depth, fs_type));
            }
        }
    }
    matches!(best, Some((_, "tmpfs" | "ramfs")))
}

#[cfg(not(target_os = "linux"))]
pub fn in_memory(_dir: &Path) -> bool {
    false
}

/// Recursively sums regular file sizes inside `dir`.
pub fn size(dir: &Path) -> u64 {
    let mut total = 0u64;
    let mut work = vec![dir.to_owned()];
    while let Some(path) = work.pop() {
        let Ok(m) = fs::symlink_metadata(&path) else {
            continue;
        };
        if m.is_file() {
            total = total.saturating_add(m.len());
        }
        if m.is_dir()
            && let Ok(children) = fs::read_dir(&path)
        {
            work.extend(children.flatten().map(|child| child.path()));
        }
    }
    total
}

#[derive(Default, Clone)]
pub struct Engine {
    pub pid: Option<u32>,
    pub data: Option<PathBuf>,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn descendants(root: u32, children: &HashMap<u32, Vec<u32>>) -> HashSet<u32> {
    let mut seen = HashSet::new();
    let mut work = vec![root];
    while let Some(pid) = work.pop() {
        if !seen.insert(pid) {
            continue;
        }
        if let Some(kids) = children.get(&pid) {
            work.extend(kids);
        }
    }
    seen
}

/// Reads process-tree memory usage, falling back to `allocator_bytes` if the OS
/// does not expose process metrics.
pub fn read(engine: &Engine, allocator_bytes: u64) -> Reading {
    let me = std::process::id();
    #[cfg(target_os = "linux")]
    let processes = proc_processes();
    #[cfg(target_os = "macos")]
    let processes = ps_processes();

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let (app, ours, engine_tree, mem_of): (
        u64,
        HashSet<u32>,
        HashSet<u32>,
        Box<dyn Fn(u32) -> u64>,
    ) = {
        let Some(&(_, app)) = processes.get(&me) else {
            return Reading {
                app: allocator_bytes,
                ..Default::default()
            };
        };
        let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
        for (&pid, &(ppid, _)) in &processes {
            if let Some(parent) = ppid
                && parent != 0
            {
                children.entry(parent).or_default().push(pid);
            }
        }
        let mut ours = descendants(me, &children);
        ours.remove(&me);
        let mut engine_tree = engine
            .pid
            .filter(|&pid| pid != 0)
            .map(|pid| descendants(pid, &children))
            .unwrap_or_default();
        engine_tree.remove(&me);
        let mem_of = Box::new(|pid| processes.get(&pid).map_or(0, |&(_, mem)| mem));
        (app, ours, engine_tree, mem_of)
    };

    #[cfg(windows)]
    let (app, ours, engine_tree, mem_of): (u64, HashSet<u32>, HashSet<u32>, fn(u32) -> u64) = {
        let Some(app) = windows_process_memory(me) else {
            return Reading {
                app: allocator_bytes,
                ..Default::default()
            };
        };
        let ours = HashSet::new();
        let mut engine_tree = HashSet::new();
        if let Some(pid) = engine.pid.filter(|&pid| pid != 0 && pid != me) {
            engine_tree.insert(pid);
        }
        (app, ours, engine_tree, |pid| {
            windows_process_memory(pid).unwrap_or(0)
        })
    };

    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = (me, engine);
        return Reading {
            app: allocator_bytes,
            ..Default::default()
        };
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    {
        let (machine, available) = machine();
        let mut reading = Reading {
            app,
            machine,
            available,
            whole: true,
            ..Default::default()
        };
        for &pid in ours.union(&engine_tree) {
            let bytes = mem_of(pid);
            if engine_tree.contains(&pid) {
                reading.engine = reading.engine.saturating_add(bytes);
            } else {
                reading.others = reading.others.saturating_add(bytes);
            }
        }
        if let Some(dir) = engine.data.as_deref().filter(|p| in_memory(p)) {
            reading.data = size(dir);
        }
        reading
    }
}

struct Sampler {
    stop: mpsc::Sender<()>,
    worker: thread::JoinHandle<()>,
}

pub struct MemoryUse {
    engine: Arc<Mutex<Engine>>,
    heap: Arc<dyn Fn() -> u64 + Send + Sync>,
    last: Arc<Mutex<Option<Reading>>>,
    sampler: Option<Sampler>,
}

impl MemoryUse {
    pub fn new(allocator_bytes: impl Fn() -> u64 + Send + Sync + 'static) -> Self {
        Self {
            engine: Default::default(),
            heap: Arc::new(allocator_bytes),
            last: Default::default(),
            sampler: None,
        }
    }

    pub fn engine(&self, engine: Engine) {
        *self.engine.lock().unwrap_or_else(|e| e.into_inner()) = engine;
    }

    pub fn latest(&mut self) -> io::Result<Reading> {
        if self.sampler.is_none() {
            let engine = self.engine.clone();
            let last = self.last.clone();
            let heap = self.heap.clone();
            let sample = move || {
                let target = engine.lock().unwrap_or_else(|e| e.into_inner()).clone();
                let now = read(&target, heap());
                *last.lock().unwrap_or_else(|e| e.into_inner()) = Some(now);
            };
            sample();
            let (stop, rx) = mpsc::channel();
            let worker = crate::core::resource_pool::spawn_managed(
                crate::core::resource_pool::ThreadClass::Service,
                "memory-use",
                move || {
                    while let Err(mpsc::RecvTimeoutError::Timeout) =
                        rx.recv_timeout(Duration::from_secs(3))
                    {
                        sample();
                    }
                })?;
            self.sampler = Some(Sampler { stop, worker });
        }
        Ok(self
            .last
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .unwrap_or_default())
    }
}

impl Drop for MemoryUse {
    fn drop(&mut self) {
        if let Some(sampler) = self.sampler.take() {
            let _ = sampler.stop.send(());
            let _ = sampler.worker.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reading_total_sums_all_four_parts() {
        let r = Reading {
            app: 800,
            engine: 2100,
            others: 150,
            data: 370,
            machine: 64000,
            available: 58000,
            whole: true,
        };
        assert_eq!(r.total(), 3420);
    }

    #[test]
    fn field_reads_named_proc_line_in_bytes() {
        let f = tempfile::NamedTempFile::new().unwrap();
        fs::write(
            f.path(),
            "Rss:              2048 kB\nPss:               1024 kB\nPss_Dirty:          512 kB\n",
        )
        .unwrap();
        assert_eq!(field(f.path(), "Pss:"), Some(1024 * 1024));
        assert_eq!(field(f.path(), "Swap:"), None);
        assert_eq!(field(Path::new("/nonexistent/none/memuse"), "Pss:"), None);
    }

    #[test]
    fn size_sums_files_recursively() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("a"), vec![0u8; 1000]).unwrap();
        let sub = dir.path().join("sub");
        fs::create_dir(&sub).unwrap();
        fs::write(sub.join("b"), vec![0u8; 500]).unwrap();
        assert_eq!(size(dir.path()), 1500);
    }

    #[test]
    fn read_reports_process_and_machine_memory_on_supported_os() {
        if !cfg!(any(windows, target_os = "macos")) && !Path::new("/proc/self/status").exists() {
            return;
        }
        let r = read(&Engine::default(), 0);
        assert!(r.whole);
        assert!(r.app > 0, "expected non-zero process share, got {}", r.app);
        assert!(r.machine >= r.available && r.machine > 0);
    }
}
