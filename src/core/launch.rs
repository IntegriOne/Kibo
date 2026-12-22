//! Startup settings and optional local metrics from core.Launch.
use super::{debug, memory_use, private_files, settings::Settings};
use chrono::Local;
use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, mpsc},
    thread,
    time::Duration,
};

pub const TEMP_MODE: &str = "temp.mode";
pub const TEMP_DIR: &str = "temp.dir";
pub const MEMORY_MODE: &str = "perf.memory.mode";
pub const MEMORY_MB: &str = "perf.memory.mb";
pub const LOG_LOCAL: &str = "perf.logLocal";
pub const LOG_DIR: &str = "perf.logDir";
pub const MEMORY_FILE: &str = "memory-mb";

#[derive(Clone)]
pub struct TempDir {
    pub path: PathBuf,
    pub custom: bool,
}
impl TempDir {
    /// Explicit directories avoid changing the process environment while other threads run.
    pub fn configure(&self, child: &mut Command) {
        if self.custom {
            for name in ["TEMP", "TMP", "TMPDIR"] {
                child.env(name, &self.path);
            }
        }
    }
    pub fn file(&self) -> io::Result<tempfile::NamedTempFile> {
        tempfile::NamedTempFile::new_in(&self.path)
    }
}
pub fn apply_temp_dir(s: &Settings) -> TempDir {
    if s.get(TEMP_MODE, "default") == "custom" {
        let value = s.get(TEMP_DIR, "");
        let dir = value.trim();
        if !dir.is_empty() {
            let prepare = || -> io::Result<PathBuf> {
                let path = std::path::absolute(dir)?;
                fs::create_dir_all(&path)?;
                tempfile::NamedTempFile::new_in(&path)?.close()?;
                Ok(path)
            };
            match prepare() {
                Ok(path) => return TempDir { path, custom: true },
                Err(e) => debug::log(&format!(
                    "Unable to use temporary files location {dir} ({e}). Using default."
                )),
            }
        }
    }
    TempDir {
        path: std::env::temp_dir(),
        custom: false,
    }
}
pub fn half_of_system_memory_mb(fallback_bytes: u64) -> u64 {
    match memory_use::machine().0 {
        0 => fallback_bytes >> 20,
        bytes => bytes >> 21,
    }
}
/// The target directory is the application home, normally ~/.kibo.
pub fn write_memory_file(settings: &Settings, app_home: &Path) -> io::Result<u32> {
    let path = app_home.join(MEMORY_FILE);
    let value = if settings.get(MEMORY_MODE, "half") == "custom" {
        settings.get_int(MEMORY_MB, 0)
    } else {
        0
    };
    if value == 0 {
        match fs::remove_file(path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => return Ok(0),
        }
    }
    let mb = value.max(256) as u32;
    fs::create_dir_all(app_home)?;
    private_files::write_bytes(&path, format!("{mb}\n").as_bytes())?;
    Ok(mb)
}
pub fn memory_file_mb(app_home: &Path) -> u32 {
    fs::read_to_string(app_home.join(MEMORY_FILE))
        .ok()
        .and_then(|s| s.trim().parse::<i32>().ok())
        .filter(|&mb| mb >= 256)
        .unwrap_or(0) as u32
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Metrics {
    pub heap_used: u64,
    pub heap_max: u64,
    pub threads: usize,
    pub history_items: usize,
    pub issues: usize,
    pub tasks: usize,
}
pub fn log_performance(
    settings: &Settings,
    app_home: &Path,
    read: impl FnOnce() -> Metrics,
) -> io::Result<Option<PathBuf>> {
    if !settings.get_bool(LOG_LOCAL, false) {
        return Ok(None);
    }
    let selected = settings.get(LOG_DIR, &app_home.join("logs").to_string_lossy());
    if selected.trim().is_empty() {
        return Ok(None);
    }
    let dir = Path::new(selected.trim());
    let now = Local::now();
    let metrics = read();
    fs::create_dir_all(dir)?;
    let path = dir.join(format!("performance-{}.log", now.date_naive()));
    let mut options = OpenOptions::new();
    options.append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut out = options.open(&path)?;
    writeln!(
        out,
        "{}\theap_used_mb={}\theap_max_mb={}\tthreads={}\thistory_items={}\tissues={}\ttasks={}",
        now.format("%Y-%m-%dT%H:%M:%S"),
        metrics.heap_used >> 20,
        metrics.heap_max >> 20,
        metrics.threads,
        metrics.history_items,
        metrics.issues,
        metrics.tasks
    )?;
    Ok(Some(path))
}
#[derive(Default)]
pub struct PerformanceLog {
    worker: Option<(mpsc::Sender<()>, thread::JoinHandle<()>)>,
}
impl PerformanceLog {
    pub fn start(
        &mut self,
        settings: Arc<Settings>,
        app_home: PathBuf,
        read: impl Fn() -> Metrics + Send + 'static,
    ) -> io::Result<()> {
        if self.worker.is_some() {
            return Ok(());
        }
        let (stop, rx) = mpsc::channel();
        let worker = crate::core::resource_pool::spawn_managed(
            crate::core::resource_pool::ThreadClass::Service,
            "performance-log",
            move || {
                while let Err(mpsc::RecvTimeoutError::Timeout) =
                    rx.recv_timeout(Duration::from_secs(60))
                {
                    if let Err(e) = log_performance(&settings, &app_home, &read) {
                        debug::error("could not write the performance log", Some(&e));
                    }
                }
            })?;
        self.worker = Some((stop, worker));
        Ok(())
    }
}
impl Drop for PerformanceLog {
    fn drop(&mut self) {
        if let Some((stop, worker)) = self.worker.take() {
            let _ = stop.send(());
            let _ = worker.join();
        }
    }
}
