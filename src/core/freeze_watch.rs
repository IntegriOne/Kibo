//! Window responsiveness monitor from core.FreezeWatch.
use super::{debug, private_files};
use chrono::Local;
use std::{
    collections::HashMap,
    fmt::Write,
    io,
    panic::Location,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    thread::{self, ThreadId},
    time::{Duration, Instant},
};

pub const BEAT_MS: u64 = 1000;
pub const CHECK_MS: u64 = 2000;
pub const STUCK_MS: u64 = 6000;
pub fn stuck(now: u64, last_beat: u64, last_check: u64) -> bool {
    now.saturating_sub(last_check) <= CHECK_MS * 3 && now.saturating_sub(last_beat) >= STUCK_MS
}

type Site = &'static Location<'static>;
#[derive(Clone)]
struct Trace {
    label: &'static str,
    frames: Vec<(u64, Site)>,
}
struct State {
    ui: ThreadId,
    start: Instant,
    beat: AtomicU64,
    next: AtomicU64,
    threads: Mutex<HashMap<ThreadId, Trace>>,
}
impl State {
    fn now(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }
}

/// Only static code locations and role names can enter a diagnostic.
#[derive(Clone)]
pub struct Locations(Arc<State>);
pub struct Frame {
    state: Arc<State>,
    id: ThreadId,
    token: u64,
}
impl Locations {
    #[track_caller]
    pub fn enter(&self, role: &'static str) -> Frame {
        let id = thread::current().id();
        let token = self.0.next.fetch_add(1, Ordering::Relaxed);
        let mut traces = self.0.threads.lock().unwrap_or_else(|e| e.into_inner());
        traces
            .entry(id)
            .or_insert_with(|| Trace {
                label: role,
                frames: vec![],
            })
            .frames
            .push((token, Location::caller()));
        Frame {
            state: self.0.clone(),
            id,
            token,
        }
    }
}
impl Drop for Frame {
    fn drop(&mut self) {
        let mut traces = self.state.threads.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(trace) = traces.get_mut(&self.id) {
            trace.frames.retain(|(token, _)| *token != self.token);
            if trace.frames.is_empty() {
                traces.remove(&self.id);
            }
        }
    }
}
fn report(state: &State, elapsed: u64) -> String {
    let mut out = format!(
        "The window was unresponsive for {} seconds or more.\nKibo {}, Rust\n\n",
        elapsed / 1000,
        env!("CARGO_PKG_VERSION")
    );
    let mut traces = match state.threads.try_lock() {
        Ok(guard) => guard.clone(),
        Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner().clone(),
        Err(std::sync::TryLockError::WouldBlock) => {
            out.push_str("Thread locations unavailable during an update.\n");
            return out;
        }
    };
    traces.entry(state.ui).or_insert_with(|| Trace {
        label: "Window",
        frames: Vec::new(),
    });
    let mut traces: Vec<_> = traces.into_iter().collect();
    traces.sort_by_key(|(id, t)| (*id != state.ui, t.label, format!("{id:?}")));
    for (id, trace) in traces {
        let _ = writeln!(out, "\"{}\" {id:?}", trace.label);
        if trace.frames.is_empty() {
            out.push_str("    no active code location recorded\n");
        }
        for (_, at) in trace.frames.iter().rev() {
            // Absolute compile-time paths may include the build user's name.
            let filename = at.file().rsplit(['/', '\\']).next().unwrap_or("?");
            let _ = writeln!(out, "    at {filename}:{}:{}", at.line(), at.column());
        }
        out.push('\n');
    }
    out
}
fn write_report(app_home: &Path, body: &str) -> io::Result<PathBuf> {
    let dir = app_home.join("logs");
    private_files::ensure_directory(&dir)?;
    let path = dir.join(format!(
        "freeze-{}.txt",
        Local::now().format("%Y%m%d-%H%M%S")
    ));
    private_files::write_bytes(&path, body.as_bytes())?;
    Ok(path)
}
fn watch(state: Arc<State>, home: PathBuf, stop: mpsc::Receiver<()>) {
    let mut last = state.now();
    let mut since = None;
    while let Err(mpsc::RecvTimeoutError::Timeout) =
        stop.recv_timeout(Duration::from_millis(CHECK_MS))
    {
        let now = state.now();
        let beat = state.beat.load(Ordering::Acquire);
        let overdue = stuck(now, beat, last);
        last = now;
        if overdue && since.is_none() {
            since = Some(beat);
            match write_report(&home, &report(&state, now.saturating_sub(beat))) {
                Ok(p) => eprintln!("[freeze] wrote window diagnostics to {}", p.display()),
                Err(e) => eprintln!("[freeze] could not save window diagnostics ({e})"),
            }
        } else if now.saturating_sub(beat) < STUCK_MS {
            if let Some(start) = since.take() {
                debug::error(
                    &format!(
                        "the window became responsive again after {} seconds",
                        now.saturating_sub(start) / 1000
                    ),
                    None,
                );
            }
        }
    }
}
pub struct FreezeWatch {
    locations: Locations,
    stop: mpsc::Sender<()>,
    worker: Option<thread::JoinHandle<()>>,
}
impl FreezeWatch {
    /// The window owns one monitor and retains the returned guard until shutdown.
    pub fn start(app_home: PathBuf) -> io::Result<Self> {
        let state = Arc::new(State {
            ui: thread::current().id(),
            start: Instant::now(),
            beat: AtomicU64::new(0),
            next: AtomicU64::new(0),
            threads: Mutex::default(),
        });
        let locations = Locations(state.clone());
        let (stop, rx) = mpsc::channel();
        let worker = crate::core::resource_pool::spawn_managed(
            crate::core::resource_pool::ThreadClass::Service,
            "freeze-watch",
            move || watch(state, app_home, rx),
        )?;
        Ok(Self {
            locations,
            stop,
            worker: Some(worker),
        })
    }
    pub fn locations(&self) -> Locations {
        self.locations.clone()
    }
    /// Call every BEAT_MS from the UI subscription. A worker cannot accidentally mask a frozen UI.
    #[track_caller]
    pub fn heartbeat(&self) -> Option<Frame> {
        let state = &self.locations.0;
        if thread::current().id() != state.ui {
            return None;
        }
        state.beat.store(state.now(), Ordering::Release);
        Some(self.locations.enter("Window"))
    }
}
impl Drop for FreezeWatch {
    fn drop(&mut self) {
        let _ = self.stop.send(());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stuck_detects_overdue_window_and_ignores_on_time_beat() {
        let now = 100_000;
        assert!(stuck(now, now - STUCK_MS, now - CHECK_MS));
        assert!(!stuck(now, now - 1500, now - CHECK_MS));
    }

    #[test]
    fn stuck_ignores_delayed_watcher_after_sleep() {
        let now = 100_000;
        assert!(!stuck(now, now - 60_000, now - 60_000));
    }

    #[test]
    fn report_lists_window_thread_first_and_formats_locations() {
        let state = Arc::new(State {
            ui: thread::current().id(),
            start: Instant::now(),
            beat: AtomicU64::new(0),
            next: AtomicU64::new(0),
            threads: Mutex::default(),
        });
        let locations = Locations(state.clone());
        let _window_frame = locations.enter("Window");
        let (handle, release_tx) = {
            let locations = locations.clone();
            let (tx, rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel();
            let handle = thread::Builder::new()
                .name("a-worker".into())
                .spawn(move || {
                    let _worker_frame = locations.enter("a-worker");
                    tx.send(()).unwrap();
                    let _ = release_rx.recv();
                })
                .unwrap();
            rx.recv().unwrap();
            (handle, release_tx)
        };
        let text = report(&state, 7000);
        let _ = release_tx.send(());
        let _ = handle.join();

        assert!(text.contains("for 7 seconds"), "{text}");
        let window_pos = text.find("\"Window\"").expect("window entry");
        let worker_pos = text.find("\"a-worker\"").expect("worker entry");
        assert!(window_pos < worker_pos, "{text}");
        assert!(text.contains("freeze_watch.rs:"), "{text}");
    }
}
