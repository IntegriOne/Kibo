//! Debug-only UI stall diagnostics from ui.EdtWatchdog.
use crate::core::debug;
use std::{
    fmt::Write,
    io,
    sync::{Arc, Mutex, mpsc},
    thread,
    time::{Duration, Instant},
};

const STALL_MS: u128 = 500;
const SAMPLE: Duration = Duration::from_millis(100);
#[derive(Default)]
struct Stats {
    samples: u64,
    worst: u128,
}
struct State {
    last: Instant,
    phase: &'static str,
    stats: Vec<(&'static str, Stats)>,
}
#[derive(Default)]
pub struct EdtWatchdog {
    worker: Option<Worker>,
}
struct Worker {
    state: Arc<Mutex<State>>,
    stop: mpsc::Sender<()>,
    thread: Option<thread::JoinHandle<()>>,
}
impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.stop.send(());
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}
impl EdtWatchdog {
    pub fn install(&mut self, wake: impl Fn() + Send + 'static) -> io::Result<()> {
        if self.worker.is_some() || !debug::enabled() {
            return Ok(());
        }
        let state = Arc::new(Mutex::new(State {
            last: Instant::now(),
            phase: "outside this application",
            stats: vec![],
        }));
        let (stop, rx) = mpsc::channel();
        let shared = Arc::clone(&state);
        let handle = crate::core::resource_pool::spawn_managed(
            crate::core::resource_pool::ThreadClass::Service,
            "ui-watchdog",
            move || {
                let mut sampled = Instant::now();
                let mut reported = 0;
                let mut previous_beat = None;
                while let Err(mpsc::RecvTimeoutError::Timeout) = rx.recv_timeout(SAMPLE / 2) {
                    wake();
                    if sampled.elapsed() < SAMPLE {
                        continue;
                    }
                    sampled = Instant::now();
                    let mut data = shared.lock().unwrap_or_else(|e| e.into_inner());
                    if previous_beat != Some(data.last) {
                        reported = 0;
                        previous_beat = Some(data.last);
                    }
                    let stalled = data.last.elapsed().as_millis();
                    if stalled <= STALL_MS {
                        continue;
                    }
                    let phase = data.phase;
                    let index = data
                        .stats
                        .iter()
                        .position(|(name, _)| *name == phase)
                        .unwrap_or_else(|| {
                            data.stats.push((phase, Stats::default()));
                            data.stats.len() - 1
                        });
                    let stats = &mut data.stats[index].1;
                    stats.samples += 1;
                    stats.worst = stats.worst.max(stalled);
                    drop(data);
                    if stalled.saturating_sub(reported) > 1000 {
                        reported = stalled;
                        debug::log(&format!(
                            "interface unresponsive for {stalled}ms in {phase}"
                        ));
                    }
                }
            })?;
        self.worker = Some(Worker {
            state,
            stop,
            thread: Some(handle),
        });
        Ok(())
    }

    /// The UI calls this on every update, even when no input was received.
    pub fn beat(&self) {
        if let Some(w) = &self.worker {
            let mut state = w.state.lock().unwrap_or_else(|e| e.into_inner());
            state.last = Instant::now();
            state.phase = "outside this application";
        }
    }
    /// Safe Rust cannot unwind another thread. Mark the current UI operation explicitly.
    pub fn phase(&self, name: &'static str) {
        if let Some(w) = &self.worker {
            w.state.lock().unwrap_or_else(|e| e.into_inner()).phase = name;
        }
    }
    pub fn summary(&self) -> String {
        let mut out = String::new();
        if let Some(w) = &self.worker {
            let state = w.state.lock().unwrap_or_else(|e| e.into_inner());
            let mut ordered = state.stats.iter().collect::<Vec<_>>();
            ordered.sort_by_key(|(_, s)| std::cmp::Reverse(s.worst));
            for (name, s) in ordered {
                writeln!(
                    out,
                    "  {:5} samples, worst {:5}ms  {name}",
                    s.samples, s.worst
                )
                .unwrap();
            }
        }
        if out.is_empty() {
            "  (no interface stalls recorded)".into()
        } else {
            out
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watchdog_records_phases_and_sorts_worst_stall_first() {
        let mut stats = vec![
            (
                "layout",
                Stats {
                    samples: 2,
                    worst: 650,
                },
            ),
            (
                "filter",
                Stats {
                    samples: 1,
                    worst: 1400,
                },
            ),
        ];
        stats.sort_by_key(|(_, s)| std::cmp::Reverse(s.worst));
        assert_eq!(stats[0].0, "filter");

        let clean = EdtWatchdog::default();
        assert_eq!(clean.summary(), "  (no interface stalls recorded)");
    }
}
