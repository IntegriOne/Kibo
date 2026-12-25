//! Parallel tab group sender for Repeater (from `repeater.GroupSend`).

use crate::core::{http_message::HttpMessage, http_service::HttpService};
use crate::race::{
    batch_sender::BatchSender,
    last_byte_release::LastByteRelease,
    outcome::CapturedResult,
    race_report::RaceReport,
    race_request::{RaceRequest, RaceSendOptions},
    race_runner::{MAX_REQUESTS, RaceRunner},
    round::Round,
    sender::Sender,
};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};

/// How long grouped requests wait for each other and for their responses, in milliseconds.
pub const MEET_MILLIS: u64 = 10_000;
pub const ANSWER_MILLIS: u64 = 60_000;

/// Prepared request payload for one Repeater tab participating in a group send.
#[derive(Clone)]
pub struct PreparedTab {
    pub index: usize,
    pub service: HttpService,
    pub request: HttpMessage,
    pub options: RaceSendOptions,
}

/// Callback receiver for a tab participating in `GroupSend`.
pub trait GroupTabSink: Send + Sync {
    fn mark_sending(&self, tab_index: usize);
    fn show_result(&self, tab_index: usize, result: &CapturedResult, millis: i64);
    fn show_failure(&self, tab_index: usize, error: &str);
    fn stop_waiting(&self, tab_index: usize);
    fn finish_report(&self, _report: &RaceReport) {}
}

/// Coordinates sending a group of Repeater tabs simultaneously using `RaceRunner`.
pub struct GroupSend {
    sender: Arc<dyn Sender>,
    batch_factory: Arc<dyn Fn() -> Box<dyn BatchSender> + Send + Sync>,
    busy: Arc<AtomicBool>,
    active_runner: Arc<Mutex<Option<Arc<RaceRunner>>>>,
    last_report: Arc<Mutex<Option<RaceReport>>>,
}

impl GroupSend {
    pub fn new(
        sender: Arc<dyn Sender>,
        batch_factory: Arc<dyn Fn() -> Box<dyn BatchSender> + Send + Sync>,
    ) -> Self {
        Self {
            sender,
            batch_factory,
            busy: Arc::new(AtomicBool::new(false)),
            active_runner: Arc::new(Mutex::new(None)),
            last_report: Arc::new(Mutex::new(None)),
        }
    }

    pub fn is_busy(&self) -> bool {
        self.busy.load(Ordering::Acquire)
    }

    pub fn last_report(&self) -> Option<RaceReport> {
        self.last_report.lock().ok().and_then(|g| g.clone())
    }

    /// Sends up to `MAX_REQUESTS` prepared tabs together on a background thread.
    /// Returns `false` if a group send is already in progress.
    pub fn send(&self, mut prepared: Vec<PreparedTab>, sink: Arc<dyn GroupTabSink>) -> bool {
        if self.busy.swap(true, Ordering::AcqRel) {
            return false;
        }
        if prepared.is_empty() {
            self.busy.store(false, Ordering::Release);
            return true;
        }
        if prepared.len() > MAX_REQUESTS {
            prepared.truncate(MAX_REQUESTS);
        }

        let mut requests = Vec::with_capacity(prepared.len());
        let mut tab_indices = Vec::with_capacity(prepared.len());
        for (slot, item) in prepared.into_iter().enumerate() {
            sink.mark_sending(item.index);
            tab_indices.push(item.index);
            requests.push(RaceRequest {
                label: format!("tab {}", slot + 1),
                service: item.service,
                request: item.request,
                options: item.options,
            });
        }

        let batch = (self.batch_factory)();
        let runner = Arc::new(RaceRunner::new(
            Arc::clone(&self.sender),
            Some(batch),
            Box::new(LastByteRelease::default()),
            MEET_MILLIS,
            ANSWER_MILLIS,
        ));
        if let Ok(mut guard) = self.active_runner.lock() {
            *guard = Some(Arc::clone(&runner));
        }

        let busy = Arc::clone(&self.busy);
        let active_runner = Arc::clone(&self.active_runner);
        let last_report = Arc::clone(&self.last_report);
        let busy_err = Arc::clone(&self.busy);
        let active_err = Arc::clone(&self.active_runner);
        let sink_err = Arc::clone(&sink);
        let indices_err = tab_indices.clone();
        let spawned = crate::core::resource_pool::spawn_managed(
            crate::core::resource_pool::ThreadClass::Io,
            "kibo-repeater-group",
            move || {
            struct BusyGuard {
                busy: Arc<AtomicBool>,
                active_runner: Arc<Mutex<Option<Arc<RaceRunner>>>>,
                sink: Arc<dyn GroupTabSink>,
                tab_indices: Vec<usize>,
            }

            impl Drop for BusyGuard {
                fn drop(&mut self) {
                    if let Ok(mut guard) = self.active_runner.lock() {
                        *guard = None;
                    }
                    self.busy.store(false, Ordering::Release);
                    for &tab_idx in &self.tab_indices {
                        self.sink.stop_waiting(tab_idx);
                    }
                }
            }

            let guard = BusyGuard {
                busy,
                active_runner,
                sink: Arc::clone(&sink),
                tab_indices: tab_indices.clone(),
            };
            let sink_round = Arc::clone(&sink);
            let indices_round = tab_indices;
            let on_round = move |round: &Round| {
                for outcome in &round.outcomes {
                    if let Some(&tab_idx) = indices_round.get(outcome.index as usize) {
                        match outcome.result.as_ref().filter(|r| r.ok()) {
                            Some(res) => sink_round.show_result(tab_idx, res, outcome.millis),
                            None => {
                                let msg = if outcome.error.is_empty() {
                                    "no answer"
                                } else {
                                    outcome.error.as_str()
                                };
                                sink_round.show_failure(tab_idx, msg);
                            }
                        }
                    }
                }
            };

            let report = runner.run(&requests, 1, Some(&on_round));
            if let Ok(mut last) = last_report.lock() {
                *last = Some(report.clone());
            }
            sink.finish_report(&report);
            drop(guard);
        },
        );
        if spawned.is_err() {
            if let Ok(mut guard) = active_err.lock() {
                *guard = None;
            }
            busy_err.store(false, Ordering::Release);
            for tab_idx in indices_err {
                sink_err.stop_waiting(tab_idx);
            }
            return false;
        }

        true
    }

    /// Cancels an in-flight group send.
    pub fn cancel(&self) {
        if let Ok(guard) = self.active_runner.lock() {
            if let Some(runner) = guard.as_ref() {
                runner.cancel();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::race::batch_sender::BatchSender;

    struct PanicBatch;
    impl BatchSender for PanicBatch {
        fn send(&self, _: i32, _: &[RaceRequest], _: u64) -> Option<Round> {
            panic!("simulated worker panic");
        }
        fn refusal(&self) -> String {
            String::new()
        }
        fn cancel(&self) {}
    }

    struct DummySender;
    impl Sender for DummySender {
        fn send(&self, _: &HttpService, _: &HttpMessage, _: &RaceSendOptions) -> CapturedResult {
            CapturedResult::default()
        }
    }

    struct CountingSink(Arc<std::sync::atomic::AtomicUsize>);
    impl GroupTabSink for CountingSink {
        fn mark_sending(&self, _: usize) {}
        fn show_result(&self, _: usize, _: &CapturedResult, _: i64) {}
        fn show_failure(&self, _: usize, _: &str) {}
        fn stop_waiting(&self, _: usize) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn busy_guard_resets_even_when_worker_panics() {
        let gs = GroupSend::new(
            Arc::new(DummySender),
            Arc::new(|| Box::new(PanicBatch)),
        );
        let stopped = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sink = Arc::new(CountingSink(Arc::clone(&stopped)));
        let tab = PreparedTab {
            index: 0,
            service: HttpService::new("127.0.0.1", 80, false),
            request: HttpMessage::new(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec()),
            options: RaceSendOptions::default(),
        };
        assert!(gs.send(vec![tab], sink));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        while gs.is_busy() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(!gs.is_busy(), "GroupSend remained stuck busy after panic");
        assert_eq!(stopped.load(Ordering::Relaxed), 1);
    }
}
