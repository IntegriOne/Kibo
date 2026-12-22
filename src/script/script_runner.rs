//! Time limits for local callbacks from script.ScriptRunner.
//! A callback must observe its cancellation token to stop cooperatively.

use std::{
    panic::{self, AssertUnwindSafe},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, RecvTimeoutError},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

pub const MAX_ABANDONED: usize = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Done,
    Timeout,
    Stopped,
}

pub struct Run<T> {
    pub outcome: Outcome,
    pub result: Option<Result<T, String>>,
    pub abandoned: bool,
    pub millis: u64,
}

pub struct ScriptRunner {
    timeout: Duration,
    grace: Duration,
    left: Mutex<Vec<JoinHandle<()>>>,
}

impl ScriptRunner {
    pub fn new(timeout: Duration) -> Self {
        Self::with_grace(timeout, Duration::from_secs(1))
    }
    pub fn with_grace(timeout: Duration, grace: Duration) -> Self {
        Self {
            timeout,
            grace,
            left: Mutex::default(),
        }
    }
    pub fn timeout_seconds(&self) -> u64 {
        self.timeout
            .as_secs()
            .saturating_add(u64::from(self.timeout.subsec_nanos() != 0))
            .max(1)
    }
    pub fn abandoned(&self) -> usize {
        let mut left = self.left.lock().unwrap_or_else(|e| e.into_inner());
        left.retain(|handle| !handle.is_finished());
        left.len()
    }

    pub fn call<T: Send + 'static>(
        &self,
        body: impl FnOnce(Arc<AtomicBool>) -> Result<T, String> + Send + 'static,
        stopped: impl Fn() -> bool,
    ) -> Run<T> {
        let start = Instant::now();
        let finish = |outcome, result, abandoned| Run {
            outcome,
            result,
            abandoned,
            millis: start.elapsed().as_millis() as u64,
        };
        if stopped() {
            return finish(Outcome::Stopped, None, false);
        }
        if self.abandoned() >= MAX_ABANDONED {
            return finish(
                Outcome::Done,
                Some(Err("too many callbacks are still running".into())),
                false,
            );
        }
        let flag = Arc::new(AtomicBool::new(false));
        let cancel = Arc::clone(&flag);
        let (tx, rx) = mpsc::channel();
        let worker = crate::core::resource_pool::spawn_managed(
            crate::core::resource_pool::ThreadClass::Cpu,
            "kibo-script",
            move || {
                let result = panic::catch_unwind(AssertUnwindSafe(|| body(cancel)))
                    .unwrap_or_else(|_| Err("callback panicked".into()));
                let _ = tx.send(result);
            });
        let worker = match worker {
            Ok(worker) => worker,
            Err(e) => return finish(Outcome::Done, Some(Err(e.to_string())), false),
        };
        let outcome = loop {
            let wait = self
                .timeout
                .saturating_sub(start.elapsed())
                .min(Duration::from_millis(25));
            match rx.recv_timeout(wait) {
                Ok(value) => return finish(Outcome::Done, Some(value), false),
                Err(RecvTimeoutError::Disconnected) => {
                    return finish(
                        Outcome::Done,
                        Some(Err("callback exited without a result".into())),
                        false,
                    );
                }
                Err(RecvTimeoutError::Timeout) => {}
            }
            if stopped() {
                break Outcome::Stopped;
            }
            if start.elapsed() >= self.timeout {
                break Outcome::Timeout;
            }
        };
        flag.store(true, Ordering::Relaxed);
        let abandoned = matches!(rx.recv_timeout(self.grace), Err(RecvTimeoutError::Timeout))
            && !worker.is_finished();
        if abandoned {
            self.left
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(worker);
        }
        finish(outcome, None, abandoned)
    }

    pub fn run(
        &self,
        body: impl FnOnce(Arc<AtomicBool>) + Send + 'static,
        stopped: impl Fn() -> bool,
    ) -> Outcome {
        self.call(
            move |cancel| {
                body(cancel);
                Ok(())
            },
            stopped,
        )
        .outcome
    }
}
