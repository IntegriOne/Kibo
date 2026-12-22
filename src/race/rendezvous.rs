//! Synchronized multi-party release barrier (from `race.Rendezvous`).

use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

/// Action executed for a parked party once all parties arrive or timeout occurs.
pub type ParkAction = Box<dyn FnOnce() + Send>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Open,
    Releasing,
    Done,
    Aborted,
}

/// Error returned when a rendezvous is aborted before release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RendezvousAborted;

impl std::fmt::Display for RendezvousAborted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the rendezvous is over")
    }
}

struct Inner {
    deadline: Instant,
    actions: Vec<Option<ParkAction>>,
    parked: Vec<bool>,
    withdrawn: Vec<bool>,
    released_at_nanos: Vec<u128>,
    pending: usize,
    parked_count: usize,
    timed_out: bool,
    state: State,
}

/// Meeting point for `parties` threads: when all arrive (or withdraw), one thread
/// executes all parked actions back-to-back in index order to minimize release spread.
pub struct Rendezvous {
    origin: Instant,
    state: Mutex<Inner>,
    cv: Condvar,
}

impl Rendezvous {
    pub fn new(parties: usize, timeout_millis: u64) -> Result<Self, String> {
        if parties == 0 {
            return Err("parties must be at least 1".to_string());
        }
        let now = Instant::now();
        let mut actions = Vec::with_capacity(parties);
        actions.resize_with(parties, || None);
        Ok(Self {
            origin: now,
            state: Mutex::new(Inner {
                deadline: now + Duration::from_millis(timeout_millis),
                actions,
                parked: vec![false; parties],
                withdrawn: vec![false; parties],
                released_at_nanos: vec![0; parties],
                pending: parties,
                parked_count: 0,
                timed_out: false,
                state: State::Open,
            }),
            cv: Condvar::new(),
        })
    }

    /// Parks party `index` with `action` until all parties arrive or timeout expires.
    pub fn park(&self, index: usize, action: ParkAction) -> Result<(), RendezvousAborted> {
        let mut guard = self.state.lock().map_err(|_| RendezvousAborted)?;
        if guard.state != State::Open {
            return Err(RendezvousAborted);
        }
        if index >= guard.parked.len() || guard.parked[index] || guard.withdrawn[index] {
            return Err(RendezvousAborted);
        }

        guard.actions[index] = Some(action);
        guard.parked[index] = true;
        guard.parked_count += 1;
        guard.pending = guard.pending.saturating_sub(1);

        let mut to_run: Option<Vec<Option<ParkAction>>> = if guard.pending == 0 {
            Some(self.claim(&mut guard, false))
        } else {
            None
        };

        if to_run.is_none() {
            while guard.state == State::Open {
                let now = Instant::now();
                if now >= guard.deadline {
                    to_run = Some(self.claim(&mut guard, true));
                    break;
                }
                let wait_for = guard.deadline.saturating_duration_since(now);
                let (next_guard, _) = self
                    .cv
                    .wait_timeout(guard, wait_for)
                    .map_err(|_| RendezvousAborted)?;
                guard = next_guard;
            }
            while to_run.is_none() && guard.state == State::Releasing {
                guard = self.cv.wait(guard).map_err(|_| RendezvousAborted)?;
            }
            if to_run.is_none() && guard.state == State::Aborted {
                return Err(RendezvousAborted);
            }
        }
        drop(guard);

        if let Some(actions) = to_run {
            self.run_and_finish(actions);
        }
        Ok(())
    }

    /// Withdraws party `index` so other parked parties do not wait for it.
    pub fn withdraw(&self, index: usize) {
        let to_run = {
            let Ok(mut guard) = self.state.lock() else {
                return;
            };
            if guard.state != State::Open
                || index >= guard.withdrawn.len()
                || guard.parked[index]
                || guard.withdrawn[index]
            {
                return;
            }
            guard.withdrawn[index] = true;
            guard.pending = guard.pending.saturating_sub(1);
            if guard.pending == 0 && guard.parked_count > 0 {
                Some(self.claim(&mut guard, false))
            } else {
                None
            }
        };

        if let Some(actions) = to_run {
            self.run_and_finish(actions);
        }
    }

    /// Aborts waiting parties without running parked actions.
    pub fn abort(&self) {
        if let Ok(mut guard) = self.state.lock() {
            if guard.state == State::Open {
                guard.state = State::Aborted;
                self.cv.notify_all();
            }
        }
    }

    pub fn timed_out(&self) -> bool {
        self.state.lock().map(|g| g.timed_out).unwrap_or(false)
    }

    /// Returns monotonic nanoseconds since `Rendezvous::new` when each action finished (0 if not released).
    pub fn released_at(&self) -> Vec<u128> {
        self.state
            .lock()
            .map(|g| g.released_at_nanos.clone())
            .unwrap_or_default()
    }

    fn claim(&self, guard: &mut Inner, by_timeout: bool) -> Vec<Option<ParkAction>> {
        guard.state = State::Releasing;
        guard.timed_out = by_timeout;
        std::mem::take(&mut guard.actions)
    }

    fn run_and_finish(&self, actions: Vec<Option<ParkAction>>) {
        for (idx, maybe_action) in actions.into_iter().enumerate() {
            let Some(action) = maybe_action else {
                continue;
            };
            action();
            let now = self.origin.elapsed().as_nanos();
            if let Ok(mut guard) = self.state.lock() {
                if idx < guard.released_at_nanos.len() {
                    guard.released_at_nanos[idx] = now;
                }
            }
        }
        if let Ok(mut guard) = self.state.lock() {
            guard.state = State::Done;
            self.cv.notify_all();
        }
    }
}
