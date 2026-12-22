//! Per-window pacing at the compositor boundary. No periodic redraw while idle.
use iced::window::Id;
use iced_winit::FrameEvent;
use std::{
    cell::RefCell,
    collections::{HashMap, VecDeque},
    time::{Duration, Instant},
};

// Leave 5 ms per second for variations between scheduling and actual present.
const FAST: Duration = Duration::from_micros(16_750);
// Reserve ~2 ms for OS jitter above the 30 FPS floor.
const SLOW: Duration = Duration::from_micros(31_250);
const IDLE: Duration = Duration::from_millis(160);

thread_local! {
    static WINDOWS: RefCell<HashMap<Id, Meter>> = RefCell::default();
}

#[derive(Default)]
struct Meter {
    adapter: String,
    backend: String,
    last: Option<Instant>,
    deadline: Option<Instant>,
    interval: VecDeque<Duration>,
    slow: bool,
    streak: usize,
    count: u64,
    present: Duration,
}

impl Meter {
    fn period(&self) -> Duration {
        if self.slow { SLOW } else { FAST }
    }

    fn sample(&mut self, start: Instant, present: Instant, end: Instant) -> Instant {
        self.count += 1;
        self.present = end - present;
        if let Some(previous) = self.last {
            if start.saturating_duration_since(previous) > IDLE {
                self.interval.clear();
                self.streak = 0;
            } else {
                if self.interval.len() == 60 {
                    self.interval.pop_front();
                }
                self.interval.push_back(end - previous);
            }
        }
        self.last = Some(end);
        // Use redraw cost, not idle gaps or the time spent waiting for user input.
        // Require sustained load and leave headroom before returning to 60 Hz.
        let cost = end - start;
        let change = if self.slow {
            cost < Duration::from_millis(14)
        } else {
            cost > Duration::from_nanos(16_666_667)
        };
        self.streak = if change { self.streak + 1 } else { 0 };
        if self.streak >= if self.slow { 15 } else { 5 } {
            self.slow = !self.slow;
            self.streak = 0;
        }
        // Keep a steady cadence across small timer delays. Don't accumulate
        // overdue frames after stalls or when a window was idle.
        let slot = self
            .deadline
            .filter(|&d| start >= d && start - d < Duration::from_millis(1))
            .unwrap_or(start);
        let next = slot + self.period();
        self.deadline = Some(next);
        next
    }

    fn fps(&self) -> Option<f64> {
        if self.interval.len() < 3 || self.last?.elapsed() > IDLE {
            return None;
        }
        let elapsed: Duration = self.interval.iter().sum();
        (!elapsed.is_zero()).then(|| self.interval.len() as f64 / elapsed.as_secs_f64())
    }
}

pub fn event(id: Id, event: FrameEvent) -> Option<Instant> {
    WINDOWS.with_borrow_mut(|windows| match event {
        FrameEvent::Opened(info) => {
            windows.insert(
                id,
                Meter {
                    adapter: info.adapter,
                    backend: info.backend,
                    ..Meter::default()
                },
            );
            None
        }
        FrameEvent::Presented {
            start,
            present,
            end,
        } => Some(windows.get_mut(&id)?.sample(start, present, end)),
        FrameEvent::Closed => {
            windows.remove(&id);
            None
        }
    })
}

pub fn display(id: Id) -> (String, String) {
    WINDOWS.with_borrow(|windows| {
        let Some(m) = windows.get(&id) else {
            return Default::default();
        };
        let target = if m.slow { 32 } else { 60 };
        let fps = m
            .fps()
            .map_or_else(|| "FPS —".to_owned(), |v| format!("{v:.1} FPS"));
        let details = format!(
            "{} · {}\nTarget {target} FPS · {} frames\nLast present call {:.2} ms",
            m.backend,
            m.adapter,
            m.count,
            m.present.as_secs_f64() * 1000.
        );
        (fps, details)
    })
}

pub(super) fn read(id: Id) -> Option<(u64, Instant, Duration, u32)> {
    WINDOWS.with_borrow(|windows| {
        let m = windows.get(&id)?;
        Some((m.count, m.last?, m.present, if m.slow { 32 } else { 60 }))
    })
}

pub(super) fn adapter(id: Id) -> Option<(String, String)> {
    WINDOWS.with_borrow(|windows| {
        windows
            .get(&id)
            .map(|m| (m.backend.clone(), m.adapter.clone()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pacing_hysteresis_and_idle_reset() {
        let mut m = Meter::default();
        let mut t = Instant::now();
        for _ in 0..4 {
            t = m.sample(t, t, t + Duration::from_millis(19));
            assert_eq!(m.period(), FAST);
            t += Duration::from_millis(3);
        }
        t = m.sample(t, t, t + Duration::from_millis(19));
        assert_eq!(m.period(), SLOW);
        for _ in 0..15 {
            t = m.sample(t, t, t + Duration::from_millis(6));
        }
        assert_eq!(m.period(), FAST);
        t += Duration::from_secs(2);
        m.sample(t, t, t);
        assert!(m.interval.is_empty());
        assert_eq!(m.fps(), None);
    }
}
