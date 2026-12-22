//! Thread-safe refresh requests from ui.Coalescer.
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

#[derive(Clone)]
pub struct Request {
    dirty: Arc<AtomicBool>,
    wake: Arc<dyn Fn(Duration) + Send + Sync>,
}
impl Request {
    pub fn request(&self) {
        if !self.dirty.swap(true, Ordering::AcqRel) {
            (self.wake)(Duration::ZERO);
        }
    }
}
pub struct Coalescer {
    request: Request,
    interval: Duration,
    next: Option<Instant>,
}
impl Coalescer {
    pub fn new(wake: Arc<dyn Fn(Duration) + Send + Sync>, interval: Duration) -> Self {
        Self {
            request: Request {
                dirty: Arc::new(AtomicBool::new(false)),
                wake,
            },
            interval,
            next: None,
        }
    }
    #[must_use]
    pub fn handle(&self) -> Request {
        self.request.clone()
    }
    pub fn request(&self) {
        self.request.request();
    }
    /// Poll on the UI thread. The first event runs immediately. Requests
    /// during a refresh remain pending for the next interval.
    pub fn poll(&mut self, now: Instant, action: impl FnOnce()) {
        if !self.request.dirty.load(Ordering::Acquire) {
            return;
        }
        if let Some(remaining) = self
            .next
            .and_then(|at| at.checked_duration_since(now))
            .filter(|d| !d.is_zero())
        {
            (self.request.wake)(remaining);
            return;
        }
        if self.request.dirty.swap(false, Ordering::AcqRel) {
            self.next = now.checked_add(self.interval);
            action();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn coalesces_thousand_sequential_notifications_without_dropping_transactions() {
        let wakes = Arc::new(Mutex::new(Vec::<Duration>::new()));
        let wake_log = wakes.clone();
        let mut coalescer = Coalescer::new(
            Arc::new(move |delay| wake_log.lock().unwrap().push(delay)),
            Duration::from_millis(50),
        );
        let handle = coalescer.handle();
        let transactions = Arc::new(Mutex::new(Vec::<usize>::new()));
        let rendered = Arc::new(Mutex::new(Vec::<usize>::new()));
        let render_count = Arc::new(AtomicUsize::new(0));
        let mut render_times_us = Vec::new();

        let t0 = Instant::now();
        // Initial burst of 1,000 sequential transaction notifications
        for i in 0..1000 {
            transactions.lock().unwrap().push(i);
            handle.request();
        }
        // Only one immediate wake should have fired for the entire burst
        assert_eq!(wakes.lock().unwrap().as_slice(), &[Duration::ZERO]);

        // Cycle 1 at t0: drains available transactions in one render pass
        coalescer.poll(t0, || {
            let started = Instant::now();
            render_count.fetch_add(1, Ordering::Relaxed);
            rendered
                .lock()
                .unwrap()
                .extend(transactions.lock().unwrap().drain(..));
            render_times_us.push(started.elapsed().as_micros());
        });
        assert_eq!(render_count.load(Ordering::Relaxed), 1);
        assert_eq!(rendered.lock().unwrap().len(), 1000);

        // Second burst arriving mid-interval must defer until interval elapses
        transactions.lock().unwrap().push(1000);
        handle.request();
        coalescer.poll(t0 + Duration::from_millis(10), || {
            render_count.fetch_add(1, Ordering::Relaxed);
        });
        assert_eq!(render_count.load(Ordering::Relaxed), 1);
        assert_eq!(
            wakes.lock().unwrap().last().copied(),
            Some(Duration::from_millis(40))
        );

        // After interval elapses, deferred render runs cleanly without dropping anything
        coalescer.poll(t0 + Duration::from_millis(55), || {
            let started = Instant::now();
            render_count.fetch_add(1, Ordering::Relaxed);
            rendered
                .lock()
                .unwrap()
                .extend(transactions.lock().unwrap().drain(..));
            render_times_us.push(started.elapsed().as_micros());
        });
        assert_eq!(render_count.load(Ordering::Relaxed), 2);
        assert_eq!(rendered.lock().unwrap().len(), 1001);
        assert_eq!(render_times_us.len(), 2);
    }
}
