//! Shared CPU workers. Tokio handles I/O and waits for room without blocking Iced.
use std::{
    collections::VecDeque,
    sync::{
        Arc, Condvar, LazyLock, Mutex,
        atomic::{AtomicUsize, Ordering::Relaxed},
    },
    thread,
    time::{Duration, Instant},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};

struct Job {
    id: usize,
    slot: OwnedSemaphorePermit,
    work: Box<dyn FnOnce() + Send>,
}
const IDLE: Duration = Duration::from_secs(10);
const SLOTS: usize = 2;
static LOGICAL: LazyLock<usize> =
    LazyLock::new(|| thread::available_parallelism().map_or(1, usize::from));
static CPU: LazyLock<Pool> = LazyLock::new(|| {
    let cap = std::env::var("KIBO_CPU_WORKERS")
        .or_else(|_| std::env::var("OPENSUITE_CPU_WORKERS"))
        .ok()
        .and_then(|s| s.parse().ok());
    let (min, max) = worker_limits(*LOGICAL, cap);
    Pool::new(min, max, IDLE)
});
static VIEW_US: AtomicUsize = AtomicUsize::new(0);
static PEAK_US: AtomicUsize = AtomicUsize::new(0);
static VIEW_COUNT: AtomicUsize = AtomicUsize::new(0);
static UPDATE_US: AtomicUsize = AtomicUsize::new(0);
static PEAK_UPDATE_US: AtomicUsize = AtomicUsize::new(0);
static UPDATE_COUNT: AtomicUsize = AtomicUsize::new(0);
static DRAW_US: AtomicUsize = AtomicUsize::new(0);
static PEAK_DRAW_US: AtomicUsize = AtomicUsize::new(0);
static DRAW_COUNT: AtomicUsize = AtomicUsize::new(0);
static ENTRIES_PROCESSED: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DiagnosticsSnapshot {
    pub busy: usize,
    pub live: usize,
    pub min: usize,
    pub max: usize,
    pub queue_depth: usize,
    pub queue_capacity: usize,
    pub jobs_completed: usize,
    pub queue_waits: usize,
    pub entries_processed: usize,
    pub update_us: usize,
    pub peak_update_us: usize,
    pub update_count: usize,
    pub view_us: usize,
    pub peak_view_us: usize,
    pub view_count: usize,
    pub draw_us: usize,
    pub peak_draw_us: usize,
    pub draw_count: usize,
}

#[must_use]
pub(super) struct DesktopWorkers;

pub(super) fn initialize() -> DesktopWorkers {
    LazyLock::force(&CPU);
    DesktopWorkers
}

impl Drop for DesktopWorkers {
    fn drop(&mut self) {
        // Static pools don't run Drop on process exit.
        CPU.close();
    }
}

// Iced shares one runtime across all windows. CPU-heavy jobs have their own pool.
pub(super) struct DesktopExecutor(tokio::runtime::Runtime);

// Tokio's async workers are a fixed set, so they start at the minimum (25% of
// logical threads). Blocking threads are spawned on demand and retire when idle;
// they are capped strictly at the 75% logical-CPU ceiling (minimum 1).
fn runtime_limits(logical: usize) -> (usize, usize) {
    let (min, max) = thread_bounds(logical);
    (min, max)
}

impl iced::Executor for DesktopExecutor {
    fn new() -> std::io::Result<Self> {
        let (workers, blocking) = runtime_limits(*LOGICAL);
        kibo::core::resource_pool::build_managed_runtime("kibo-io", workers, blocking).map(Self)
    }

    fn spawn(&self, future: impl Future<Output = ()> + Send + 'static) {
        // Iced owns the task's cancellation handle.
        drop(self.0.spawn(kibo::core::resource_pool::track_async(future)));
    }

    fn enter<R>(&self, f: impl FnOnce() -> R) -> R {
        let _guard = self.0.enter();
        f()
    }

    fn block_on<T>(&self, future: impl Future<Output = T>) -> T {
        self.0.block_on(future)
    }
}

fn thread_bounds(logical: usize) -> (usize, usize) {
    let (min, max) = kibo::core::resource_pool::cpu_thread_bounds_for(logical);
    let to_usize = |n: u32| usize::try_from(n).unwrap_or(usize::MAX).max(1);
    (to_usize(min), to_usize(max))
}

// CPU pool keeps 25% of logical threads warm and grows to 75% under load.
fn worker_limits(logical: usize, cap: Option<usize>) -> (usize, usize) {
    let (min, max) = thread_bounds(logical);
    let max = cap.map_or(max, |n| if n == 0 { min } else { n.min(max) });
    (min.min(max), max)
}

#[derive(Default)]
struct State {
    jobs: VecDeque<Job>,
    live: usize,
    starting: usize,
    busy: usize,
    next_id: usize,
    next_job: usize,
    closed: bool,
}

impl State {
    // Count the reservation before releasing the queue lock to create the thread.
    fn reserve_worker(&mut self) -> usize {
        let id = self.next_id;
        self.next_id += 1;
        self.live += 1;
        self.starting += 1;
        id
    }
}

struct Shared {
    state: Mutex<State>,
    wake: Condvar,
    slots: Arc<Semaphore>,
    min: usize,
    max: usize,
    idle: Duration,
}

impl Shared {
    fn start_worker(self: &Arc<Self>, id: usize) {
        let worker = self.clone();
        let spawned = kibo::core::resource_pool::spawn_managed(
            kibo::core::resource_pool::ThreadClass::Cpu,
            format!("kibo-cpu-{id}"),
            move || worker.serve(),
        );
        let mut state = self.state.lock().unwrap();
        state.starting -= 1;
        if spawned.is_ok() {
            drop(state);
            self.slots.add_permits(SLOTS);
        } else {
            state.live -= 1;
            if state.live == 0 {
                state.closed = true;
                drop(state);
                self.slots.close();
            }
        }
    }

    fn serve(&self) {
        let mut state = self.state.lock().unwrap();
        loop {
            if let Some(Job { slot, work, .. }) = state.jobs.pop_front() {
                state.busy += 1;
                drop(state);
                drop(slot);
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work));
                state = self.state.lock().unwrap();
                state.busy -= 1;
            } else if state.closed {
                state.live -= 1;
                return;
            } else if state.live <= self.min {
                state = self.wake.wait(state).unwrap();
            } else {
                let (guard, timeout) = self
                    .wake
                    .wait_timeout_while(state, self.idle, |s| s.jobs.is_empty() && !s.closed)
                    .unwrap();
                state = guard;
                // Retire only when both queue slots are free. A sender may already
                // have reserved one while waiting to publish the next job.
                if timeout.timed_out()
                    && state.jobs.is_empty()
                    && state.starting == 0
                    && state.live > self.min
                    && let Ok(slots) = self.slots.try_acquire_many(SLOTS as u32)
                {
                    slots.forget(); // Permanently remove this retiring worker's capacity.
                    state.live -= 1;
                    return;
                }
            }
        }
    }
}

// A cancelled caller can remove a queued job immediately. Never wait for the
// queue lock in Drop. If the worker wins the race, it checks the reply channel.
struct PendingJob<'a> {
    shared: &'a Shared,
    id: Option<usize>,
}

impl Drop for PendingJob<'_> {
    fn drop(&mut self) {
        let Some(id) = self.id else { return };
        let Ok(mut state) = self.shared.state.try_lock() else {
            return;
        };
        if let Some(index) = state.jobs.iter().position(|job| job.id == id) {
            let job = state.jobs.remove(index);
            drop(state);
            drop(job);
        }
    }
}

struct Pool {
    shared: Arc<Shared>,
    waits: AtomicUsize,
    completed: AtomicUsize,
}

impl Pool {
    fn new(min: usize, max: usize, idle: Duration) -> Self {
        let shared = Arc::new(Shared {
            state: Mutex::default(),
            wake: Condvar::new(),
            slots: Arc::new(Semaphore::new(0)),
            min,
            max,
            idle,
        });
        for _ in 0..min {
            let id = {
                let mut state = shared.state.lock().unwrap();
                if state.closed {
                    break;
                }
                state.reserve_worker()
            };
            shared.start_worker(id);
        }
        Self {
            shared,
            waits: AtomicUsize::new(0),
            completed: AtomicUsize::new(0),
        }
    }

    async fn submit<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, &'static str> {
        let shared = &self.shared;
        let slot = match shared.slots.clone().try_acquire_owned() {
            Ok(slot) => slot,
            Err(tokio::sync::TryAcquireError::Closed) => return Err("CPU pool closed"),
            Err(tokio::sync::TryAcquireError::NoPermits) => {
                self.waits.fetch_add(1, Relaxed);
                shared
                    .slots
                    .clone()
                    .acquire_owned()
                    .await
                    .map_err(|_| "CPU pool closed")?
            }
        };
        let (tx, rx) = oneshot::channel();
        let (id, grow) = {
            let mut state = shared.state.lock().unwrap();
            // Shutdown may have raced with the slot reservation.
            if state.closed {
                return Err("CPU pool closed");
            }
            let id = state.next_job;
            state.next_job = id.wrapping_add(1);
            state.jobs.push_back(Job {
                id,
                slot,
                work: Box::new(move || {
                    if !tx.is_closed() {
                        let _ = tx.send(work());
                    }
                }),
            });
            let grow = (state.busy + state.jobs.len() > state.live && state.live < shared.max)
                .then(|| state.reserve_worker());
            (id, grow)
        };
        let mut pending = PendingJob {
            shared,
            id: Some(id),
        };
        shared.wake.notify_one();
        if let Some(worker) = grow {
            shared.start_worker(worker);
        }
        let result = rx.await;
        pending.id = None;
        let result = result.map_err(|_| "CPU worker failed")?;
        self.completed.fetch_add(1, Relaxed);
        Ok(result)
    }

    fn close(&self) {
        // Reject new work and wake both blocked producers and idle consumers.
        // Consumers drain accepted jobs without blocking the window thread.
        self.shared
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .closed = true;
        self.shared.slots.close();
        self.shared.wake.notify_all();
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        self.close();
    }
}

pub async fn run<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, &'static str> {
    CPU.submit(work).await
}

pub fn record_update(start: Instant) {
    let us = start.elapsed().as_micros() as usize;
    UPDATE_US.store(us, Relaxed);
    PEAK_UPDATE_US.fetch_max(us, Relaxed);
    UPDATE_COUNT.fetch_add(1, Relaxed);
}

pub fn record_view(start: Instant) {
    let us = start.elapsed().as_micros() as usize;
    VIEW_US.store(us, Relaxed);
    PEAK_US.fetch_max(us, Relaxed);
    VIEW_COUNT.fetch_add(1, Relaxed);
}

pub fn record_draw(start: Instant) {
    let us = start.elapsed().as_micros() as usize;
    DRAW_US.store(us, Relaxed);
    PEAK_DRAW_US.fetch_max(us, Relaxed);
    DRAW_COUNT.fetch_add(1, Relaxed);
}

pub fn record_entries_processed(count: usize) {
    if count > 0 {
        ENTRIES_PROCESSED.fetch_add(count, Relaxed);
    }
}

pub fn diagnostics() -> DiagnosticsSnapshot {
    let pool = &CPU.shared;
    let (busy, live, queue_depth) = match pool.state.try_lock() {
        Ok(state) => (state.busy, state.live, state.jobs.len()),
        Err(_) => (0, pool.min, 0),
    };
    DiagnosticsSnapshot {
        busy,
        live,
        min: pool.min,
        max: pool.max,
        queue_depth,
        queue_capacity: live * SLOTS,
        jobs_completed: CPU.completed.load(Relaxed),
        queue_waits: CPU.waits.load(Relaxed),
        entries_processed: ENTRIES_PROCESSED.load(Relaxed),
        update_us: UPDATE_US.load(Relaxed),
        peak_update_us: PEAK_UPDATE_US.load(Relaxed),
        update_count: UPDATE_COUNT.load(Relaxed),
        view_us: VIEW_US.load(Relaxed),
        peak_view_us: PEAK_US.load(Relaxed),
        view_count: VIEW_COUNT.load(Relaxed),
        draw_us: DRAW_US.load(Relaxed),
        peak_draw_us: PEAK_DRAW_US.load(Relaxed),
        draw_count: DRAW_COUNT.load(Relaxed),
    }
}

#[cfg(test)]
pub fn summary() -> String {
    let pool = &CPU.shared;
    // Never delay a frame while the pool is starting a new thread.
    let Ok(state) = pool.state.try_lock() else {
        return format!("Workers {}–{}   Updating...", pool.min, pool.max);
    };
    format!(
        "Workers {}/{}   Q {}/{}   Draw {:.1} ms",
        state.busy,
        state.live,
        state.jobs.len(),
        state.live * SLOTS,
        DRAW_US.load(Relaxed) as f64 / 1000.
    )
}

#[cfg(test)]
pub fn details() -> String {
    let snap = diagnostics();
    let (io, blocking) = runtime_limits(*LOGICAL);
    format!(
        "{}\nPool min: {}   Max: {}   Idle timeout: {} s\nDesktop I/O workers: {io}   Blocking thread limit: {blocking}\nJobs completed: {}   Queue waits: {}   Entries processed: {}\nUpdate: {:.2} ms (peak {:.2} ms, updates {})\nView build: {:.2} ms (peak {:.2} ms, renders {})\nCPU draw peak: {:.2} ms (draws {})",
        summary(),
        snap.min,
        snap.max,
        CPU.shared.idle.as_secs(),
        snap.jobs_completed,
        snap.queue_waits,
        snap.entries_processed,
        snap.update_us as f64 / 1000.,
        snap.peak_update_us as f64 / 1000.,
        snap.update_count,
        snap.view_us as f64 / 1000.,
        snap.peak_view_us as f64 / 1000.,
        snap.view_count,
        snap.peak_draw_us as f64 / 1000.,
        snap.draw_count,
    )
}

#[test]
fn desktop_runtime_bounds_workers_and_drives_iced_tasks() {
    use iced::Executor;
    assert_eq!(runtime_limits(1), (1, 1));
    assert_eq!(runtime_limits(8), (2, 6));
    assert_eq!(runtime_limits(24), (6, 18));
    assert_eq!(runtime_limits(128), (32, 96));
    let executor = DesktopExecutor::new().unwrap();
    executor.enter(|| {
        let handle = tokio::runtime::Handle::current();
        assert_eq!(handle.metrics().num_workers(), runtime_limits(*LOGICAL).0);
    });
    let (tx, rx) = oneshot::channel();
    executor.spawn(async move {
        tokio::time::sleep(Duration::from_millis(1)).await;
        let value = tokio::task::spawn_blocking(|| 42).await.unwrap();
        tx.send(value).unwrap();
    });
    executor.block_on(async {
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), rx)
                .await
                .unwrap()
                .unwrap(),
            42
        );
    });
}

#[test]
fn bounded_workers_apply_backpressure_and_skip_cancelled_work() {
    use iced::futures::poll;
    let pool = Pool::new(1, 1, IDLE);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (ready, started) = oneshot::channel();
        let (release, gate) = std::sync::mpsc::channel();
        let mut first = Box::pin(pool.submit(move || {
            ready.send(()).unwrap();
            gate.recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
            thread::current().name().unwrap().to_owned()
        }));
        assert!(poll!(&mut first).is_pending());
        started.await.unwrap();
        assert_eq!(pool.shared.state.lock().unwrap().busy, 1);
        let ran = Arc::new(AtomicUsize::new(0));
        let count = ran.clone();
        let mut cancelled = Box::pin(pool.submit(move || count.fetch_add(1, Relaxed)));
        let mut queued = Box::pin(pool.submit(|| 2));
        let mut waiting = Box::pin(pool.submit(|| 3));
        assert!(poll!(&mut cancelled).is_pending());
        assert!(poll!(&mut queued).is_pending());
        assert_eq!(pool.shared.slots.available_permits(), 0);
        assert!(poll!(&mut waiting).is_pending());
        assert_eq!(pool.waits.load(Relaxed), 1);
        drop(cancelled);
        // A cancelled queued job frees space while the only worker is still busy.
        assert_eq!(pool.shared.state.lock().unwrap().jobs.len(), 1);
        assert!(poll!(&mut waiting).is_pending());
        assert_eq!(pool.shared.state.lock().unwrap().jobs.len(), SLOTS);
        release.send(()).unwrap();
        assert_eq!(first.await.unwrap(), "kibo-cpu-0");
        assert_eq!(queued.await, Ok(2));
        assert_eq!(waiting.await, Ok(3));
        assert_eq!(ran.load(Relaxed), 0);
        assert_eq!(pool.shared.slots.available_permits(), SLOTS);
    });
}

#[tokio::test]
async fn a_panicking_job_returns_its_slot_and_the_worker_stays_available() {
    let pool = Pool::new(1, 1, IDLE);
    let error = pool.submit(|| panic!("expected worker panic")).await;
    assert_eq!(error, Err("CPU worker failed"));
    assert_eq!(pool.shared.slots.available_permits(), SLOTS);
    let next = tokio::time::timeout(Duration::from_secs(5), pool.submit(|| 42)).await;
    assert_eq!(next.unwrap(), Ok(42));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_submissions_respect_capacity_and_return_every_slot() {
    const JOBS: usize = 64;
    let pool = Arc::new(Pool::new(1, 4, IDLE));
    let start = Arc::new(tokio::sync::Barrier::new(JOBS));
    let mut jobs = tokio::task::JoinSet::new();
    for id in 0..JOBS {
        let pool = pool.clone();
        let start = start.clone();
        jobs.spawn(async move {
            start.wait().await;
            let shared = pool.shared.clone();
            pool.submit(move || {
                let state = shared.state.lock().unwrap();
                assert!(state.busy <= state.live && state.live <= shared.max);
                assert!(state.jobs.len() <= state.live * SLOTS);
                id
            })
            .await
            .unwrap()
        });
    }
    let mut seen = [false; JOBS];
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(result) = jobs.join_next().await {
            let id = result.unwrap();
            assert!(!seen[id]);
            seen[id] = true;
        }
    })
    .await
    .unwrap();
    assert!(seen.into_iter().all(|ran| ran));
    let state = pool.shared.state.lock().unwrap();
    assert!(state.jobs.is_empty());
    assert_eq!(state.starting, 0);
    assert_eq!(pool.shared.slots.available_permits(), state.live * SLOTS);
}

#[tokio::test]
async fn closing_pool_releases_waiters_and_drains_accepted_work() {
    use iced::futures::poll;
    let pool = Pool::new(1, 1, IDLE);
    let (ready, started) = oneshot::channel();
    let (release, gate) = std::sync::mpsc::channel();
    let timeout = Duration::from_secs(5);
    let mut running = Box::pin(pool.submit(move || {
        ready.send(()).unwrap();
        gate.recv_timeout(timeout).unwrap();
    }));
    assert!(poll!(&mut running).is_pending());
    tokio::time::timeout(timeout, started)
        .await
        .unwrap()
        .unwrap();
    let mut queued = Box::pin(pool.submit(|| 1));
    let mut other = Box::pin(pool.submit(|| 2));
    let mut waiting = Box::pin(pool.submit(|| 3));
    assert!(poll!(&mut queued).is_pending());
    assert!(poll!(&mut other).is_pending());
    assert!(poll!(&mut waiting).is_pending());
    pool.close();
    assert_eq!(waiting.await, Err("CPU pool closed"));
    assert_eq!(pool.submit(|| 4).await, Err("CPU pool closed"));
    release.send(()).unwrap();
    running.await.unwrap();
    assert_eq!(queued.await, Ok(1));
    assert_eq!(other.await, Ok(2));
    tokio::time::timeout(timeout, async {
        while pool.shared.state.lock().unwrap().live != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[test]
fn limits_follow_logical_threads_and_respect_the_configured_ceiling() {
    for (logical, min, max) in [
        (1, 1, 1),
        (2, 1, 1),
        (3, 1, 2),
        (4, 1, 3),
        (5, 1, 3),
        (7, 1, 5),
        (8, 2, 6),
        (12, 3, 9),
        (24, 6, 18),
        (32, 8, 24),
        (128, 32, 96),
    ] {
        assert_eq!(worker_limits(logical, None), (min, max));
        assert_eq!(worker_limits(logical, Some(0)), (min, min));
        assert_eq!(worker_limits(logical, Some(usize::MAX)), (min, max));
    }
    assert_eq!(worker_limits(24, Some(9)), (6, 9));
    assert_eq!(worker_limits(24, Some(2)), (2, 2));
    eprintln!("{}", details());
}

#[test]
fn worker_count_and_queue_grow_and_retire_with_load() {
    use iced::futures::poll;
    use std::sync::mpsc;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    runtime.block_on(async {
        for logical in [8, 24] {
            let (min, max) = worker_limits(logical, None);
            let pool = Pool::new(min, max, Duration::from_millis(40));
            let shared = &pool.shared;
            assert_eq!(shared.state.lock().unwrap().live, min);
            assert_eq!(shared.slots.available_permits(), min * SLOTS);
            let timeout = Duration::from_secs(5);
            let (started, arrivals) = mpsc::channel();
            let mut jobs = Vec::new();
            let mut gates = Vec::new();
            for i in 0..max {
                let (release, gate) = mpsc::channel();
                gates.push(release);
                let ready = started.clone();
                let mut job = Box::pin(pool.submit(move || {
                    ready.send(()).unwrap();
                    gate.recv_timeout(timeout).unwrap();
                    i
                }));
                assert!(poll!(&mut job).is_pending());
                arrivals.recv_timeout(timeout).unwrap();
                jobs.push(job);
            }
            assert_eq!(shared.slots.available_permits(), max * SLOTS);
            let mut extra = Box::pin(pool.submit(|| 99));
            assert!(poll!(&mut extra).is_pending());
            {
                let state = shared.state.lock().unwrap();
                assert_eq!((state.live, state.busy, state.jobs.len()), (max, max, 1));
            }
            for gate in gates {
                gate.send(()).unwrap();
            }
            for (i, job) in jobs.into_iter().enumerate() {
                assert_eq!(job.await, Ok(i));
            }
            assert_eq!(extra.await, Ok(99));
            let until = Instant::now() + timeout;
            while shared.state.lock().unwrap().live > min {
                assert!(Instant::now() < until, "surplus workers did not retire");
                thread::sleep(Duration::from_millis(5));
            }
            assert_eq!(shared.state.lock().unwrap().live, min);
            assert_eq!(shared.slots.available_permits(), min * SLOTS);
            assert_eq!(pool.submit(|| 42).await, Ok(42));
            eprintln!("{logical} logical threads: {min} -> {max} -> {min} workers");
        }
    });
}

#[test]
fn diagnostics_record_update_view_draw_and_processed_entries_separately() {
    let before = diagnostics();
    let t0 = Instant::now();
    record_update(t0);
    record_view(t0);
    record_draw(t0);
    record_entries_processed(1000);
    let after = diagnostics();

    assert!(after.update_count > before.update_count);
    assert!(after.view_count > before.view_count);
    assert!(after.draw_count > before.draw_count);
    assert!(after.entries_processed >= before.entries_processed + 1000);

    let text = details();
    assert!(text.contains("Pool min:"), "{text}");
    assert!(text.contains("Entries processed:"), "{text}");
    assert!(text.contains("Update:"), "{text}");
    assert!(text.contains("View build:"), "{text}");
    assert!(text.contains("CPU draw peak:"), "{text}");
}
