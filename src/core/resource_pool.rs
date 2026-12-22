//! Concurrency limits and pacing settings from core.ResourcePool.
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fmt,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

pub const DEFAULT_NAME: &str = "Default resource pool";

const fn saturate_threads(n: usize) -> u32 {
    if n == 0 {
        1
    } else if n > u32::MAX as usize {
        u32::MAX
    } else {
        n as u32
    }
}

/// Worker-thread budget for `logical_cpus`: `(min, max)` = (25%, 75%) of logical threads, each at least 1.
///
/// 24 threads -> (6, 18), 8 -> (2, 6), 4 -> (1, 3).
pub const fn cpu_thread_bounds_for(logical_cpus: usize) -> (u32, u32) {
    let min = saturate_threads(logical_cpus / 4);
    let max = saturate_threads(logical_cpus.saturating_mul(3) / 4);
    (min, if max < min { min } else { max })
}

/// Logical CPU threads on this machine, cached after the first query.
pub fn logical_cpus() -> usize {
    static LOGICAL: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *LOGICAL.get_or_init(|| std::thread::available_parallelism().map_or(1, usize::from))
}

/// This machine's worker-thread budget `(min, max)`; see [`cpu_thread_bounds_for`].
pub fn cpu_thread_bounds() -> (u32, u32) {
    cpu_thread_bounds_for(logical_cpus())
}

/// Lower bound of the worker-thread budget (25% of logical threads, minimum 1).
pub fn cpu_min_threads() -> u32 {
    cpu_thread_bounds().0
}

/// Upper bound of the worker-thread budget (75% of logical threads, minimum 1).
pub fn cpu_max_threads() -> u32 {
    cpu_thread_bounds().1
}

/// [`cpu_min_threads`] as `usize`: the starting size for worker pools.
pub fn min_worker_threads() -> usize {
    usize::try_from(cpu_min_threads())
        .unwrap_or(usize::MAX)
        .max(1)
}

/// [`cpu_max_threads`] as `usize`: the ceiling worker pools may grow to.
pub fn max_worker_threads() -> usize {
    usize::try_from(cpu_max_threads())
        .unwrap_or(usize::MAX)
        .max(1)
}

/// Clamps a requested worker count to `1..=max_worker_threads()`.
pub fn clamp_worker_threads(requested: usize) -> usize {
    requested.clamp(1, max_worker_threads())
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DelayMode {
    #[default]
    Fixed,
    Random,
    Increment,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ResourcePool {
    pub name: String,
    pub limit_concurrent: bool,
    pub concurrent: u32,
    pub delay_on: bool,
    pub delay_ms: u32,
    pub delay_mode: DelayMode,
    pub increment_ms: u32,
    pub throttle_on: bool,
    pub throttle_429: bool,
    pub throttle_503: bool,
    pub throttle_other: String,
}

impl Default for ResourcePool {
    fn default() -> Self {
        Self::new(DEFAULT_NAME)
    }
}

impl ResourcePool {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            limit_concurrent: true,
            concurrent: cpu_min_threads(),
            delay_on: false,
            delay_ms: 0,
            delay_mode: DelayMode::Fixed,
            increment_ms: 0,
            throttle_on: false,
            throttle_429: true,
            throttle_503: false,
            throttle_other: String::new(),
        }
    }

    pub fn default_pool() -> Self {
        Self {
            throttle_on: true,
            ..Self::new(DEFAULT_NAME)
        }
    }

    pub fn set_concurrent(&mut self, value: u32) {
        self.concurrent = value.max(1);
    }

    pub fn set_delay_ms(&mut self, ms: u32) {
        self.delay_ms = ms;
    }

    pub fn set_increment_ms(&mut self, ms: u32) {
        self.increment_ms = ms;
    }

    pub fn effective_concurrent(&self) -> u32 {
        if self.limit_concurrent {
            self.concurrent.max(1)
        } else {
            cpu_max_threads()
        }
    }

    pub fn request_delay_text(&self) -> String {
        if self.delay_on {
            format!("{} ms", self.delay_ms)
        } else {
            String::new()
        }
    }

    pub fn random_delay_text(&self) -> &'static str {
        if self.delay_on && self.delay_mode == DelayMode::Random {
            "Yes"
        } else {
            ""
        }
    }

    pub fn delay_increment_text(&self) -> String {
        if self.delay_on && self.delay_mode == DelayMode::Increment {
            format!("{} ms", self.increment_ms)
        } else {
            String::new()
        }
    }

    pub fn auto_throttle_text(&self) -> &'static str {
        if self.throttle_on { "Yes" } else { "No" }
    }
}

impl fmt::Display for ResourcePool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.name)
    }
}

pub type Listener = Arc<dyn Fn() + Send + Sync>;

fn lock<T: ?Sized>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolCapacity {
    pub limit: u32,
    pub used: u32,
    pub available: u32,
    pub running_tasks: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PoolOwner {
    Dashboard(u64),
    Attack(usize),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PoolLease {
    pool_name: String,
    slots: u32,
}

/// Shared concurrency budget tracker across Dashboard tasks and Intruder attacks.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResourceAllocator {
    leases: BTreeMap<PoolOwner, PoolLease>,
}

impl ResourceAllocator {
    pub fn used_for(&self, pool_name: &str) -> u32 {
        self.leases
            .values()
            .filter(|lease| lease.pool_name == pool_name)
            .fold(0u32, |sum, lease| sum.saturating_add(lease.slots))
    }

    pub fn running_tasks_for(&self, pool_name: &str) -> usize {
        self.leases
            .values()
            .filter(|lease| lease.pool_name == pool_name && lease.slots > 0)
            .count()
    }

    pub fn leased_for_owner(&self, owner: PoolOwner) -> Option<(&str, u32)> {
        self.leases
            .get(&owner)
            .map(|lease| (lease.pool_name.as_str(), lease.slots))
    }

    pub fn leased_for_task(&self, task_id: u64) -> Option<(&str, u32)> {
        self.leased_for_owner(PoolOwner::Dashboard(task_id))
    }

    pub fn capacity(&self, pool: &ResourcePool) -> PoolCapacity {
        let limit = pool.effective_concurrent();
        let used = self.used_for(&pool.name).min(limit);
        PoolCapacity {
            limit,
            used,
            available: limit.saturating_sub(used),
            running_tasks: self.running_tasks_for(&pool.name),
        }
    }

    /// Reserves up to `requested` concurrency slots for `owner` within `pool`'s shared limit.
    pub fn acquire_owner(&mut self, owner: PoolOwner, pool: &ResourcePool, requested: u32) -> u32 {
        let other_used = self
            .leases
            .iter()
            .filter(|(id, lease)| **id != owner && lease.pool_name == pool.name)
            .fold(0u32, |sum, (_, lease)| sum.saturating_add(lease.slots));
        let free = pool.effective_concurrent().saturating_sub(other_used);
        let granted = requested.min(free);
        if granted > 0 {
            self.leases.insert(
                owner,
                PoolLease {
                    pool_name: pool.name.clone(),
                    slots: granted,
                },
            );
        } else {
            self.leases.remove(&owner);
        }
        granted
    }

    pub fn acquire(&mut self, task_id: u64, pool: &ResourcePool, requested: u32) -> u32 {
        self.acquire_owner(PoolOwner::Dashboard(task_id), pool, requested)
    }

    pub fn release_owner(&mut self, owner: PoolOwner) -> bool {
        self.leases.remove(&owner).is_some()
    }

    pub fn release(&mut self, task_id: u64) -> bool {
        self.release_owner(PoolOwner::Dashboard(task_id))
    }

    pub fn release_pool(&mut self, pool_name: &str) -> usize {
        let before = self.leases.len();
        self.leases.retain(|_, lease| lease.pool_name != pool_name);
        before.saturating_sub(self.leases.len())
    }

    /// Trims existing leases on `pool` so total shared usage never exceeds an updated pool limit.
    pub fn rebalance_pool(&mut self, pool: &ResourcePool) {
        let limit = pool.effective_concurrent();
        let mut total = self.used_for(&pool.name);
        if total <= limit {
            return;
        }
        let excess = total.saturating_sub(limit);
        let mut to_trim = excess;
        let ids: Vec<PoolOwner> = self
            .leases
            .iter()
            .rev()
            .filter(|(_, lease)| lease.pool_name == pool.name)
            .map(|(&id, _)| id)
            .collect();
        for id in ids {
            if to_trim == 0 {
                break;
            }
            if let Some(lease) = self.leases.get_mut(&id) {
                let drop_slots = lease.slots.min(to_trim);
                lease.slots = lease.slots.saturating_sub(drop_slots);
                to_trim = to_trim.saturating_sub(drop_slots);
                total = total.saturating_sub(drop_slots);
                if lease.slots == 0 {
                    self.leases.remove(&id);
                }
            }
        }
        let _ = total;
    }

    pub fn clear(&mut self) {
        self.leases.clear();
    }
}

/// Lock-free request pacing and adaptive 429/503 throttling derived from a `ResourcePool`.
#[derive(Debug)]
pub struct PoolPacer {
    delay_on: bool,
    base_delay_ms: u64,
    delay_mode: DelayMode,
    increment_ms: u64,
    throttle_on: bool,
    throttle_429: bool,
    throttle_503: bool,
    throttle_other: Vec<u16>,
    backoff_ms: AtomicU64,
    request_count: AtomicU64,
    rng_state: AtomicU64,
}

impl PoolPacer {
    #[must_use]
    pub fn from_pool(pool: &ResourcePool) -> Self {
        let throttle_other = pool
            .throttle_other
            .split(',')
            .filter_map(|part| part.trim().parse::<u16>().ok())
            .collect();
        Self {
            delay_on: pool.delay_on,
            base_delay_ms: u64::from(pool.delay_ms),
            delay_mode: pool.delay_mode,
            increment_ms: u64::from(pool.increment_ms),
            throttle_on: pool.throttle_on,
            throttle_429: pool.throttle_429,
            throttle_503: pool.throttle_503,
            throttle_other,
            backoff_ms: AtomicU64::new(0),
            request_count: AtomicU64::new(0),
            rng_state: AtomicU64::new(0x9e37_79b9_7f4a_7c15),
        }
    }

    #[must_use]
    pub fn fixed_delay(delay_ms: u64) -> Self {
        Self {
            delay_on: delay_ms > 0,
            base_delay_ms: delay_ms,
            delay_mode: DelayMode::Fixed,
            increment_ms: 0,
            throttle_on: false,
            throttle_429: true,
            throttle_503: false,
            throttle_other: Vec::new(),
            backoff_ms: AtomicU64::new(0),
            request_count: AtomicU64::new(0),
            rng_state: AtomicU64::new(0x9e37_79b9_7f4a_7c15),
        }
    }

    pub fn current_backoff_ms(&self) -> u64 {
        self.backoff_ms.load(Ordering::Acquire)
    }

    fn next_rand_u64(&self) -> u64 {
        let mut cur = self.rng_state.load(Ordering::Relaxed);
        loop {
            let mut x = cur ^ (cur >> 12);
            x ^= x << 25;
            x ^= x >> 27;
            let next = x.wrapping_mul(0x2545_F491_4F6C_DD1D);
            match self.rng_state.compare_exchange_weak(
                cur,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return next,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Computes the next delay in milliseconds combining pool pacing mode and active backoff.
    pub fn next_delay_ms(&self) -> u64 {
        let step = self.request_count.fetch_add(1, Ordering::Relaxed);
        let paced = if !self.delay_on {
            0
        } else {
            match self.delay_mode {
                DelayMode::Fixed => self.base_delay_ms,
                DelayMode::Random => {
                    if self.base_delay_ms == 0 {
                        0
                    } else {
                        let min_delay = self.base_delay_ms / 2;
                        let max_delay = self.base_delay_ms.saturating_add(min_delay);
                        let span = max_delay.saturating_sub(min_delay).saturating_add(1);
                        min_delay.saturating_add(self.next_rand_u64() % span)
                    }
                }
                DelayMode::Increment => self
                    .base_delay_ms
                    .saturating_add(step.saturating_mul(self.increment_ms))
                    .min(60_000),
            }
        };
        paced.saturating_add(self.backoff_ms.load(Ordering::Acquire))
    }

    pub fn is_throttle_status(&self, status: u16) -> bool {
        self.throttle_on
            && ((self.throttle_429 && status == 429)
                || (self.throttle_503 && status == 503)
                || self.throttle_other.contains(&status))
    }

    /// Adjusts adaptive backoff based on HTTP status and returns the updated backoff in ms.
    pub fn record_status(&self, status: u16) -> u64 {
        if !self.throttle_on {
            return 0;
        }
        let mut cur = self.backoff_ms.load(Ordering::Acquire);
        loop {
            let next = if self.is_throttle_status(status) {
                if cur == 0 {
                    self.base_delay_ms.max(250)
                } else {
                    cur.saturating_mul(2).min(30_000)
                }
            } else if (200..400).contains(&status) {
                let halved = cur / 2;
                if halved < 100 { 0 } else { halved }
            } else {
                cur
            };
            if next == cur {
                return cur;
            }
            match self.backoff_ms.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return next,
                Err(actual) => cur = actual,
            }
        }
    }
}

/// Project-scoped registry of resource pools with change listeners and shared capacity state.
pub struct ResourcePoolRegistry {
    pools: Mutex<Vec<ResourcePool>>,
    allocator: Mutex<ResourceAllocator>,
    listeners: Mutex<Vec<Listener>>,
}

impl Default for ResourcePoolRegistry {
    fn default() -> Self {
        Self {
            pools: Mutex::new(vec![ResourcePool::default_pool()]),
            allocator: Mutex::default(),
            listeners: Mutex::default(),
        }
    }
}

impl ResourcePoolRegistry {
    pub fn all(&self) -> Vec<ResourcePool> {
        lock(&self.pools).clone()
    }

    pub fn by_name(&self, name: &str) -> ResourcePool {
        let pools = lock(&self.pools);
        pools
            .iter()
            .find(|p| p.name == name)
            .or_else(|| pools.first())
            .cloned()
            .unwrap_or_else(ResourcePool::default_pool)
    }

    pub fn capacity_for(&self, name: &str) -> PoolCapacity {
        let pool = self.by_name(name);
        lock(&self.allocator).capacity(&pool)
    }

    pub fn acquire_task(&self, task_id: u64, pool_name: &str, requested: u32) -> u32 {
        let pool = self.by_name(pool_name);
        let granted = lock(&self.allocator).acquire(task_id, &pool, requested);
        if granted > 0 {
            self.changed();
        }
        granted
    }

    pub fn release_task(&self, task_id: u64) -> bool {
        let released = lock(&self.allocator).release(task_id);
        if released {
            self.changed();
        }
        released
    }

    pub fn add(&self, mut pool: ResourcePool) {
        let mut pools = lock(&self.pools);
        let base = if pool.name.trim().is_empty() {
            "Resource pool".to_owned()
        } else {
            pool.name.clone()
        };
        let mut candidate = base.clone();
        let mut suffix = 2u32;
        while pools.iter().any(|p| p.name == candidate) {
            candidate = format!("{base} {suffix}");
            suffix += 1;
        }
        pool.name = candidate;
        pools.push(pool);
        drop(pools);
        self.changed();
    }

    pub fn remove_by_name(&self, name: &str) {
        if name == DEFAULT_NAME {
            return;
        }
        let mut pools = lock(&self.pools);
        let before = pools.len();
        pools.retain(|p| p.name != name);
        let modified = pools.len() != before;
        drop(pools);
        if modified {
            lock(&self.allocator).release_pool(name);
            self.changed();
        }
    }

    pub fn replace_all(&self, incoming: Vec<ResourcePool>) {
        let mut pools = lock(&self.pools);
        pools.clear();
        if incoming.is_empty() {
            pools.push(ResourcePool::default_pool());
        } else {
            pools.extend(incoming);
        }
        if !pools.iter().any(|p| p.name == DEFAULT_NAME) {
            pools.insert(0, ResourcePool::default_pool());
        }
        let snapshot = pools.clone();
        drop(pools);
        {
            let mut allocator = lock(&self.allocator);
            for pool in &snapshot {
                allocator.rebalance_pool(pool);
            }
        }
        self.changed();
    }

    pub fn add_listener(&self, listener: Listener) {
        lock(&self.listeners).push(listener);
    }

    pub fn changed(&self) {
        let listeners = lock(&self.listeners).clone();
        for listener in listeners {
            listener();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_pool_capacity_enforces_limit_across_multiple_tasks_and_releases_cleanly() {
        let mut pool = ResourcePool::new("Shared");
        pool.limit_concurrent = true;
        pool.set_concurrent(6);

        let mut allocator = ResourceAllocator::default();
        assert_eq!(allocator.acquire(1, &pool, 4), 4);
        assert_eq!(allocator.acquire(2, &pool, 4), 2);
        assert_eq!(allocator.acquire(3, &pool, 2), 0);

        let cap = allocator.capacity(&pool);
        assert_eq!(cap.limit, 6);
        assert_eq!(cap.used, 6);
        assert_eq!(cap.available, 0);
        assert_eq!(cap.running_tasks, 2);

        assert!(allocator.release(1));
        let cap_after_release = allocator.capacity(&pool);
        assert_eq!(cap_after_release.used, 2);
        assert_eq!(cap_after_release.available, 4);
        assert_eq!(cap_after_release.running_tasks, 1);

        // Lowering limit trims existing allocations without exceeding shared ceiling.
        pool.set_concurrent(1);
        allocator.rebalance_pool(&pool);
        let rebalanced = allocator.capacity(&pool);
        assert_eq!(rebalanced.limit, 1);
        assert_eq!(rebalanced.used, 1);
        assert_eq!(rebalanced.available, 0);
    }

    #[test]
    fn allocator_shares_capacity_between_dashboard_and_attack_and_pacer_interpolates_delays() {
        let mut pool = ResourcePool::new("Shared");
        pool.limit_concurrent = true;
        pool.set_concurrent(5);
        pool.delay_on = true;
        pool.set_delay_ms(100);
        pool.delay_mode = DelayMode::Increment;
        pool.set_increment_ms(50);
        pool.throttle_on = true;
        pool.throttle_429 = true;
        pool.throttle_503 = true;
        pool.throttle_other = "504, 529".into();

        let mut allocator = ResourceAllocator::default();
        assert_eq!(
            allocator.acquire_owner(PoolOwner::Dashboard(1), &pool, 3),
            3
        );
        assert_eq!(allocator.acquire_owner(PoolOwner::Attack(7), &pool, 4), 2);
        let cap = allocator.capacity(&pool);
        assert_eq!(cap.running_tasks, 2);
        assert_eq!(cap.available, 0);
        assert!(allocator.release_owner(PoolOwner::Attack(7)));
        assert_eq!(allocator.capacity(&pool).available, 2);

        let pacer = PoolPacer::from_pool(&pool);
        assert_eq!(pacer.next_delay_ms(), 100);
        assert_eq!(pacer.next_delay_ms(), 150);
        assert_eq!(pacer.record_status(429), 250);
        assert_eq!(pacer.record_status(504), 500);
        assert_eq!(pacer.next_delay_ms(), 200 + 500);
        assert_eq!(pacer.record_status(200), 250);

        let mut random_pool = pool;
        random_pool.delay_mode = DelayMode::Random;
        random_pool.throttle_on = false;
        let random_pacer = PoolPacer::from_pool(&random_pool);
        for _ in 0..8 {
            let d = random_pacer.next_delay_ms();
            assert!((50..=150).contains(&d), "unexpected random delay {d}");
        }
    }

    #[test]
    fn cpu_thread_bounds_span_quarter_to_three_quarters_with_minimum_one() {
        assert_eq!(cpu_thread_bounds_for(0), (1, 1));
        assert_eq!(cpu_thread_bounds_for(1), (1, 1));
        assert_eq!(cpu_thread_bounds_for(2), (1, 1));
        assert_eq!(cpu_thread_bounds_for(4), (1, 3));
        assert_eq!(cpu_thread_bounds_for(8), (2, 6));
        assert_eq!(cpu_thread_bounds_for(16), (4, 12));
        assert_eq!(cpu_thread_bounds_for(20), (5, 15));
        assert_eq!(cpu_thread_bounds_for(24), (6, 18));
        assert_eq!(cpu_thread_bounds_for(128), (32, 96));

        let (min, max) = cpu_thread_bounds();
        assert!(min >= 1 && max >= min);
        assert_eq!(clamp_worker_threads(0), 1);
        assert_eq!(clamp_worker_threads(usize::MAX), max_worker_threads());
        // New pools start at the minimum; only the unlimited mode reaches the ceiling.
        let mut pool = ResourcePool::default_pool();
        assert_eq!(pool.concurrent, min);
        assert_eq!(pool.effective_concurrent(), min);
        pool.limit_concurrent = false;
        assert_eq!(pool.effective_concurrent(), max);
    }
}
