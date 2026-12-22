//! Multi-threaded HTTP content discovery engine (from `discovery.ContentDiscovery`).

use crate::core::http_service::HttpService;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Result of probing a single candidate path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryResponse {
    pub status_code: u16,
    pub body_len: usize,
    pub body_preview: Vec<u8>,
}

/// Transport abstraction for sending discovery probe requests.
pub trait DiscoveryTransport: Send + Sync {
    fn probe(&self, service: &HttpService, path: &str) -> Result<DiscoveryResponse, String>;
}

/// Callback interface for live discovery updates.
pub trait DiscoveryListener: Send + Sync {
    fn hit(&self, path: &str, status_code: u16, length: usize);
    fn progress(&self, done: usize, total: usize);
    fn finished(&self);
}

/// Recorded discovery finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryHit {
    pub path: String,
    pub status_code: u16,
    pub length: usize,
}

/// Baseline response signature used to filter wildcard / soft-404 responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WildcardBaseline {
    status_code: u16,
    body_len: usize,
}

/// Multi-threaded content discovery runner with wildcard detection and throttling.
#[derive(Debug, Default)]
pub struct ContentDiscovery {
    running: Arc<AtomicBool>,
    done: Arc<AtomicUsize>,
    total: Arc<AtomicUsize>,
}

impl ContentDiscovery {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    pub fn progress(&self) -> (usize, usize) {
        (
            self.done.load(Ordering::Acquire),
            self.total.load(Ordering::Acquire),
        )
    }

    /// Signals any active discovery workers to stop.
    pub fn stop(&self) {
        self.running.store(false, Ordering::Release);
    }

    /// Starts content discovery asynchronously across `threads` worker threads.
    pub fn start(
        &self,
        transport: Arc<dyn DiscoveryTransport>,
        service: HttpService,
        paths: Vec<String>,
        threads: usize,
        throttle_ms: u64,
        listener: Arc<dyn DiscoveryListener>,
    ) {
        self.stop();
        let total_count = paths.len();
        self.running.store(true, Ordering::Release);
        self.done.store(0, Ordering::Release);
        self.total.store(total_count, Ordering::Release);

        let running = Arc::clone(&self.running);
        let done_counter = Arc::clone(&self.done);

        if crate::core::resource_pool::spawn_managed(
            crate::core::resource_pool::ThreadClass::Io,
            "kibo-content-discovery",
            move || {
                Self::execute(
                    transport,
                    &service,
                    paths,
                    threads.max(1),
                    throttle_ms,
                    &running,
                    &done_counter,
                    listener.as_ref(),
                );
                running.store(false, Ordering::Release);
                listener.finished();
            },
        )
        .is_err()
        {
            self.running.store(false, Ordering::Release);
        }
    }

    /// Runs content discovery synchronously and returns all discovered hits.
    pub fn run_blocking(
        &self,
        transport: Arc<dyn DiscoveryTransport>,
        service: &HttpService,
        paths: Vec<String>,
        threads: usize,
        throttle_ms: u64,
    ) -> Vec<DiscoveryHit> {
        let hits = Arc::new(std::sync::Mutex::new(Vec::new()));
        let collector = Arc::new(CollectingListener {
            hits: Arc::clone(&hits),
        });
        self.running.store(true, Ordering::Release);
        self.done.store(0, Ordering::Release);
        self.total.store(paths.len(), Ordering::Release);

        Self::execute(
            transport,
            service,
            paths,
            threads.max(1),
            throttle_ms,
            &self.running,
            &self.done,
            collector.as_ref(),
        );
        self.running.store(false, Ordering::Release);

        hits.lock().map(|guard| guard.clone()).unwrap_or_default()
    }

    #[allow(clippy::too_many_arguments)]
    fn execute(
        transport: Arc<dyn DiscoveryTransport>,
        service: &HttpService,
        paths: Vec<String>,
        threads: usize,
        throttle_ms: u64,
        running: &Arc<AtomicBool>,
        done_counter: &Arc<AtomicUsize>,
        listener: &dyn DiscoveryListener,
    ) {
        let total = paths.len();
        if total == 0 {
            return;
        }

        let baseline = probe_wildcard(transport.as_ref(), service);
        let next_idx = Arc::new(AtomicUsize::new(0));
        let paths = Arc::new(paths);
        let worker_count = crate::core::resource_pool::clamp_worker_threads(threads.min(total));

        thread::scope(|scope| {
            for _ in 0..worker_count {
                let transport = Arc::clone(&transport);
                let next_idx = Arc::clone(&next_idx);
                let paths = Arc::clone(&paths);
                let running = Arc::clone(running);
                let done_counter = Arc::clone(done_counter);

                scope.spawn(move || {
                    while running.load(Ordering::Acquire) {
                        let idx = next_idx.fetch_add(1, Ordering::AcqRel);
                        if idx >= paths.len() {
                            break;
                        }
                        let path = &paths[idx];
                        if let Ok(resp) = transport.probe(service, path) {
                            if is_interesting(resp.status_code, resp.body_len, baseline) {
                                listener.hit(path, resp.status_code, resp.body_len);
                            }
                        }
                        let done = done_counter.fetch_add(1, Ordering::AcqRel) + 1;
                        listener.progress(done, total);

                        if throttle_ms > 0 && running.load(Ordering::Acquire) {
                            thread::sleep(Duration::from_millis(throttle_ms));
                        }
                    }
                });
            }
        });
    }
}

fn probe_wildcard(
    transport: &dyn DiscoveryTransport,
    service: &HttpService,
) -> Option<WildcardBaseline> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let probe_path = format!("/__opensuite_nonexistent_{nanos}");
    let resp = transport.probe(service, &probe_path).ok()?;
    if resp.status_code != 404 {
        Some(WildcardBaseline {
            status_code: resp.status_code,
            body_len: resp.body_len,
        })
    } else {
        None
    }
}

fn is_interesting(status_code: u16, body_len: usize, baseline: Option<WildcardBaseline>) -> bool {
    if status_code == 404 || status_code == 0 {
        return false;
    }
    if let Some(base) = baseline {
        let len_diff = body_len.abs_diff(base.body_len);
        if status_code == base.status_code && len_diff <= 32 {
            return false;
        }
    }
    matches!(status_code, 200..=399 | 401 | 403 | 405 | 500..=599)
}

struct CollectingListener {
    hits: Arc<std::sync::Mutex<Vec<DiscoveryHit>>>,
}

impl DiscoveryListener for CollectingListener {
    fn hit(&self, path: &str, status_code: u16, length: usize) {
        if let Ok(mut guard) = self.hits.lock() {
            guard.push(DiscoveryHit {
                path: path.to_string(),
                status_code,
                length,
            });
        }
    }

    fn progress(&self, _done: usize, _total: usize) {}

    fn finished(&self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockDiscovery;

    impl DiscoveryTransport for MockDiscovery {
        fn probe(&self, _service: &HttpService, path: &str) -> Result<DiscoveryResponse, String> {
            let status_code = if path == "/admin" { 200 } else { 404 };
            Ok(DiscoveryResponse {
                status_code,
                body_len: 12,
                body_preview: b"hello".to_vec(),
            })
        }
    }

    #[test]
    fn discovery_finds_interesting_paths() {
        let engine = ContentDiscovery::new();
        let svc = HttpService::new("127.0.0.1", 80, false);
        let hits = engine.run_blocking(
            Arc::new(MockDiscovery),
            &svc,
            vec!["/admin".into(), "/missing".into()],
            2,
            0,
        );
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].path, "/admin");
        assert_eq!(hits[0].status_code, 200);
    }
}
