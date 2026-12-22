//! Held HTTP/WebSocket interception queue and blocking waiter primitives from proxy.InterceptQueue.

use crate::core::{
    http_message::HttpMessage,
    http_service::HttpService,
    web_socket_message::{Direction, WebSocketMessage},
};
use std::{
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Forward,
    Drop,
}

static NEXT_PENDING_ID: AtomicU64 = AtomicU64::new(1);

pub struct PendingItem {
    pub id: u64,
    pub service: Option<HttpService>,
    pub message: HttpMessage,
    pub is_request: bool,
    pub related_request: Option<HttpMessage>,
    pub frame: Option<WebSocketMessage>,
    pub web_socket_url: Option<String>,
    pub held_at_ms: i64,
    resolution: (Mutex<Option<(Action, Option<Vec<u8>>)>>, Condvar),
}

impl PendingItem {
    pub fn new_http(
        service: Option<HttpService>,
        message: HttpMessage,
        is_request: bool,
        related_request: Option<HttpMessage>,
    ) -> Arc<Self> {
        Arc::new(Self {
            id: NEXT_PENDING_ID.fetch_add(1, Ordering::Relaxed),
            service,
            message,
            is_request,
            related_request,
            frame: None,
            web_socket_url: None,
            held_at_ms: now_ms(),
            resolution: (Mutex::new(None), Condvar::new()),
        })
    }

    pub fn new_ws(
        service: Option<HttpService>,
        frame: WebSocketMessage,
        web_socket_url: String,
    ) -> Arc<Self> {
        let raw = frame
            .payload()
            .map(|p| p.as_ref().to_vec())
            .unwrap_or_default();
        let is_request = frame.meta.direction == Direction::C2S;
        Arc::new(Self {
            id: NEXT_PENDING_ID.fetch_add(1, Ordering::Relaxed),
            service,
            message: HttpMessage::new(raw),
            is_request,
            related_request: None,
            frame: Some(frame),
            web_socket_url: Some(web_socket_url),
            held_at_ms: now_ms(),
            resolution: (Mutex::new(None), Condvar::new()),
        })
    }

    pub fn resolve(&self, action: Action, edited_bytes: Option<Vec<u8>>) {
        let (lock, cvar) = &self.resolution;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some((action, edited_bytes));
        cvar.notify_all();
    }

    pub fn wait_decision(&self) -> (Action, Option<Vec<u8>>) {
        let (lock, cvar) = &self.resolution;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        while guard.is_none() {
            guard = cvar.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
        guard.clone().unwrap_or((Action::Forward, None))
    }

    pub fn was_edited(&self, edited: Option<&[u8]>) -> bool {
        edited.is_some_and(|bytes| bytes != self.message.raw())
    }
}

pub type Presenter = Arc<dyn Fn(&[Arc<PendingItem>]) + Send + Sync>;

#[derive(Default)]
pub struct InterceptQueue {
    held: Mutex<Vec<Arc<PendingItem>>>,
    presenter: Mutex<Option<Presenter>>,
}

impl InterceptQueue {
    pub fn set_presenter(&self, presenter: Option<Presenter>) {
        *self.presenter.lock().unwrap_or_else(|e| e.into_inner()) = presenter;
    }

    pub fn enqueue(&self, item: Arc<PendingItem>) -> bool {
        let has_presenter = self
            .presenter
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some();
        if !has_presenter {
            return false;
        }
        {
            let mut guard = self.held.lock().unwrap_or_else(|e| e.into_inner());
            guard.push(item);
        }
        self.notify();
        true
    }

    pub fn submit(&self, item: Arc<PendingItem>) -> (Action, Option<Vec<u8>>) {
        if !self.enqueue(Arc::clone(&item)) {
            return (Action::Forward, None);
        }
        item.wait_decision()
    }

    pub fn completed(&self, id: u64) {
        let removed = {
            let mut guard = self.held.lock().unwrap_or_else(|e| e.into_inner());
            let before = guard.len();
            guard.retain(|item| item.id != id);
            guard.len() != before
        };
        if removed {
            self.notify();
        }
    }

    pub fn held(&self) -> Vec<Arc<PendingItem>> {
        self.held.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn current(&self) -> Option<Arc<PendingItem>> {
        self.held
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .first()
            .cloned()
    }

    pub fn pending_count(&self) -> usize {
        self.held
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
            .saturating_sub(1)
    }

    pub fn release_all(&self) {
        self.resolve_all(Action::Forward);
    }

    pub fn resolve_all(&self, action: Action) {
        let items = {
            let mut guard = self.held.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *guard)
        };
        for item in &items {
            item.resolve(action, None);
        }
        if !items.is_empty() {
            self.notify();
        }
    }

    pub fn await_idle(&self, timeout: Duration) -> bool {
        let start = Instant::now();
        while start.elapsed() < timeout {
            if self
                .held
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty()
            {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }

    fn notify(&self) {
        let presenter = self
            .presenter
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(cb) = presenter {
            let snapshot = self.held();
            cb(&snapshot);
        }
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(i64::MAX as u128) as i64
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn request(path: &str) -> Arc<PendingItem> {
        let raw = format!("GET {path} HTTP/1.1\r\nHost: example.test\r\n\r\n");
        PendingItem::new_http(
            Some(HttpService::new("example.test", 80, false)),
            HttpMessage::new(raw.into_bytes()),
            true,
            None,
        )
    }

    #[test]
    fn every_held_message_is_listed_and_released_independently_in_any_order() {
        // Arrange
        let queue = Arc::new(InterceptQueue::default());
        let snapshots: Arc<Mutex<Vec<Vec<u64>>>> = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&snapshots);
        queue.set_presenter(Some(Arc::new(move |held| {
            recorded
                .lock()
                .unwrap()
                .push(held.iter().map(|item| item.id).collect());
        })));
        let (a, b, c) = (request("/a"), request("/b"), request("/c"));

        // Act
        let ha = {
            let q = Arc::clone(&queue);
            let item = Arc::clone(&a);
            std::thread::spawn(move || q.submit(item))
        };
        let hb = {
            let q = Arc::clone(&queue);
            let item = Arc::clone(&b);
            std::thread::spawn(move || q.submit(item))
        };
        let hc = {
            let q = Arc::clone(&queue);
            let item = Arc::clone(&c);
            std::thread::spawn(move || q.submit(item))
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        while queue.held().len() < 3 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }

        // Assert all three held at once, drop middle first, then Forward all
        assert_eq!(queue.held().len(), 3);
        assert_eq!(queue.pending_count(), 2);

        let edited_a = b"GET /a-edited HTTP/1.1\r\nHost: example.test\r\n\r\n".to_vec();
        assert!(a.was_edited(Some(&edited_a)));

        b.resolve(Action::Drop, None);
        queue.completed(b.id);
        assert_eq!(hb.join().unwrap(), (Action::Drop, None));
        assert!(!ha.is_finished());
        assert!(!hc.is_finished());
        assert_eq!(queue.held().len(), 2);

        queue.release_all();
        assert_eq!(ha.join().unwrap(), (Action::Forward, None));
        assert_eq!(hc.join().unwrap(), (Action::Forward, None));
        assert!(queue.held().is_empty());
        assert!(snapshots.lock().unwrap().last().is_some_and(Vec::is_empty));
    }

    #[test]
    fn without_presenter_a_message_forwards_immediately() {
        // Arrange
        let queue = InterceptQueue::default();
        let item = request("/x");

        // Act
        let decision = queue.submit(item);

        // Assert
        assert_eq!(decision, (Action::Forward, None));
    }

    #[test]
    fn drop_all_drops_every_held_message() {
        // Arrange
        let queue = Arc::new(InterceptQueue::default());
        queue.set_presenter(Some(Arc::new(|_| {})));
        let (one, two) = (request("/1"), request("/2"));

        // Act
        let h1 = {
            let q = Arc::clone(&queue);
            let item = Arc::clone(&one);
            std::thread::spawn(move || q.submit(item))
        };
        let h2 = {
            let q = Arc::clone(&queue);
            let item = Arc::clone(&two);
            std::thread::spawn(move || q.submit(item))
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        while queue.held().len() < 2 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        queue.resolve_all(Action::Drop);

        // Assert
        assert_eq!(h1.join().unwrap(), (Action::Drop, None));
        assert_eq!(h2.join().unwrap(), (Action::Drop, None));
        assert!(queue.held().is_empty());
    }
}
