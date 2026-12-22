//! Ordered HTTP history and background persistence from core.MessageStore.
use super::{
    log_entry::{Disk, LogEntry, lock},
    project_options::{AUDIT_TOOL, DEFAULT_AUDIT_MEMORY_MB},
    project_store::{ENTRY, ProjectStore, TOMBSTONE},
};
use std::{
    collections::VecDeque,
    fs, io,
    path::Path,
    sync::{
        Arc, Mutex,
        mpsc::{self, Receiver, RecvTimeoutError, SyncSender},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

pub type Entry = Arc<Mutex<LogEntry>>;

pub trait Listener: Send + Sync {
    fn entry_added(&self, entry: &Entry);
    fn entry_updated(&self, entry: &Entry);
    fn entry_removed(&self, _entry: &Entry) {}
    fn reloaded(&self, _entries: &[Entry]) {}
}

enum Change {
    Save(Entry),
    Remove(u32),
}

impl Change {
    fn apply(self, disk: &Disk) -> io::Result<()> {
        match self {
            Self::Remove(number) => {
                lock(disk)?.append(TOMBSTONE, &number.to_be_bytes())?;
            }
            Self::Save(entry) => {
                let record = {
                    let mut item = lock(&entry)?;
                    item.offload(disk)?;
                    item.index_bytes()?
                };
                lock(disk)?.append(ENTRY, &record)?;
            }
        }
        Ok(())
    }
}

struct Writer {
    disk: Disk,
    queue: SyncSender<(Change, usize)>,
    results: Receiver<(usize, io::Result<()>)>,
    pending: usize,
    worker: JoinHandle<io::Result<()>>,
}

impl Writer {
    fn start(disk: Disk) -> io::Result<Self> {
        let (queue, inbox) = mpsc::sync_channel::<(Change, usize)>(4096);
        let (finished, results) = mpsc::channel();
        let target = Arc::clone(&disk);
        let worker = crate::core::resource_pool::spawn_managed(
            crate::core::resource_pool::ThreadClass::Service,
            "traffic-offload",
            move || {
                let interval = Duration::from_secs(2);
                let mut last = Instant::now();
                loop {
                    match inbox.recv_timeout(interval.saturating_sub(last.elapsed())) {
                        Ok((change, bytes)) => {
                            let result = change.apply(&target);
                            if finished.send((bytes, result)).is_err() {
                                break;
                            }
                        }
                        Err(RecvTimeoutError::Timeout) => {}
                        Err(RecvTimeoutError::Disconnected) => break,
                    }
                    if last.elapsed() >= interval {
                        let result = lock(&target)?.sync();
                        if result.is_err() && finished.send((0, result)).is_err() {
                            break;
                        }
                        last = Instant::now();
                    }
                }
                lock(&target)?.sync()
            })?;
        Ok(Self {
            disk,
            queue,
            results,
            pending: 0,
            worker,
        })
    }

    /// Account for completed tasks even on failure. A previous write error is
    /// reported after the new change has been queued, never in its place.
    fn submit(&mut self, change: Change, bytes: usize) -> io::Result<()> {
        const BUDGET: usize = 64 * 1024 * 1024;
        let mut status = Ok(());
        while let Ok((n, result)) = self.results.try_recv() {
            self.pending = self.pending.saturating_sub(n);
            status = status.and(result);
        }
        while self.pending > 0 && self.pending.saturating_add(bytes) > BUDGET {
            let (n, result) = self
                .results
                .recv()
                .map_err(|_| io::Error::other("history writer stopped"))?;
            self.pending = self.pending.saturating_sub(n);
            status = status.and(result);
        }
        self.queue
            .send((change, bytes))
            .map_err(|_| io::Error::other("history writer stopped"))?;
        self.pending += bytes;
        status
    }
    fn finish(self) -> io::Result<()> {
        drop(self.queue);
        self.worker
            .join()
            .map_err(|_| io::Error::other("history writer panicked"))??;
        for (_, result) in self.results {
            result?;
        }
        Ok(())
    }
}

struct Row {
    entry: Entry,
    // The last accounted size may differ from an entry edited after insertion.
    audit_size: Option<usize>,
}

impl Row {
    fn new(entry: Entry) -> io::Result<Self> {
        let audit_size = {
            let item = lock(&entry)?;
            (item.meta.tool == AUDIT_TOOL).then(|| item.bytes())
        };
        Ok(Self { entry, audit_size })
    }
}

pub struct MessageStore {
    entries: VecDeque<Row>,
    listeners: Vec<Arc<dyn Listener>>,
    audit_cap: usize,
    audit_bytes: usize,
    writer: Option<Writer>,
    temporary: Option<tempfile::TempPath>,
}

impl Default for MessageStore {
    fn default() -> Self {
        Self {
            entries: VecDeque::new(),
            listeners: Vec::new(),
            audit_cap: DEFAULT_AUDIT_MEMORY_MB as usize * 1024 * 1024,
            audit_bytes: 0,
            writer: None,
            temporary: None,
        }
    }
}

impl MessageStore {
    pub fn use_disk_store(&mut self, dir: &Path) -> io::Result<()> {
        fs::create_dir_all(dir)?;
        let path = tempfile::Builder::new()
            .prefix("traffic-")
            .suffix(".store")
            .tempfile_in(dir)?
            .into_temp_path();
        let disk = ProjectStore::open(&path, 32 * 1024 * 1024)?;
        self.use_store(Arc::new(Mutex::new(disk)))?;
        self.temporary = Some(path);
        Ok(())
    }
    pub fn use_store(&mut self, disk: Disk) -> io::Result<()> {
        self.close_store()?;
        self.writer = Some(Writer::start(disk)?);
        Ok(())
    }
    pub fn disk_store(&self) -> Option<&Disk> {
        self.writer.as_ref().map(|writer| &writer.disk)
    }
    pub fn close_store(&mut self) -> io::Result<()> {
        if let Some(writer) = self.writer.take() {
            writer.finish()?;
        }
        Ok(())
    }

    pub fn add(&mut self, entry: Entry) -> io::Result<()> {
        let row = Row::new(Arc::clone(&entry))?;
        let audit = row.audit_size.is_some();
        self.audit_bytes = self
            .audit_bytes
            .saturating_add(row.audit_size.unwrap_or_default());
        self.entries.push_back(row);
        for listener in &self.listeners {
            listener.entry_added(&entry);
        }
        if audit {
            self.evict_audit();
        } else if let Some(writer) = &mut self.writer {
            let size = lock(&entry)?.bytes();
            writer.submit(Change::Save(entry), size)?;
        }
        Ok(())
    }

    /// Inserts `next` or merges its changes into the existing entry with the same
    /// sequence ID (`meta.number`), returning `(added, entry)` without duplicating rows.
    pub fn upsert(&mut self, next: LogEntry) -> io::Result<(bool, Entry)> {
        if let Some(existing) = self.get_by_id(next.meta.number).cloned() {
            let req = next.request()?;
            let resp = next.response()?;
            let orig_req = next.original_request()?;
            let orig_resp = next.original_response()?;
            {
                let mut current = lock(&existing)?;
                if !next.meta.tool.is_empty() {
                    current.meta.tool = next.meta.tool;
                }
                if !next.meta.remote_ip.is_empty() {
                    current.meta.remote_ip = next.meta.remote_ip;
                }
                if next.meta.duration_millis >= 0 {
                    current.meta.duration_millis = next.meta.duration_millis;
                }
                if next.meta.listener_port != 0 {
                    current.meta.listener_port = next.meta.listener_port;
                }
                if !next.meta.error.is_empty() {
                    current.meta.error = next.meta.error;
                }
                current.meta.edited |= next.meta.edited;
                if let Some(req) = req {
                    current.set_request(Some((*req).clone()));
                }
                if let Some(resp) = resp {
                    current.set_response(Some((*resp).clone()));
                }
                if let Some(orig_req) = orig_req {
                    current.set_original_request(Some((*orig_req).clone()));
                }
                if let Some(orig_resp) = orig_resp {
                    current.set_original_response(Some((*orig_resp).clone()));
                }
            }
            self.updated(&existing)?;
            return Ok((false, existing));
        }
        let entry = Arc::new(Mutex::new(next));
        self.add(Arc::clone(&entry))?;
        Ok((true, entry))
    }

    fn evict_audit(&mut self) {
        if self.audit_cap == 0 || self.audit_bytes <= self.audit_cap {
            return;
        }
        let mut discarded = Vec::new();
        self.entries.retain(|row| {
            if self.audit_bytes > self.audit_cap {
                if let Some(size) = row.audit_size {
                    self.audit_bytes = self.audit_bytes.saturating_sub(size);
                    discarded.push(Arc::clone(&row.entry));
                    return false;
                }
            }
            true
        });
        for entry in discarded {
            for listener in &self.listeners {
                listener.entry_removed(&entry);
            }
        }
    }
    pub fn set_audit_cap_bytes(&mut self, limit: usize) {
        self.audit_cap = limit;
        self.evict_audit();
    }
    pub fn audit_cap_bytes(&self) -> usize {
        self.audit_cap
    }
    pub fn audit_bytes(&self) -> usize {
        self.audit_bytes
    }

    /// Called after releasing the entry guard. Newly arrived responses count
    /// toward the cap, and a metadata-only change reuses existing body offsets.
    pub fn updated(&mut self, entry: &Entry) -> io::Result<()> {
        let (audit, size) = {
            let item = lock(entry)?;
            (item.meta.tool == AUDIT_TOOL, item.bytes())
        };
        let mut result = Ok(());
        if audit {
            if let Some(row) = self
                .entries
                .iter_mut()
                .find(|r| Arc::ptr_eq(&r.entry, entry))
            {
                let previous = row.audit_size.replace(size).unwrap_or_default();
                self.audit_bytes = self
                    .audit_bytes
                    .saturating_sub(previous)
                    .saturating_add(size);
            }
        } else if let Some(writer) = &mut self.writer {
            result = writer.submit(Change::Save(Arc::clone(entry)), size);
        }
        for listener in &self.listeners {
            listener.entry_updated(entry);
        }
        if audit {
            self.evict_audit();
        }
        result
    }
    pub fn all(&self) -> Vec<Entry> {
        self.entries
            .iter()
            .map(|row| Arc::clone(&row.entry))
            .collect()
    }
    pub fn get(&self, index: usize) -> Option<&Entry> {
        self.entries.get(index).map(|row| &row.entry)
    }
    /// Looks up an entry by its stable sequence ID (`meta.number`) across list shifts or offloads.
    pub fn get_by_id(&self, number: u32) -> Option<&Entry> {
        self.entries
            .iter()
            .find(|row| lock(&row.entry).is_ok_and(|item| item.meta.number == number))
            .map(|row| &row.entry)
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn clear(&mut self) {
        self.entries.clear();
        self.audit_bytes = 0;
    }
    pub fn remove(&mut self, entry: &Entry) -> io::Result<bool> {
        let Some(index) = self
            .entries
            .iter()
            .position(|r| Arc::ptr_eq(&r.entry, entry))
        else {
            return Ok(false);
        };
        let Some(row) = self.entries.remove(index) else {
            return Ok(false);
        };
        if let Some(size) = row.audit_size {
            self.audit_bytes = self.audit_bytes.saturating_sub(size);
        } else if let Some(writer) = &mut self.writer {
            let number = lock(entry)?.meta.number;
            writer.submit(Change::Remove(number), 0)?;
        }
        Ok(true)
    }
    pub fn replace_all(&mut self, entries: &[Entry]) -> io::Result<()> {
        let rows: VecDeque<_> = entries
            .iter()
            .cloned()
            .map(Row::new)
            .collect::<io::Result<_>>()?;
        self.audit_bytes = rows
            .iter()
            .filter_map(|row| row.audit_size)
            .fold(0usize, usize::saturating_add);
        self.entries = rows;
        for listener in &self.listeners {
            listener.reloaded(entries);
        }
        Ok(())
    }
    pub fn add_listener(&mut self, listener: Arc<dyn Listener>) {
        self.listeners.push(listener);
    }
    pub fn remove_listener(&mut self, listener: &Arc<dyn Listener>) {
        self.listeners.retain(|l| !Arc::ptr_eq(l, listener));
    }
}
impl Drop for MessageStore {
    fn drop(&mut self) {
        let _ = self.close_store();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{http_message::HttpMessage, http_service::HttpService};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;
    use tempfile::tempdir;

    #[derive(Default)]
    struct RecordingListener {
        added: Mutex<Vec<u32>>,
        updated: Mutex<Vec<u32>>,
        removed: Mutex<Vec<u32>>,
        reloaded_count: AtomicUsize,
    }

    impl Listener for RecordingListener {
        fn entry_added(&self, entry: &Entry) {
            if let Ok(item) = lock(entry) {
                self.added.lock().unwrap().push(item.meta.number);
            }
        }
        fn entry_updated(&self, entry: &Entry) {
            if let Ok(item) = lock(entry) {
                self.updated.lock().unwrap().push(item.meta.number);
            }
        }
        fn entry_removed(&self, entry: &Entry) {
            if let Ok(item) = lock(entry) {
                self.removed.lock().unwrap().push(item.meta.number);
            }
        }
        fn reloaded(&self, _entries: &[Entry]) {
            self.reloaded_count.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn make_entry(tool: &str, path: &str, ct: &str, body: &str) -> Entry {
        let svc = HttpService::new("example.com", 80, false);
        let req = HttpMessage::new(
            format!("GET {path} HTTP/1.1\r\nHost: example.com\r\n\r\n").into_bytes(),
        );
        let mut entry = LogEntry::new(tool, svc, Some(req));
        let resp = HttpMessage::new(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nSet-Cookie: sid=abc; Path=/\r\n\r\n{body}"
            )
            .into_bytes(),
        );
        entry.set_response(Some(resp));
        Arc::new(Mutex::new(entry))
    }

    fn await_offload(entry: &Entry) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if lock(entry).is_ok_and(|e| e.is_offloaded()) {
                return;
            }
            thread::sleep(Duration::from_millis(5));
        }
        panic!("entry was not offloaded before timeout");
    }

    #[test]
    fn example_entry_a_survives_100_synthetic_transactions_and_offload_without_sqlite() {
        let dir = tempdir().unwrap();
        let mut store = MessageStore::default();

        // Arrange: Entry A selected in RAM, no SQLite database present.
        let entry_a = make_entry("proxy", "/item-a?token=1", "text/plain", "alpha-body");
        let (id_a, req_a, resp_a) = {
            let guard = lock(&entry_a).unwrap();
            (
                guard.meta.number,
                guard.request().unwrap().unwrap().raw().to_vec(),
                guard.response().unwrap().unwrap().raw().to_vec(),
            )
        };
        store.add(Arc::clone(&entry_a)).unwrap();

        // Act: append 100 synthetic transactions (keeping active session in RAM, no project sqlite).
        for i in 0..100 {
            let synth = make_entry("proxy", &format!("/synth/{i}"), "text/plain", "synthetic");
            store.add(synth).unwrap();
        }
        assert_eq!(store.len(), 101);
        assert!(
            std::fs::read_dir(dir.path()).unwrap().all(|e| !e
                .unwrap()
                .path()
                .to_string_lossy()
                .ends_with(".sqlite3"))
        );

        // Assert: Entry A retains stable ID and readable body without reloading into disk store.
        let reopened = store.get_by_id(id_a).unwrap();
        assert!(Arc::ptr_eq(reopened, &entry_a));
        {
            let guard = lock(reopened).unwrap();
            assert_eq!(guard.meta.number, id_a);
            assert_eq!(guard.request().unwrap().unwrap().raw(), req_a.as_slice());
            assert_eq!(guard.response().unwrap().unwrap().raw(), resp_a.as_slice());
        }

        // Verify offload to temporary ProjectStore also preserves Entry A's stable ID and body locations.
        store.use_disk_store(dir.path()).unwrap();
        let extra = make_entry("proxy", "/after-disk", "text/plain", "post-disk-body");
        let id_extra = lock(&extra).unwrap().meta.number;
        store.add(Arc::clone(&extra)).unwrap();
        await_offload(&extra);
        {
            let guard = lock(store.get_by_id(id_extra).unwrap()).unwrap();
            assert_eq!(guard.meta.number, id_extra);
            assert!(guard.body_locations()[0].is_some());
            assert!(guard.body_locations()[1].is_some());
            assert_eq!(guard.response().unwrap().unwrap().body(), b"post-disk-body");
        }
        store.close_store().unwrap();
    }

    #[test]
    fn audit_cap_drops_oldest_audit_probes_only_and_notifies_listeners() {
        let mut store = MessageStore::default();
        let listener = Arc::new(RecordingListener::default());
        let trait_listener: Arc<dyn Listener> = listener.clone();
        store.add_listener(trait_listener);
        store.set_audit_cap_bytes(3500);

        let proxy = make_entry("proxy", "/", "text/plain", &"y".repeat(5000));
        store.add(Arc::clone(&proxy)).unwrap();
        let proxy_id = lock(&proxy).unwrap().meta.number;

        let a1 = make_entry(AUDIT_TOOL, "/1", "text/plain", &"y".repeat(1000));
        let a2 = make_entry(AUDIT_TOOL, "/2", "text/plain", &"y".repeat(1000));
        let a3 = make_entry(AUDIT_TOOL, "/3", "text/plain", &"y".repeat(1000));
        let a4 = make_entry(AUDIT_TOOL, "/4", "text/plain", &"y".repeat(1000));
        let a1_id = lock(&a1).unwrap().meta.number;
        let a4_id = lock(&a4).unwrap().meta.number;

        store.add(Arc::clone(&a1)).unwrap();
        store.add(Arc::clone(&a2)).unwrap();
        store.add(Arc::clone(&a3)).unwrap();
        assert!(listener.removed.lock().unwrap().is_empty());

        store.add(Arc::clone(&a4)).unwrap();
        assert_eq!(*listener.removed.lock().unwrap(), vec![a1_id]);
        assert!(store.get_by_id(proxy_id).is_some());
        assert!(store.get_by_id(a1_id).is_none());
        assert!(store.get_by_id(a4_id).is_some());
        assert!(store.audit_bytes() <= 3500);

        // Lowering cap trims immediately; 0 disables cap.
        let mut uncapped = MessageStore::default();
        uncapped.set_audit_cap_bytes(0);
        for _ in 0..20 {
            uncapped
                .add(make_entry(
                    AUDIT_TOOL,
                    "/p",
                    "text/plain",
                    &"y".repeat(1000),
                ))
                .unwrap();
        }
        assert_eq!(uncapped.len(), 20);
        uncapped.set_audit_cap_bytes(2500);
        assert_eq!(uncapped.len(), 2);

        // replace_all recounts only audit traffic and notifies reloaded without copying bodies.
        let mut restored = MessageStore::default();
        let l2 = Arc::new(RecordingListener::default());
        let l2_dyn: Arc<dyn Listener> = l2.clone();
        restored.add_listener(l2_dyn);
        let list = vec![
            make_entry(AUDIT_TOOL, "/a", "text/plain", &"y".repeat(100)),
            make_entry("proxy", "/b", "text/plain", &"y".repeat(100)),
        ];
        restored.replace_all(&list).unwrap();
        assert_eq!(l2.reloaded_count.load(Ordering::Relaxed), 1);
        assert!(restored.audit_bytes() > 100 && restored.audit_bytes() < 300);
    }

    #[test]
    fn disk_offload_preserves_index_columns_body_locations_original_and_materialise() {
        let dir = tempdir().unwrap();
        let mut store = MessageStore::default();
        store.use_disk_store(dir.path()).unwrap();

        let entry = make_entry(
            "proxy",
            "/app/page.html?q=1",
            "text/html",
            "<html><head><title>Hi there</title></head>x</html>",
        );
        let orig =
            HttpMessage::new(b"HTTP/1.1 200 OK\r\nServer: real\r\n\r\nthe original body".to_vec());
        let (id, req_raw, resp_raw, req_hdr, resp_hdr, resp_body) = {
            let mut guard = lock(&entry).unwrap();
            guard.set_original_response(Some(orig.clone()));
            let req = guard.request().unwrap().unwrap();
            let resp = guard.response().unwrap().unwrap();
            (
                guard.meta.number,
                req.raw().to_vec(),
                resp.raw().to_vec(),
                req.body_offset(),
                resp.body_offset(),
                resp.body().len(),
            )
        };
        store.add(Arc::clone(&entry)).unwrap();
        await_offload(&entry);

        {
            let guard = lock(&entry).unwrap();
            assert!(guard.is_offloaded());
            assert!(!guard.bodies_resident());
            assert_eq!(guard.meta.number, id);
            assert!(guard.body_locations()[0].is_some());
            assert!(guard.body_locations()[1].is_some());
            assert!(guard.body_locations()[3].is_some());

            // Columns and byte breakdowns are served from the heap index.
            assert_eq!(guard.request_info().method, "GET");
            assert_eq!(guard.path_and_query(), "/app/page.html?q=1");
            assert_eq!(guard.request_info().path, "/app/page.html");
            assert_eq!(guard.request_info().query, "q=1");
            assert!(guard.request_info().has_parameters);
            assert_eq!(guard.request_info().extension, "html");
            assert_eq!(guard.response_info().status, 200);
            assert_eq!(guard.response_info().mime, "HTML");
            assert_eq!(guard.response_info().title, "Hi there");
            assert_eq!(guard.response_info().cookies, "sid");
            assert!(guard.has_response());
            assert_eq!(guard.response_len(), resp_raw.len());
            assert_eq!(guard.url(), "http://example.com/app/page.html?q=1");
            assert_eq!(guard.request_info().header_bytes, req_hdr);
            assert_eq!(guard.response_info().header_bytes, resp_hdr);
            assert_eq!(guard.response_body_bytes(), resp_body);

            // Lazy disk reload is byte-exact for edited and original responses.
            assert_eq!(guard.request().unwrap().unwrap().raw(), req_raw.as_slice());
            assert_eq!(
                guard.response().unwrap().unwrap().raw(),
                resp_raw.as_slice()
            );
            assert_eq!(
                guard.original_response().unwrap().unwrap().raw(),
                orig.raw()
            );
            assert_eq!(
                guard.response_for_review().unwrap().unwrap().raw(),
                orig.raw()
            );

            // Materialise returns a resident copy while retaining stable ID.
            let mat = guard.materialise().unwrap();
            assert!(!mat.is_offloaded());
            assert!(mat.bodies_resident());
            assert_eq!(mat.meta.number, id);
            assert_eq!(mat.request().unwrap().unwrap().raw(), req_raw.as_slice());
            assert_eq!(mat.response().unwrap().unwrap().raw(), resp_raw.as_slice());
        }

        // Audit traffic remains in RAM and is never offloaded to disk.
        let audit_entry = make_entry(AUDIT_TOOL, "/probe", "text/html", &"x".repeat(2000));
        store.add(Arc::clone(&audit_entry)).unwrap();
        thread::sleep(Duration::from_millis(200));
        {
            let guard = lock(&audit_entry).unwrap();
            assert!(!guard.is_offloaded());
            assert!(guard.bodies_resident());
            assert_eq!(guard.body_locations(), [None, None, None, None]);
        }

        store.close_store().unwrap();
    }
}
