//! Bounded saved-frame history from core.WebSocketStore.
use super::{
    project_options::DEFAULT_WS_MEMORY_MB,
    project_store::{ProjectStore, WS},
    web_socket_message::{Direction, Disk, FrameLocation, Op, WebSocketMessage, lock},
};
use std::{
    collections::{HashMap, VecDeque},
    fs, io,
    path::Path,
    sync::{
        Arc, Mutex,
        mpsc::{self, Receiver, RecvTimeoutError, SyncSender},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

pub type Frame = Arc<Mutex<WebSocketMessage>>;

/// Lightweight per-connection frame index entry separated from full frame payloads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrameSummary {
    pub message_id: u64,
    pub store_index: usize,
    pub connection_id: i32,
    pub connection_position: usize,
    pub host: String,
    pub direction: Direction,
    pub op: Op,
    pub len: usize,
    pub preview: String,
    pub offloaded: bool,
    pub location: Option<FrameLocation>,
}

pub trait Listener: Send + Sync {
    fn message_added(&self, frame: &Frame);
    fn message_removed(&self, _frame: &Frame) {}
    fn reloaded(&self, _frames: &[Frame]) {}
}

struct Writer {
    disk: Disk,
    tx: SyncSender<Frame>,
    completed: Receiver<(usize, io::Result<()>)>,
    handle: JoinHandle<io::Result<()>>,
    pending: usize,
}

impl Writer {
    fn start(disk: Disk) -> io::Result<Self> {
        let (tx, rx) = mpsc::sync_channel::<Frame>(4096);
        let (done, completed) = mpsc::channel();
        let target = Arc::clone(&disk);
        let handle = crate::core::resource_pool::spawn_managed(
            crate::core::resource_pool::ThreadClass::Service,
            "ws-offload",
            move || {
                let interval = Duration::from_secs(2);
                let mut last = Instant::now();
                loop {
                    match rx.recv_timeout(interval.saturating_sub(last.elapsed())) {
                        Ok(frame) => {
                            let mut message = lock(&frame)?;
                            let size = message.len();
                            let result = message.offload(&target).and_then(|()| {
                                let index = message.index_bytes()?;
                                lock(&target)?.append(WS, &index)?;
                                Ok(())
                            });
                            drop(message);
                            if done.send((size, result)).is_err() {
                                break;
                            }
                        }
                        Err(RecvTimeoutError::Timeout) => {}
                        Err(RecvTimeoutError::Disconnected) => break,
                    }
                    if last.elapsed() >= interval {
                        lock(&target)?.sync()?;
                        last = Instant::now();
                    }
                }
                lock(&target)?.sync()
            })?;
        Ok(Self {
            disk,
            tx,
            completed,
            handle,
            pending: 0,
        })
    }
    fn submit(&mut self, frame: Frame, len: usize) -> io::Result<()> {
        const BUDGET: usize = 64 * 1024 * 1024;
        while let Ok((size, result)) = self.completed.try_recv() {
            self.pending = self.pending.saturating_sub(size);
            result?;
        }
        while self.pending != 0 && self.pending.saturating_add(len) > BUDGET {
            let (size, result) = self
                .completed
                .recv()
                .map_err(|_| io::Error::other("frame writer stopped"))?;
            self.pending = self.pending.saturating_sub(size);
            result?;
        }
        self.tx
            .send(frame)
            .map_err(|_| io::Error::other("frame writer stopped"))?;
        self.pending += len;
        Ok(())
    }
    fn finish(self) -> io::Result<()> {
        drop(self.tx);
        self.handle
            .join()
            .map_err(|_| io::Error::other("frame writer panicked"))??;
        for (_, result) in self.completed {
            result?;
        }
        Ok(())
    }
}

pub struct WebSocketStore {
    frames: VecDeque<Frame>,
    listeners: Vec<Arc<dyn Listener>>,
    cap: usize,
    resident: usize,
    writer: Option<Writer>,
    temp: Option<tempfile::TempPath>,
}

impl Default for WebSocketStore {
    fn default() -> Self {
        Self {
            frames: VecDeque::new(),
            listeners: Vec::new(),
            cap: DEFAULT_WS_MEMORY_MB as usize * 1024 * 1024,
            resident: 0,
            writer: None,
            temp: None,
        }
    }
}
impl WebSocketStore {
    pub fn use_disk_store(&mut self, dir: &Path) -> io::Result<()> {
        fs::create_dir_all(dir)?;
        let file = tempfile::Builder::new()
            .prefix("ws-")
            .suffix(".store")
            .tempfile_in(dir)?
            .into_temp_path();
        let store = ProjectStore::open(&file, 32 * 1024 * 1024)?;
        self.use_store(Arc::new(Mutex::new(store)))?;
        self.temp = Some(file);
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
            let result = writer.finish();
            self.resident = self.count_resident()?;
            result?;
        }
        Ok(())
    }
    pub fn add(&mut self, message: WebSocketMessage) -> io::Result<()> {
        let len = if message.is_offloaded() {
            0
        } else {
            message.len()
        };
        let frame = Arc::new(Mutex::new(message));
        self.frames.push_back(Arc::clone(&frame));
        if self.writer.is_none() {
            self.resident += len;
        }
        for listener in &self.listeners {
            listener.message_added(&frame);
        }
        if let Some(writer) = &mut self.writer {
            let size = lock(&frame)?.len();
            writer.submit(frame, size)
        } else {
            self.evict()
        }
    }
    fn evict(&mut self) -> io::Result<()> {
        if self.writer.is_some() || self.cap == 0 {
            return Ok(());
        }
        let mut i = 0;
        while self.resident > self.cap && i < self.frames.len() {
            if lock(&self.frames[i])?.is_offloaded() {
                i += 1;
            } else {
                self.remove(i)?;
            }
        }
        Ok(())
    }
    pub fn set_cap_bytes(&mut self, cap: usize) -> io::Result<()> {
        self.cap = cap;
        self.evict()
    }
    pub fn cap_bytes(&self) -> usize {
        self.cap
    }
    fn count_resident(&self) -> io::Result<usize> {
        self.frames.iter().try_fold(0, |sum, frame| {
            let f = lock(frame)?;
            Ok(if f.is_offloaded() { sum } else { sum + f.len() })
        })
    }
    pub fn resident_bytes(&self) -> io::Result<usize> {
        if self.writer.is_some() {
            self.count_resident()
        } else {
            Ok(self.resident)
        }
    }
    pub fn all(&self) -> Vec<Frame> {
        self.frames.iter().cloned().collect()
    }
    pub fn recent(&self, max: usize) -> Vec<Frame> {
        self.frames
            .range(self.frames.len().saturating_sub(max)..)
            .cloned()
            .collect()
    }
    pub fn get(&self, i: usize) -> Option<&Frame> {
        self.frames.get(i)
    }
    /// Looks up a frame by its stable [`WebSocketMessage::id`] so full bytes load only on demand.
    pub fn get_by_id(&self, message_id: u64) -> Option<&Frame> {
        self.frames
            .iter()
            .find(|frame| lock(frame).is_ok_and(|msg| msg.id() == message_id))
    }
    /// Returns lightweight per-connection index rows (ID, connection position, full length, preview, location)
    /// without reading full payloads from RAM or disk.
    pub fn summaries(&self) -> io::Result<Vec<FrameSummary>> {
        let mut per_conn: HashMap<i32, usize> = HashMap::new();
        let mut out = Vec::with_capacity(self.frames.len());
        for (store_index, frame) in self.frames.iter().enumerate() {
            let msg = lock(frame)?;
            let pos = per_conn.entry(msg.meta.connection_id).or_insert(0);
            let connection_position = *pos;
            *pos += 1;
            out.push(FrameSummary {
                message_id: msg.id(),
                store_index,
                connection_id: msg.meta.connection_id,
                connection_position,
                host: msg.meta.host.clone(),
                direction: msg.meta.direction,
                op: msg.meta.op,
                len: msg.len(),
                preview: msg.preview().to_owned(),
                offloaded: msg.is_offloaded(),
                location: msg.location(),
            });
        }
        Ok(out)
    }
    /// Returns ordered lightweight index rows belonging strictly to `connection_id`.
    pub fn summaries_for_connection(&self, connection_id: i32) -> io::Result<Vec<FrameSummary>> {
        Ok(self
            .summaries()?
            .into_iter()
            .filter(|s| s.connection_id == connection_id)
            .collect())
    }
    /// Returns frames for `connection_id` in arrival order.
    pub fn for_connection(&self, connection_id: i32) -> io::Result<Vec<Frame>> {
        let mut out = Vec::new();
        for frame in &self.frames {
            if lock(frame)?.meta.connection_id == connection_id {
                out.push(Arc::clone(frame));
            }
        }
        Ok(out)
    }
    pub fn len(&self) -> usize {
        self.frames.len()
    }
    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }
    pub fn clear(&mut self) {
        self.frames.clear();
        self.resident = 0;
    }
    pub fn remove(&mut self, index: usize) -> io::Result<bool> {
        let Some(frame) = self.frames.remove(index) else {
            return Ok(false);
        };
        if self.writer.is_none() {
            let f = lock(&frame)?;
            if !f.is_offloaded() {
                self.resident = self.resident.saturating_sub(f.len());
            }
        }
        for listener in &self.listeners {
            listener.message_removed(&frame);
        }
        Ok(true)
    }
    pub fn replace_all(&mut self, frames: Vec<Frame>) -> io::Result<()> {
        self.frames = frames.into();
        self.resident = self.count_resident()?;
        let items = self.frames.make_contiguous();
        for listener in &self.listeners {
            listener.reloaded(items);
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

impl Drop for WebSocketStore {
    fn drop(&mut self) {
        let _ = self.close_store();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;
    use tempfile::tempdir;

    #[derive(Default)]
    struct RecordingListener {
        added: Mutex<Vec<u64>>,
        removed: Mutex<Vec<u64>>,
    }

    impl Listener for RecordingListener {
        fn message_added(&self, frame: &Frame) {
            if let Ok(msg) = lock(frame) {
                self.added.lock().unwrap().push(msg.id());
            }
        }
        fn message_removed(&self, frame: &Frame) {
            if let Ok(msg) = lock(frame) {
                self.removed.lock().unwrap().push(msg.id());
            }
        }
    }

    fn text_frame(conn_id: i32, index: usize) -> WebSocketMessage {
        let body = format!("{index:04} {}", "x".repeat(995));
        WebSocketMessage::new(
            conn_id,
            "example.com",
            Direction::S2C,
            Op::Text,
            body.into_bytes(),
            false,
        )
    }

    fn await_offload(store: &WebSocketStore) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if store.resident_bytes().unwrap_or(1) == 0 {
                return;
            }
            thread::sleep(Duration::from_millis(5));
        }
        panic!("frames did not offload within timeout");
    }

    #[test]
    fn example_binary_frame_4096_with_truncated_preview_keeps_length_and_payload_across_connections()
     {
        let dir = tempdir().unwrap();
        let mut store = WebSocketStore::default();
        store.use_disk_store(dir.path()).unwrap();

        // Arrange: binary Frame A on connection 1 (4096 bytes, truncated hex preview)
        let payload_a: Vec<u8> = (0..4096).map(|i| ((i * 7 + 3) & 0xFF) as u8).collect();
        let frame_a = WebSocketMessage::new(
            1,
            "ws.example.test",
            Direction::S2C,
            Op::Binary,
            payload_a.clone(),
            false,
        );
        let id_a = frame_a.id();
        assert_eq!(frame_a.len(), 4096);
        assert_eq!(frame_a.preview().len(), 123);

        // Add Frame A and Frame B on a second connection (connection 2).
        store.add(frame_a).unwrap();
        store
            .add(WebSocketMessage::new(
                2,
                "other.example.test",
                Direction::C2S,
                Op::Binary,
                vec![0xAA; 128],
                false,
            ))
            .unwrap();
        await_offload(&store);
        assert!(
            std::fs::read_dir(dir.path()).unwrap().all(|e| !e
                .unwrap()
                .path()
                .to_string_lossy()
                .ends_with(".sqlite3"))
        );

        // Act: switch inspection to connection 2, then return to connection 1 and pick A by ID.
        let conn2 = store.summaries_for_connection(2).unwrap();
        assert_eq!(conn2.len(), 1);
        assert_eq!(conn2[0].len, 128);

        let conn1 = store.summaries_for_connection(1).unwrap();
        assert_eq!(conn1.len(), 1);
        assert_eq!(conn1[0].message_id, id_a);
        assert_eq!(conn1[0].connection_position, 0);
        assert_eq!(conn1[0].len, 4096);
        assert_eq!(conn1[0].preview.len(), 123);
        assert!(conn1[0].location.is_some());

        // Assert: loading full data for active selection A reloads all 4096 bytes intact.
        let active_a = store.get_by_id(id_a).unwrap();
        let guard = lock(active_a).unwrap();
        assert_eq!(guard.len(), 4096);
        assert_eq!(guard.payload().unwrap().as_ref(), payload_a.as_slice());
        drop(guard);
        store.close_store().unwrap();
    }

    #[test]
    fn memory_cap_drops_oldest_frames_and_lowers_immediately() {
        let mut store = WebSocketStore::default();
        let listener = Arc::new(RecordingListener::default());
        let trait_listener: Arc<dyn Listener> = listener.clone();
        store.add_listener(trait_listener);
        store.set_cap_bytes(2500).unwrap();

        let f1 = text_frame(1, 1);
        let f2 = text_frame(1, 2);
        let f3 = text_frame(1, 3);
        let f4 = text_frame(1, 4);
        let id1 = f1.id();
        let id2 = f2.id();
        let id3 = f3.id();
        let id4 = f4.id();

        store.add(f1).unwrap();
        store.add(f2).unwrap();
        assert!(listener.removed.lock().unwrap().is_empty());

        store.add(f3).unwrap();
        store.add(f4).unwrap();
        assert_eq!(*listener.removed.lock().unwrap(), vec![id1, id2]);
        assert_eq!(store.len(), 2);
        assert!(store.get_by_id(id1).is_none());
        assert!(store.get_by_id(id3).is_some() && store.get_by_id(id4).is_some());
        assert!(store.resident_bytes().unwrap() <= 2500);

        // Zero cap keeps everything; lowering cap trims immediately.
        let mut uncapped = WebSocketStore::default();
        let dropped = Arc::new(AtomicUsize::new(0));
        struct CountDrop(Arc<AtomicUsize>);
        impl Listener for CountDrop {
            fn message_added(&self, _: &Frame) {}
            fn message_removed(&self, _: &Frame) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        uncapped.add_listener(Arc::new(CountDrop(dropped.clone())));
        uncapped.set_cap_bytes(0).unwrap();
        for i in 0..20 {
            uncapped.add(text_frame(2, i)).unwrap();
        }
        assert_eq!(uncapped.len(), 20);
        uncapped.set_cap_bytes(2500).unwrap();
        assert_eq!(uncapped.len(), 2);
        assert_eq!(dropped.load(Ordering::Relaxed), 18);
        let recent = uncapped.recent(2);
        assert!(
            lock(&recent[0])
                .unwrap()
                .text()
                .unwrap()
                .starts_with("0018")
        );
        assert!(
            lock(&recent[1])
                .unwrap()
                .text()
                .unwrap()
                .starts_with("0019")
        );
    }

    #[test]
    fn disk_store_offloads_payloads_keeps_summaries_and_reopens_records_exact() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("frames.store");
        let disk = Arc::new(Mutex::new(
            ProjectStore::open(&file, 8 * 1024 * 1024).unwrap(),
        ));
        let mut store = WebSocketStore::default();
        store.use_store(Arc::clone(&disk)).unwrap();

        let a = text_frame(1, 1);
        let b = text_frame(1, 2);
        let c = text_frame(2, 3);
        let payload_a = a.payload().unwrap().to_vec();
        let text_b = b.text().unwrap();
        let payload_c = c.payload().unwrap().to_vec();

        store.add(a).unwrap();
        store.add(b).unwrap();
        store.add(c).unwrap();
        await_offload(&store);
        assert_eq!(store.resident_bytes().unwrap(), 0);
        store.set_cap_bytes(1).unwrap();
        assert_eq!(store.len(), 3);

        let all_summaries = store.summaries().unwrap();
        assert_eq!(all_summaries.len(), 3);
        assert_eq!(all_summaries[0].connection_position, 0);
        assert_eq!(all_summaries[1].connection_position, 1);
        assert_eq!(all_summaries[2].connection_position, 0);
        assert_eq!(all_summaries[0].len, 1000);
        assert!(all_summaries[0].preview.starts_with("0001"));
        store.close_store().unwrap();

        // Reopen from disk store and decode all WS records byte-exact.
        let mut reopened = ProjectStore::open(&file, 8 * 1024 * 1024).unwrap();
        let disk_handle = Arc::new(Mutex::new(
            ProjectStore::open(&file, 8 * 1024 * 1024).unwrap(),
        ));
        let mut loaded = Vec::new();
        reopened
            .scan(false, |kind, _, data| {
                if kind == WS
                    && let Some(bytes) = data
                {
                    loaded.push(
                        WebSocketMessage::from_index(bytes, Arc::clone(&disk_handle)).unwrap(),
                    );
                }
            })
            .unwrap();
        assert_eq!(loaded.len(), 3);
        assert_eq!(loaded[0].payload().unwrap().as_ref(), payload_a.as_slice());
        assert_eq!(loaded[1].text().unwrap(), text_b);
        assert_eq!(loaded[2].payload().unwrap().as_ref(), payload_c.as_slice());
        assert!(loaded[0].preview().starts_with("0001"));
    }
}
