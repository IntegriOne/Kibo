//! One saved frame from core.WebSocketMessage.
use super::project_store::{BODY, ProjectStore};
use serde::{Deserialize, Serialize};
use std::{
    io,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU64, Ordering},
    },
    time::SystemTime,
};

static NEXT_MESSAGE_ID: AtomicU64 = AtomicU64::new(1);

/// Disk position and full byte length for an offloaded WebSocket frame payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameLocation {
    pub offset: u64,
    pub len: usize,
}

pub type Disk = Arc<Mutex<ProjectStore>>;
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> io::Result<MutexGuard<'_, T>> {
    mutex
        .lock()
        .map_err(|_| io::Error::other("frame storage lock poisoned"))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Direction {
    C2S,
    S2C,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Op {
    Continuation,
    Text,
    Binary,
    Close,
    Ping,
    Pong,
    Other,
}

impl From<u8> for Op {
    fn from(code: u8) -> Self {
        match code {
            0 => Self::Continuation,
            1 => Self::Text,
            2 => Self::Binary,
            8 => Self::Close,
            9 => Self::Ping,
            10 => Self::Pong,
            _ => Self::Other,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Metadata {
    pub connection_id: i32,
    pub host: String,
    pub direction: Direction,
    pub op: Op,
    pub time: SystemTime,
    pub edited: bool,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub tls: bool,
    #[serde(default)]
    pub listener_port: u16,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub highlight: String,
}

#[derive(Serialize, Deserialize)]
struct Index {
    #[serde(default)]
    id: u64,
    meta: Metadata,
    offset: u64,
    len: usize,
    preview: String,
}

enum Payload {
    Resident(Arc<[u8]>),
    Stored { disk: Disk, offset: u64 },
}

pub struct WebSocketMessage {
    id: u64,
    pub meta: Metadata,
    payload: Payload,
    len: usize,
    preview: String,
}

/// Builds a bounded one-line preview (`120` hex chars / `60` bytes for binary) without copying the full frame.
pub fn preview_of(op: Op, bytes: &[u8]) -> String {
    preview(op, bytes)
}

fn preview(op: Op, bytes: &[u8]) -> String {
    const LIMIT: usize = 120;
    if op != Op::Text {
        let mut text = hex::encode(&bytes[..bytes.len().min(LIMIT / 2)]);
        if bytes.len() > LIMIT / 2 {
            text.push_str("...");
        }
        return text;
    }
    let mut text = String::new();
    let mut space = false;
    let mut units = 0;
    for ch in String::from_utf8_lossy(bytes).chars() {
        let ws = ch.is_ascii_whitespace() || ch == '\x0b';
        if ws && space {
            continue;
        }
        space = ws;
        units += ch.len_utf16();
        if units > LIMIT {
            text.push_str("...");
            break;
        }
        text.push(if ws { ' ' } else { ch });
    }
    text
}

impl WebSocketMessage {
    pub fn new(
        connection_id: i32,
        host: impl Into<String>,
        direction: Direction,
        op: Op,
        data: Vec<u8>,
        edited: bool,
    ) -> Self {
        Self {
            id: NEXT_MESSAGE_ID.fetch_add(1, Ordering::Relaxed),
            meta: Metadata {
                connection_id,
                host: host.into(),
                direction,
                op,
                time: SystemTime::now(),
                edited,
                url: String::new(),
                tls: false,
                listener_port: 0,
                notes: String::new(),
                highlight: String::new(),
            },
            len: data.len(),
            preview: preview(op, &data),
            payload: Payload::Resident(data.into()),
        }
    }
    /// Returns the stable message identifier assigned to this WebSocket frame.
    pub fn id(&self) -> u64 {
        self.id
    }
    /// Returns the on-disk offset and original byte length when offloaded, or `None` while resident.
    pub fn location(&self) -> Option<FrameLocation> {
        match &self.payload {
            Payload::Resident(_) => None,
            Payload::Stored { offset, .. } => Some(FrameLocation {
                offset: *offset,
                len: self.len,
            }),
        }
    }
    pub fn with_connection(mut self, url: impl Into<String>, tls: bool, port: u16) -> Self {
        self.meta.url = url.into();
        self.meta.tls = tls;
        self.meta.listener_port = port;
        self
    }
    pub fn payload(&self) -> io::Result<Arc<[u8]>> {
        match &self.payload {
            Payload::Resident(p) => Ok(Arc::clone(p)),
            Payload::Stored { disk, offset } => lock(disk)?.read_body(*offset),
        }
    }
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub fn preview(&self) -> &str {
        &self.preview
    }
    pub fn is_offloaded(&self) -> bool {
        matches!(&self.payload, Payload::Stored { .. })
    }
    pub fn text(&self) -> io::Result<String> {
        let data = self.payload()?;
        Ok(if self.meta.op == Op::Text {
            String::from_utf8_lossy(&data).into_owned()
        } else {
            hex::encode(&data)
        })
    }
    pub fn offload(&mut self, disk: &Disk) -> io::Result<()> {
        if matches!(&self.payload, Payload::Stored { disk: old, .. } if Arc::ptr_eq(old, disk)) {
            return Ok(());
        }
        // An offset from a different project cannot be reused in this index.
        let data = self.payload()?;
        let offset = lock(disk)?.append(BODY, &data)?;
        self.len = data.len();
        self.payload = Payload::Stored {
            disk: Arc::clone(disk),
            offset,
        };
        Ok(())
    }
    /// Rust index records use serde JSON. legacy ObjectStreams need a separate reader.
    pub fn index_bytes(&self) -> io::Result<Vec<u8>> {
        let Payload::Stored { offset, .. } = &self.payload else {
            return Err(io::Error::other("frame has not been written"));
        };
        let index = Index {
            id: self.id,
            meta: self.meta.clone(),
            offset: *offset,
            len: self.len,
            preview: self.preview.clone(),
        };
        serde_json::to_vec(&index).map_err(io::Error::other)
    }
    pub fn from_index(data: &[u8], disk: Disk) -> io::Result<Self> {
        let index: Index = serde_json::from_slice(data)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let id = if index.id == 0 {
            NEXT_MESSAGE_ID.fetch_add(1, Ordering::Relaxed)
        } else {
            index.id
        };
        Ok(Self {
            id,
            meta: index.meta,
            payload: Payload::Stored {
                disk,
                offset: index.offset,
            },
            len: index.len,
            preview: index.preview,
        })
    }
    pub fn written_to(&self, disk: &Disk) -> io::Result<Self> {
        let payload = self.payload()?;
        let mut copy = Self {
            id: self.id,
            meta: self.meta.clone(),
            len: payload.len(),
            preview: self.preview.clone(),
            payload: Payload::Resident(payload),
        };
        copy.offload(disk)?;
        Ok(copy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn binary_preview_truncates_to_120_hex_chars_while_preserving_original_length() {
        let payload: Vec<u8> = (0..1000).map(|i| (i & 0xFF) as u8).collect();
        let msg = WebSocketMessage::new(
            1,
            "example.com",
            Direction::S2C,
            Op::Binary,
            payload.clone(),
            false,
        );
        let expected = format!("{}...", hex::encode(&payload[..60]));
        assert_eq!(msg.preview(), expected);
        assert_eq!(msg.preview().len(), 123);
        assert_eq!(msg.len(), 1000);

        let short = [0x00, 0x01, 0x7F, 0xFF];
        assert_eq!(preview_of(Op::Binary, &short), "00017fff");
    }

    #[test]
    fn preview_and_offload_of_two_megabyte_frame_keep_full_length_and_reload_exact() {
        let dir = tempdir().unwrap();
        let store_path = dir.path().join("frames.store");
        let store = Arc::new(Mutex::new(
            ProjectStore::open(&store_path, 8 * 1024 * 1024).unwrap(),
        ));
        let large: Vec<u8> = (0..(2 << 20)).map(|i| ((i * 31) & 0xFF) as u8).collect();
        let mut msg = WebSocketMessage::new(
            7,
            "example.com",
            Direction::S2C,
            Op::Binary,
            large.clone(),
            false,
        );
        let msg_id = msg.id();
        assert_eq!(msg.preview().len(), 123);
        assert_eq!(msg.len(), 2 << 20);

        msg.offload(&store).unwrap();
        assert!(msg.is_offloaded());
        assert_eq!(msg.id(), msg_id);
        assert_eq!(msg.len(), 2 << 20);
        assert_eq!(msg.preview().len(), 123);
        assert_eq!(msg.location().map(|l| l.len), Some(2 << 20));
        assert_eq!(msg.payload().unwrap().as_ref(), large.as_slice());
    }
}
