//! One captured HTTP exchange, corresponding to core.LogEntry.
//! The four message slots are independent so a late response doesn't invalidate
//! the stored request or its pre-edit copy.

use super::{
    http_message::HttpMessage,
    http_service::HttpService,
    project_store::{BODY, ProjectStore},
};
use serde::{Deserialize, Serialize};
use std::{
    io,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU32, Ordering},
    },
    time::SystemTime,
};

/// Convert an absolute capture time using the system offset at that instant.
/// Accept legacy archives without guessing a zone for bare dates.
pub fn local_instant(raw: &str) -> Option<chrono::DateTime<chrono::Local>> {
    use chrono::{DateTime, Local, NaiveDateTime};
    let raw = raw.trim();
    if let Ok(t) = DateTime::parse_from_rfc3339(raw) {
        return Some(t.with_timezone(&Local));
    }
    if let Ok(ms) = raw.parse::<i64>() {
        return DateTime::from_timestamp_millis(ms).map(|t| t.with_timezone(&Local));
    }
    let legacy = NaiveDateTime::parse_from_str(raw, "%a %b %d %H:%M:%S UTC %Y")
        .or_else(|_| NaiveDateTime::parse_from_str(raw, "%Y-%m-%d %H:%M:%S UTC"))
        .or_else(|_| NaiveDateTime::parse_from_str(raw, "%H:%M:%S %d %b %Y UTC"));
    legacy.ok().map(|t| t.and_utc().with_timezone(&Local))
}

pub fn display_time(raw: &str) -> String {
    local_instant(raw).map_or_else(
        || raw.to_owned(),
        |t| t.format("%H:%M:%S %-d %b %Y").to_string(),
    )
}

pub(crate) fn report_time(raw: &str) -> String {
    local_instant(raw).map_or_else(|| raw.to_owned(), |t| t.to_rfc3339())
}

pub type Disk = Arc<Mutex<ProjectStore>>;

pub(crate) fn lock<T>(value: &Mutex<T>) -> io::Result<MutexGuard<'_, T>> {
    value
        .lock()
        .map_err(|_| io::Error::other("history lock poisoned"))
}

static SEQUENCE: AtomicU32 = AtomicU32::new(0);

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct RequestInfo {
    pub method: String,
    pub target: String,
    pub path: String,
    pub query: String,
    pub extension: String,
    pub has_parameters: bool,
    pub header_bytes: usize,
}

impl From<&HttpMessage> for RequestInfo {
    fn from(request: &HttpMessage) -> Self {
        Self {
            method: request.method(),
            target: request.request_target(),
            path: request.path(),
            query: request.query(),
            extension: request.file_extension(),
            has_parameters: request.has_parameters(),
            header_bytes: request.body_offset(),
        }
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct ResponseInfo {
    pub status: u16,
    pub mime: String,
    pub title: String,
    pub cookies: String,
    pub header_bytes: usize,
}

impl From<&HttpMessage> for ResponseInfo {
    fn from(response: &HttpMessage) -> Self {
        let fields = response.headers("Set-Cookie");
        let cookies = fields
            .iter()
            .filter_map(|v| v.split_once('=').map(|(name, _)| name))
            .filter(|name| !name.is_empty())
            .collect::<Vec<_>>()
            .join("; ");
        Self {
            status: response.status_code(),
            mime: response.mime_type().into(),
            title: response.html_title(),
            cookies,
            header_bytes: response.body_offset(),
        }
    }
}

#[derive(Clone, Copy, Default, Serialize, Deserialize, Debug, PartialEq, Eq)]
pub enum Retention {
    #[default]
    Complete,
    HeadersOnly {
        full_length: usize,
    },
    Truncated {
        full_length: usize,
    },
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Metadata {
    pub number: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dashboard_task: Option<u64>,
    pub tool: String,
    pub service: HttpService,
    pub time: SystemTime,
    pub remote_ip: String,
    pub edited: bool,
    pub notes: String,
    #[serde(default)]
    pub off_site_map: bool,
    pub highlight: String,
    pub duration_millis: i64,
    pub listener_port: u16,
    pub error: String,
    #[serde(default)]
    pub retention: Retention,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BodyLocation {
    pub offset: u64,
    pub len: usize,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
struct Location {
    offset: u64,
    len: usize,
}

#[derive(Clone, Default)]
enum Message {
    #[default]
    Missing,
    Resident(Arc<HttpMessage>),
    Stored(Disk, Location),
}

impl Message {
    fn load(&self) -> io::Result<Option<Arc<HttpMessage>>> {
        match self {
            Self::Missing => Ok(None),
            Self::Resident(m) => Ok(Some(Arc::clone(m))),
            Self::Stored(disk, loc) => {
                let bytes = lock(disk)?.read_body(loc.offset)?;
                Ok(Some(Arc::new(HttpMessage::new(bytes.to_vec()))))
            }
        }
    }
    fn resident(&self) -> io::Result<Self> {
        Ok(self.load()?.map_or(Self::Missing, Self::Resident))
    }
    fn store(&self, disk: &Disk) -> io::Result<Self> {
        if let Self::Stored(old, _) = self {
            if Arc::ptr_eq(old, disk) {
                return Ok(self.clone());
            }
        }
        let Some(message) = self.load()? else {
            return Ok(Self::Missing);
        };
        let offset = lock(disk)?.append(BODY, message.raw())?;
        Ok(Self::Stored(
            Arc::clone(disk),
            Location {
                offset,
                len: message.len(),
            },
        ))
    }
    fn len(&self) -> usize {
        match self {
            Self::Missing => 0,
            Self::Resident(m) => m.len(),
            Self::Stored(_, loc) => loc.len,
        }
    }
    fn location(&self) -> io::Result<Option<Location>> {
        match self {
            Self::Missing => Ok(None),
            Self::Stored(_, loc) => Ok(Some(*loc)),
            Self::Resident(_) => Err(io::Error::other(
                "write message bodies before serializing the index",
            )),
        }
    }
}

impl From<Option<HttpMessage>> for Message {
    fn from(value: Option<HttpMessage>) -> Self {
        value.map_or(Self::Missing, |m| Self::Resident(Arc::new(m)))
    }
}

#[derive(Serialize, Deserialize)]
struct Index {
    meta: Metadata,
    request: RequestInfo,
    response: ResponseInfo,
    #[serde(default)]
    original_header_bytes: Option<usize>,
    locations: [Option<Location>; 4],
}

#[derive(Clone)]
pub struct LogEntry {
    pub meta: Metadata,
    request_info: RequestInfo,
    response_info: ResponseInfo,
    original_header_bytes: Option<usize>,
    request: Message,
    response: Message,
    original_request: Message,
    original_response: Message,
}

impl LogEntry {
    pub fn new(
        tool: impl Into<String>,
        service: HttpService,
        request: Option<HttpMessage>,
    ) -> Self {
        let request_info = request.as_ref().map(RequestInfo::from).unwrap_or_default();
        Self {
            meta: Metadata {
                dashboard_task: None,
                number: SEQUENCE.fetch_add(1, Ordering::Relaxed).wrapping_add(1),
                tool: tool.into(),
                service,
                time: SystemTime::now(),
                remote_ip: String::new(),
                edited: false,
                notes: String::new(),
                off_site_map: false,
                highlight: String::new(),
                duration_millis: -1,
                listener_port: 0,
                error: String::new(),
                retention: Retention::Complete,
            },
            request_info,
            response_info: ResponseInfo::default(),
            original_header_bytes: None,
            request: request.into(),
            response: Message::Missing,
            original_request: Message::Missing,
            original_response: Message::Missing,
        }
    }
    pub fn reset_counter() {
        Self::set_counter(0);
    }
    pub fn peek_counter() -> u32 {
        SEQUENCE.load(Ordering::Relaxed)
    }
    pub fn set_counter(number: u32) {
        SEQUENCE.store(number, Ordering::Relaxed);
    }
    pub fn request(&self) -> io::Result<Option<Arc<HttpMessage>>> {
        self.request.load()
    }
    pub fn response(&self) -> io::Result<Option<Arc<HttpMessage>>> {
        self.response.load()
    }
    pub fn original_request(&self) -> io::Result<Option<Arc<HttpMessage>>> {
        self.original_request.load()
    }
    pub fn original_response(&self) -> io::Result<Option<Arc<HttpMessage>>> {
        self.original_response.load()
    }
    pub fn response_for_review(&self) -> io::Result<Option<Arc<HttpMessage>>> {
        if matches!(self.original_response, Message::Missing) {
            self.response()
        } else {
            self.original_response()
        }
    }
    pub fn set_request(&mut self, request: Option<HttpMessage>) {
        self.request_info = request.as_ref().map(RequestInfo::from).unwrap_or_default();
        self.request = request.into();
    }
    pub fn set_response(&mut self, response: Option<HttpMessage>) {
        self.response_info = response
            .as_ref()
            .map(ResponseInfo::from)
            .unwrap_or_default();
        self.response = response.into();
        self.meta.retention = Retention::Complete;
    }
    pub fn set_original_request(&mut self, message: Option<HttpMessage>) {
        self.original_request = message.into();
    }
    pub fn set_original_response(&mut self, message: Option<HttpMessage>) {
        self.original_header_bytes = message.as_ref().map(HttpMessage::body_offset);
        self.original_response = message.into();
    }
    /// Older indexes don't carry this split. Only those need a body read.
    pub fn original_response_sizes(&self) -> io::Result<(usize, usize)> {
        if let Some(headers) = self.original_header_bytes {
            return Ok((
                headers,
                self.original_response.len().saturating_sub(headers),
            ));
        }
        Ok(self
            .original_response()?
            .map_or((0, 0), |m| (m.body_offset(), m.body().len())))
    }

    fn messages(&self) -> [&Message; 4] {
        [
            &self.request,
            &self.response,
            &self.original_request,
            &self.original_response,
        ]
    }
    pub fn is_offloaded(&self) -> bool {
        self.messages()
            .iter()
            .any(|m| matches!(m, Message::Stored(..)))
    }
    /// Returns the on-disk offset and byte length for each offloaded message slot
    /// (`[request, response, original_request, original_response]`).
    pub fn body_locations(&self) -> [Option<BodyLocation>; 4] {
        self.messages().map(|m| match m {
            Message::Stored(_, loc) => Some(BodyLocation {
                offset: loc.offset,
                len: loc.len,
            }),
            Message::Missing | Message::Resident(_) => None,
        })
    }
    pub fn bodies_resident(&self) -> bool {
        self.messages()
            .iter()
            .any(|m| matches!(m, Message::Resident(_)))
    }
    pub fn bytes(&self) -> usize {
        self.messages()
            .iter()
            .fold(0usize, |sum, m| sum.saturating_add(m.len()))
    }
    pub fn has_request(&self) -> bool {
        !matches!(self.request, Message::Missing)
    }
    pub fn has_response(&self) -> bool {
        !matches!(self.response, Message::Missing)
    }
    pub fn request_info(&self) -> &RequestInfo {
        &self.request_info
    }
    pub fn response_info(&self) -> &ResponseInfo {
        &self.response_info
    }

    pub fn request_body_bytes(&self) -> usize {
        self.request
            .len()
            .saturating_sub(self.request_info.header_bytes)
    }
    pub fn response_body_bytes(&self) -> usize {
        self.response
            .len()
            .saturating_sub(self.response_info.header_bytes)
    }
    pub fn response_len(&self) -> usize {
        match self.meta.retention {
            Retention::Complete => self.response.len(),
            Retention::HeadersOnly { full_length } | Retention::Truncated { full_length } => {
                full_length
            }
        }
    }
    pub fn path_and_query(&self) -> &str {
        if self.has_request() {
            &self.request_info.target
        } else {
            "/"
        }
    }
    pub fn url(&self) -> String {
        let target = self.path_and_query();
        if target.starts_with("http://") || target.starts_with("https://") {
            return target.to_owned();
        }
        let mut url = self.meta.service.url();
        if !target.is_empty() && !target.starts_with('/') {
            url.push('/');
        }
        url.push_str(target);
        url
    }

    pub fn body_note(&self) -> Option<String> {
        match self.meta.retention {
            Retention::Complete => None,
            Retention::HeadersOnly { full_length } => Some(format!(
                "Response body not stored in the project ({full_length} bytes with headers). Findings that reference this request retain the full response."
            )),
            Retention::Truncated { full_length } => Some(format!(
                "Response body truncated to the project's size limit; the full response was {full_length} bytes with headers."
            )),
        }
    }

    /// Preserve shared immutable bodies until the saved copy actually changes.
    pub fn slim(&self, drop_body: bool, cap: usize) -> io::Result<Self> {
        let mut copy = self.clone();
        let full_length = self.response_len();
        let size = self.response_body_bytes();
        let (keep, retention) = if drop_body && size > 0 {
            (0, Retention::HeadersOnly { full_length })
        } else if cap != 0 && size > cap {
            (cap, Retention::Truncated { full_length })
        } else {
            return Ok(copy);
        };
        if let Some(response) = self.response()? {
            let end = response
                .body_offset()
                .saturating_add(keep)
                .min(response.len());
            copy.set_response(Some(HttpMessage::new(response.raw()[..end].to_vec())));
            copy.meta.retention = retention;
            copy.set_original_response(None);
        }
        Ok(copy)
    }

    pub fn materialise(&self) -> io::Result<Self> {
        Ok(Self {
            request: self.request.resident()?,
            response: self.response.resident()?,
            original_request: self.original_request.resident()?,
            original_response: self.original_response.resident()?,
            ..self.clone()
        })
    }
    pub fn written_to(&self, disk: &Disk, drop_body: bool, cap: usize) -> io::Result<Self> {
        let mut copy = self.slim(drop_body, cap)?;
        copy.offload(disk)?;
        Ok(copy)
    }
    pub fn offload(&mut self, disk: &Disk) -> io::Result<()> {
        // Keep all live bodies intact if any one of the four writes fails.
        let request = self.request.store(disk)?;
        let response = self.response.store(disk)?;
        let original_request = self.original_request.store(disk)?;
        let original_response = self.original_response.store(disk)?;
        self.request = request;
        self.response = response;
        self.original_request = original_request;
        self.original_response = original_response;
        Ok(())
    }
    /// Encode the Rust index without embedding any bodies.
    pub fn index_bytes(&self) -> io::Result<Vec<u8>> {
        let record = Index {
            meta: self.meta.clone(),
            request: self.request_info.clone(),
            response: self.response_info.clone(),
            original_header_bytes: self.original_header_bytes,
            locations: [
                self.request.location()?,
                self.response.location()?,
                self.original_request.location()?,
                self.original_response.location()?,
            ],
        };
        serde_json::to_vec(&record).map_err(io::Error::other)
    }
    pub fn from_index(data: &[u8], disk: Disk) -> io::Result<Self> {
        let index: Index = serde_json::from_slice(data)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let [request, response, original_request, original_response] = index
            .locations
            .map(|loc| loc.map_or(Message::Missing, |l| Message::Stored(Arc::clone(&disk), l)));
        Ok(Self {
            meta: index.meta,
            request_info: index.request,
            response_info: index.response,
            original_header_bytes: index.original_header_bytes,
            request,
            response,
            original_request,
            original_response,
        })
    }
}

#[test]
fn imported_times_use_the_local_offset_and_keep_unzoned_text() {
    let expected = chrono::DateTime::parse_from_rfc3339("2026-01-01T09:03:04+07:00")
        .unwrap()
        .with_timezone(&chrono::Local);
    for raw in [
        "Thu Jan 01 02:03:04 UTC 2026",
        "2026-01-01 02:03:04 UTC",
        "02:03:04 1 Jan 2026 UTC",
        "2026-01-01T02:03:04Z",
        "2025-12-31T21:03:04-05:00",
        &expected.timestamp_millis().to_string(),
    ] {
        assert_eq!(report_time(raw), expected.to_rfc3339(), "{raw}");
        assert_eq!(
            display_time(raw),
            expected.format("%H:%M:%S %-d %b %Y").to_string()
        );
    }
    for raw in ["", "unknown", "02:03:04 1 Jan 2026"] {
        assert_eq!(display_time(raw), raw);
    }
}
