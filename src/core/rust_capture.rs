//! Import saved V7 traffic without applying the project's settings or scripts.
mod index;

use super::{
    Annotation, Entry, Highlight, Project, Result, WebSocketFrame, http_service::HttpService,
    project_store as store, workspace::FILE_LIMIT,
};
use crate::websocket::{FrameReview, PayloadEncoding, websocket_url};
use chrono::{DateTime, SecondsFormat};
use index::Index;
use indexmap::IndexMap;
use std::collections::{HashMap, VecDeque};
use url::Url;

enum BodySource<'a> {
    Slice(&'a HashMap<usize, (u8, &'a [u8])>),
    Disk(&'a mut store::ProjectStore),
}

struct Bodies<'a> {
    source: BodySource<'a>,
    remaining: usize,
}

impl Bodies<'_> {
    fn payload(
        &mut self,
        index: &Index<'_>,
        offset: &str,
        length: &str,
    ) -> Result<Option<(String, PayloadEncoding)>> {
        let pos = index.number(offset).unwrap_or(-1);
        if pos == -1 {
            return Ok(None);
        }
        let size = usize::try_from(index.number(length)?)?;
        let limit = size.min(self.remaining);
        let bytes = match &mut self.source {
            BodySource::Slice(records) => {
                let &(kind, record) = records
                    .get(&usize::try_from(pos)?)
                    .ok_or("Missing OTR1 body")?;
                store::capture_body(kind, record, limit)?
            }
            BodySource::Disk(disk) => {
                let raw = disk.read_body(u64::try_from(pos)?)?;
                if raw.len() > limit {
                    return Err("Invalid or oversized OTR1 body".into());
                }
                raw.to_vec()
            }
        };
        if bytes.len() != size {
            return Err("OTR1 body length mismatch".into());
        }
        // Match the legacy saved-items XML viewer for non-UTF8 bodies.
        let (text, encoding) = PayloadEncoding::decode(bytes);
        self.remaining = self
            .remaining
            .checked_sub(text.len())
            .ok_or("Expanded Rust traffic exceeds 64 MiB")?;
        Ok(Some((text, encoding)))
    }
}

pub(super) fn read(data: &[u8]) -> Result<Project> {
    let mut records = HashMap::new();
    let mut http = IndexMap::new();
    let mut frames = Vec::new();
    // Keep only the latest index for each live entry, in legacy insertion order.
    // Resolve body references after tombstones, so deleted history stays deleted.
    store::visit_records(data, |kind, offset, record| {
        match kind {
            store::BODY | store::BODY_Z => {
                records.insert(offset, (kind, record));
            }
            store::ENTRY => {
                let entry = index::parse(record, index::HTTP)?;
                http.insert(i32::try_from(entry.number("number")?)?, entry);
            }
            store::TOMBSTONE => {
                http.shift_remove(&i32::from_be_bytes(record.try_into()?));
            }
            store::WS => frames.push(record),
            store::SNAPSHOT | store::SNAPSHOT_Z => {}
            _ => return Err(format!("Unknown Rust project record at {offset}").into()),
        }
        Ok(())
    })?;
    let mut bodies = Bodies {
        source: BodySource::Slice(&records),
        remaining: FILE_LIMIT,
    };
    assemble_project(http.into_values(), frames.into_iter(), &mut bodies, None)
}

/// Opens an OTR1 archive read-only, recovering intact HTTP/WebSocket records and reporting damaged sections.
pub(super) fn read_recovered(
    path: &std::path::Path,
) -> Result<(Project, store::RecoveryReport, Vec<String>)> {
    let mut store = store::ProjectStore::open_read_only(path, 8 * 1024 * 1024)?;
    let mut http_bytes: IndexMap<i32, Vec<u8>> = IndexMap::new();
    let mut frame_bytes: Vec<Vec<u8>> = Vec::new();
    let mut warnings = Vec::new();

    let report = store.scan_with_report(false, |kind, offset, record| match kind {
        store::ENTRY => {
            if let Some(raw) = record {
                match index::parse(raw, index::HTTP)
                    .and_then(|idx| i32::try_from(idx.number("number")?).map_err(Into::into))
                {
                    Ok(num) => {
                        http_bytes.insert(num, raw.to_vec());
                    }
                    Err(err) => warnings.push(format!("Unreadable HTTP index at {offset}: {err}")),
                }
            }
        }
        store::TOMBSTONE => {
            if let Some(raw) = record
                && let Ok(arr) = <[u8; 4]>::try_from(raw)
            {
                http_bytes.shift_remove(&i32::from_be_bytes(arr));
            }
        }
        store::WS => {
            if let Some(raw) = record {
                frame_bytes.push(raw.to_vec());
            }
        }
        _ => {}
    })?;

    if let Some(summary) = report.warning_summary() {
        warnings.insert(0, summary);
    } else {
        warnings.extend(report.warnings());
    }

    let mut http = Vec::new();
    for raw in http_bytes.values() {
        if let Ok(parsed) = index::parse(raw, index::HTTP) {
            http.push(parsed);
        }
    }
    let mut frames = Vec::new();
    for raw in &frame_bytes {
        match index::parse(raw, index::WS) {
            Ok(parsed) => frames.push(parsed),
            Err(err) => warnings.push(format!("Unreadable WebSocket index: {err}")),
        }
    }
    let mut bodies = Bodies {
        source: BodySource::Disk(&mut store),
        remaining: FILE_LIMIT,
    };
    let project = assemble_parsed(
        http.into_iter(),
        frames.into_iter(),
        &mut bodies,
        Some(&mut warnings),
    )?;
    Ok((project, report, warnings))
}

fn assemble_project<'a>(
    http: impl Iterator<Item = Index<'a>>,
    frames: impl Iterator<Item = &'a [u8]>,
    bodies: &mut Bodies<'_>,
    mut warnings: Option<&mut Vec<String>>,
) -> Result<Project> {
    let mut parsed_frames = Vec::new();
    for record in frames {
        match index::parse(record, index::WS) {
            Ok(parsed) => parsed_frames.push(parsed),
            Err(err) => {
                if let Some(w) = warnings.as_deref_mut() {
                    w.push(format!("Unreadable WebSocket index: {err}"));
                } else {
                    return Err(err);
                }
            }
        }
    }
    assemble_parsed(http, parsed_frames.into_iter(), bodies, warnings)
}

fn assemble_parsed<'a>(
    http: impl Iterator<Item = Index<'a>>,
    frames: impl Iterator<Item = Index<'a>>,
    bodies: &mut Bodies<'_>,
    mut warnings: Option<&mut Vec<String>>,
) -> Result<Project> {
    let mut project = Project::default();
    let mut upgrades = HashMap::<String, VecDeque<usize>>::new();
    for index in http {
        let entry = match exchange(&index, bodies) {
            Ok(entry) => entry,
            Err(err) => {
                if let Some(w) = warnings.as_deref_mut() {
                    w.push(format!("Skipped damaged HTTP exchange: {err}"));
                    continue;
                }
                return Err(err);
            }
        };
        if entry.status == 101 {
            upgrades
                .entry(websocket_url(&entry.url))
                .or_default()
                .push_back(project.entries.len());
        }
        project.entries.push(entry);
    }

    // The original implementation stores frames separately. Associate each connection with a distinct
    // upgrade when available. Never fabricate an HTTP handshake for WS-only logs.
    let mut connections = HashMap::new();
    for index in frames {
        let id = match index
            .number("connectionId")
            .and_then(|n| u64::try_from(n).map_err(Into::into))
        {
            Ok(id) => id,
            Err(err) => {
                if let Some(w) = warnings.as_deref_mut() {
                    w.push(format!("Skipped damaged WebSocket frame: {err}"));
                    continue;
                }
                return Err(err);
            }
        };
        let url = match socket_url(&index) {
            Ok(url) => url,
            Err(err) => {
                if let Some(w) = warnings.as_deref_mut() {
                    w.push(format!("Skipped WebSocket frame URL: {err}"));
                    continue;
                }
                return Err(err);
            }
        };
        let key = (id, websocket_url(&url));
        let built = match frame(&index, bodies, id) {
            Ok(built) => built,
            Err(err) => {
                if let Some(w) = warnings.as_deref_mut() {
                    w.push(format!("Skipped damaged WebSocket frame: {err}"));
                    continue;
                }
                return Err(err);
            }
        };
        let row = if let Some(&row) = connections.get(&key) {
            row
        } else {
            let row = match upgrades.get_mut(&key.1).and_then(VecDeque::pop_front) {
                Some(row) => row,
                None => {
                    let empty = match empty_entry(&index, url) {
                        Ok(empty) => empty,
                        Err(err) => {
                            if let Some(w) = warnings.as_deref_mut() {
                                w.push(format!("Skipped WebSocket host entry: {err}"));
                                continue;
                            }
                            return Err(err);
                        }
                    };
                    project.entries.push(empty);
                    project.entries.len() - 1
                }
            };
            connections.insert(key, row);
            row
        };
        let entry = &mut project.entries[row];
        let frame_idx = entry.frames.len();
        entry.frames.push(built);
        let color = highlight(&index);
        if color.is_some() || !index.text("notes").is_empty() {
            project.set_frame_review(
                (row, frame_idx),
                FrameReview {
                    notes: index.text("notes").into(),
                    highlighted: color.is_some(),
                    color,
                },
            );
        }
    }
    Ok(project)
}

fn port(index: &Index<'_>) -> Option<u16> {
    u16::try_from(index.number("listenerPort").ok()?)
        .ok()
        .filter(|&p| p != 0)
}

fn highlight(index: &Index<'_>) -> Option<Highlight> {
    match index.text("highlight").to_ascii_lowercase().as_str() {
        "red" => Some(Highlight::Red),
        "orange" => Some(Highlight::Orange),
        "yellow" => Some(Highlight::Yellow),
        "green" => Some(Highlight::Green),
        "cyan" => Some(Highlight::Cyan),
        "blue" => Some(Highlight::Blue),
        "pink" => Some(Highlight::Pink),
        "magenta" => Some(Highlight::Magenta),
        "grey" | "gray" => Some(Highlight::Grey),
        _ => None,
    }
}

fn empty_entry(index: &Index<'_>, url: Url) -> Result<Entry> {
    let time = DateTime::from_timestamp_millis(index.number("time")?)
        .ok_or("Invalid Rust capture time")?
        .to_rfc3339_opts(SecondsFormat::Millis, true);
    Ok(Entry {
        transaction_id: None,
        tool: None,
        time,
        url,
        listener_port: port(index),
        response_bytes: None,
        server_ip: None,
        edited: None,
        duration_ms: None,
        method: String::new(),
        status: 0,
        request: String::new(),
        response: String::new(),
        original_request: None,
        original_response: None,
        original_http_encoding: None,
        http_encoding: Default::default(),
        annotation: None,
        highlight: None,
        frames: Vec::new(),
    })
}

fn exchange(index: &Index<'_>, bodies: &mut Bodies<'_>) -> Result<Entry> {
    let target = index.text("mTarget");
    let url = if target.starts_with("http://") || target.starts_with("https://") {
        Url::parse(target)?
    } else {
        let service = HttpService::new(
            index.text("host"),
            u16::try_from(index.number("port")?)?,
            index.flag("secure"),
        );
        let slash = if target.starts_with('/') { "" } else { "/" };
        Url::parse(&format!("{}{slash}{target}", service.url()))?
    };
    let mut entry = empty_entry(index, url)?;
    (entry.request, entry.http_encoding[0]) = bodies
        .payload(index, "reqOff", "reqLen")?
        .unwrap_or_default();
    (entry.response, entry.http_encoding[1]) = bodies
        .payload(index, "respOff", "respLen")?
        .unwrap_or_default();
    let mut original = entry.http_encoding;
    if let Some((text, encoding)) = bodies.payload(index, "origReqOff", "origReqLen")? {
        entry.original_request = Some(text);
        original[0] = encoding;
    }
    if let Some((text, encoding)) = bodies.payload(index, "origRespOff", "origRespLen")? {
        entry.original_response = Some(text);
        original[1] = encoding;
    }
    entry.original_http_encoding = (original != entry.http_encoding).then_some(original);
    entry.method = index.text("mMethod").into();
    entry.status = u16::try_from(index.number("mStatus")?)?;
    entry.server_ip = index.text("remoteIp").parse().ok();
    entry.edited = Some(index.flag("edited"));
    entry.duration_ms = index
        .number("durationMillis")
        .ok()
        .filter(|&ms| ms >= 0)
        .map(|ms| ms as f64);
    if index.flag("bodyDropped") || index.flag("bodyTruncated") {
        entry.response_bytes = Some(usize::try_from(index.number("fullResponseLength")?)?);
    }
    if !index.text("notes").is_empty() {
        entry.annotation = Some(Annotation {
            notes: index.text("notes").into(),
            source_tool: index.text("tool").into(),
            ..Default::default()
        });
    }
    entry.highlight = highlight(index);
    Ok(entry)
}

fn socket_url(index: &Index<'_>) -> Result<Url> {
    let url = if index.text("url").is_empty() {
        let scheme = if index.flag("tls") { "wss" } else { "ws" };
        Url::parse(&format!("{scheme}://{}", index.text("host")))?
    } else {
        Url::parse(index.text("url"))?
    };
    if !matches!(url.scheme(), "http" | "https" | "ws" | "wss") || !url.has_host() {
        return Err("Invalid WebSocket history URL".into());
    }
    Ok(Url::parse(&websocket_url(&url))?)
}

fn frame(index: &Index<'_>, bodies: &mut Bodies<'_>, id: u64) -> Result<WebSocketFrame> {
    let opcode = match index.text("op") {
        "CONTINUATION" => 0,
        "TEXT" => 1,
        "BINARY" => 2,
        "CLOSE" => 8,
        "PING" => 9,
        "PONG" => 10,
        "OTHER" => 15,
        _ => return Err("Unknown Rust frame opcode".into()),
    };
    let direction = match index.text("direction") {
        "C2S" => "send",
        "S2C" => "receive",
        _ => return Err("Unknown Rust frame direction".into()),
    };
    let (data, encoding) = bodies
        .payload(index, "off", "len")?
        .ok_or("Missing Rust frame payload")?;
    let bytes = u64::try_from(index.number("len")?)?;
    Ok(WebSocketFrame {
        data,
        encoding,
        opcode,
        direction: direction.into(),
        connection_id: Some(id),
        listener_port: port(index),
        time: Some(index.number("time")? as f64 / 1000.0),
        edited: Some(index.flag("edited")),
        payload_bytes: (bytes != 0).then_some(bytes),
    })
}
