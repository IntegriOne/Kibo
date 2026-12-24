//! Framed JSON protocol for the v1 extension worker.
//!
//! Each control frame is `u32le(len)` followed by `len` UTF-8 JSON bytes
//! (1..=16 KiB). A `Load` frame is followed by exactly `wasm_len` raw Wasm
//! bytes (1..=1 MiB). Every message echoes protocol, type, extension id,
//! generation and request id.

use super::folder::{MAX_MODULE_BYTES, hex_bytes};
use super::manifest::NUMBER_PANEL_API;
use serde::Deserialize;
use std::fmt;

pub const PROTOCOL_VERSION: u32 = 1;
pub const MAX_FRAME_BYTES: usize = 16 * 1024;
pub const MAX_MESSAGE_CHARS: usize = 240;
pub const MAX_VALUE: i64 = 999_999;
pub const MAX_ACTIONS: usize = 4;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtocolError(pub String);

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ProtocolError {}

impl ProtocolError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

/// Known error codes carried by `Error` frames and surfaced by the host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorCode {
    BadMessage,
    BadProtocol,
    Abi,
    InitFailed,
    UpdateFailed,
    UnknownEvent,
    BadValue,
    Internal,
}

impl ErrorCode {
    pub const ALL: [Self; 8] = [
        Self::BadMessage,
        Self::BadProtocol,
        Self::Abi,
        Self::InitFailed,
        Self::UpdateFailed,
        Self::UnknownEvent,
        Self::BadValue,
        Self::Internal,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::BadMessage => "bad-message",
            Self::BadProtocol => "bad-protocol",
            Self::Abi => "abi",
            Self::InitFailed => "init-failed",
            Self::UpdateFailed => "update-failed",
            Self::UnknownEvent => "unknown-event",
            Self::BadValue => "bad-value",
            Self::Internal => "internal",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|code| code.as_str() == text)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub id: String,
    pub generation: u64,
    pub request_id: u64,
}

impl Envelope {
    pub fn new(id: impl Into<String>, generation: u64, request_id: u64) -> Result<Self, ProtocolError> {
        let env = Self {
            id: id.into(),
            generation,
            request_id,
        };
        env.validate()?;
        Ok(env)
    }

    fn validate(&self) -> Result<(), ProtocolError> {
        if !valid_extension_id(&self.id) {
            return Err(ProtocolError::new("invalid extension id"));
        }
        if self.generation == 0 {
            return Err(ProtocolError::new("generation must be a positive integer"));
        }
        if self.request_id == 0 {
            return Err(ProtocolError::new("request_id must be a positive integer"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadHeader {
    pub env: Envelope,
    pub api: String,
    pub events: Vec<u8>,
    pub wasm_len: u32,
    pub sha256: String,
}

impl LoadHeader {
    pub fn new(
        env: Envelope,
        events: Vec<u8>,
        wasm: &[u8],
    ) -> Result<Self, ProtocolError> {
        validate_events(&events)?;
        if wasm.is_empty() || wasm.len() > MAX_MODULE_BYTES {
            return Err(ProtocolError::new(format!(
                "wasm_len must be between 1 and {MAX_MODULE_BYTES} bytes"
            )));
        }
        let header = Self {
            env,
            api: NUMBER_PANEL_API.to_string(),
            events,
            wasm_len: wasm.len() as u32,
            sha256: hex_bytes(&sha256(wasm)),
        };
        Ok(header)
    }
}

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).into()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostFrame {
    Hello(Envelope),
    Load(LoadHeader),
    Update {
        env: Envelope,
        event: u8,
        current: i32,
    },
    Shutdown(Envelope),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WorkerFrame {
    HelloAck(Envelope),
    Ready {
        env: Envelope,
        value: i32,
    },
    Value {
        env: Envelope,
        value: i32,
    },
    Error {
        env: Envelope,
        code: ErrorCode,
        message: String,
    },
    Stopped(Envelope),
}

impl WorkerFrame {
    pub fn error(env: Envelope, code: ErrorCode, message: impl AsRef<str>) -> Self {
        Self::Error {
            env,
            code,
            message: short_message(message.as_ref()),
        }
    }

    pub fn envelope(&self) -> &Envelope {
        match self {
            Self::HelloAck(env)
            | Self::Ready { env, .. }
            | Self::Value { env, .. }
            | Self::Error { env, .. }
            | Self::Stopped(env) => env,
        }
    }
}

/// Host frames are encoded before sending. A `Load` message still needs its
/// raw Wasm bytes appended by the caller.
pub fn encode_host(frame: &HostFrame) -> Result<Vec<u8>, ProtocolError> {
    let mut map = serde_json::Map::new();
    let (kind, env) = match frame {
        HostFrame::Hello(env) => ("Hello", env),
        HostFrame::Load(header) => ("Load", &header.env),
        HostFrame::Update { env, .. } => ("Update", env),
        HostFrame::Shutdown(env) => ("Shutdown", env),
    };
    put_base(&mut map, kind, env);
    match frame {
        HostFrame::Hello(_) | HostFrame::Shutdown(_) => {}
        HostFrame::Load(header) => {
            map.insert("api".into(), header.api.clone().into());
            map.insert("events".into(), serde_json::json!(header.events));
            map.insert("wasm_len".into(), header.wasm_len.into());
            map.insert("sha256".into(), header.sha256.clone().into());
        }
        HostFrame::Update { event, current, .. } => {
            map.insert("event".into(), (*event).into());
            map.insert("current".into(), (*current).into());
        }
    }
    encode_value(&serde_json::Value::Object(map))
}

pub fn encode_worker(frame: &WorkerFrame) -> Result<Vec<u8>, ProtocolError> {
    let mut map = serde_json::Map::new();
    let (kind, env) = match frame {
        WorkerFrame::HelloAck(env) => ("HelloAck", env),
        WorkerFrame::Ready { env, .. } => ("Ready", env),
        WorkerFrame::Value { env, .. } => ("Value", env),
        WorkerFrame::Error { env, .. } => ("Error", env),
        WorkerFrame::Stopped(env) => ("Stopped", env),
    };
    put_base(&mut map, kind, env);
    match frame {
        WorkerFrame::HelloAck(_) | WorkerFrame::Stopped(_) => {}
        WorkerFrame::Ready { value, .. } | WorkerFrame::Value { value, .. } => {
            map.insert("value".into(), (*value).into());
        }
        WorkerFrame::Error { code, message, .. } => {
            map.insert("code".into(), code.as_str().into());
            map.insert("message".into(), message.clone().into());
        }
    }
    encode_value(&serde_json::Value::Object(map))
}

fn put_base(map: &mut serde_json::Map<String, serde_json::Value>, kind: &str, env: &Envelope) {
    map.insert("protocol".into(), PROTOCOL_VERSION.into());
    map.insert("type".into(), kind.into());
    map.insert("id".into(), env.id.clone().into());
    map.insert("generation".into(), env.generation.into());
    map.insert("request_id".into(), env.request_id.into());
}

fn encode_value(value: &serde_json::Value) -> Result<Vec<u8>, ProtocolError> {
    let json = serde_json::to_vec(value).map_err(|e| ProtocolError::new(e.to_string()))?;
    encode_payload(&json)
}

pub fn encode_payload(json: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    if json.is_empty() || json.len() > MAX_FRAME_BYTES {
        return Err(ProtocolError::new(format!(
            "frame JSON must be between 1 and {MAX_FRAME_BYTES} bytes"
        )));
    }
    let mut out = Vec::with_capacity(4 + json.len());
    out.extend_from_slice(&(json.len() as u32).to_le_bytes());
    out.extend_from_slice(json);
    Ok(out)
}

/// Parse a `u32le` length prefix and validate it before any allocation.
pub fn decode_len(bytes: [u8; 4]) -> Result<usize, ProtocolError> {
    let len = u32::from_le_bytes(bytes) as usize;
    if !(1..=MAX_FRAME_BYTES).contains(&len) {
        return Err(ProtocolError::new(format!(
            "frame length {len} is outside 1..={MAX_FRAME_BYTES}"
        )));
    }
    Ok(len)
}

pub fn decode_host(payload: &[u8]) -> Result<HostFrame, ProtocolError> {
    let raw = parse_raw(payload)?;
    match raw.kind.as_str() {
        "Hello" => {
            raw.reject_payload(&[])?;
            Ok(HostFrame::Hello(raw.into_envelope()?))
        }
        "Shutdown" => {
            raw.reject_payload(&[])?;
            Ok(HostFrame::Shutdown(raw.into_envelope()?))
        }
        "Load" => {
            raw.reject_payload(&["api", "events", "wasm_len", "sha256"])?;
            let env = raw.into_envelope()?;
            let api = raw_api(raw.api)?;
            let events = raw.events.ok_or_else(|| ProtocolError::new("Load: missing field `events`"))?;
            validate_events(&events)?;
            let wasm_len = raw
                .wasm_len
                .ok_or_else(|| ProtocolError::new("Load: missing field `wasm_len`"))?;
            if wasm_len == 0 || wasm_len > MAX_MODULE_BYTES as u64 {
                return Err(ProtocolError::new(format!(
                    "Load: wasm_len must be between 1 and {MAX_MODULE_BYTES} bytes"
                )));
            }
            let sha256 = raw
                .sha256
                .ok_or_else(|| ProtocolError::new("Load: missing field `sha256`"))?;
            validate_sha256(&sha256)?;
            Ok(HostFrame::Load(LoadHeader {
                env,
                api,
                events,
                wasm_len: wasm_len as u32,
                sha256,
            }))
        }
        "Update" => {
            raw.reject_payload(&["event", "current"])?;
            let env = raw.into_envelope()?;
            let event = raw.event.ok_or_else(|| ProtocolError::new("Update: missing field `event`"))?;
            if !(1..=255).contains(&event) {
                return Err(ProtocolError::new("Update: event must be between 1 and 255"));
            }
            let current = raw
                .current
                .ok_or_else(|| ProtocolError::new("Update: missing field `current`"))?;
            let current = checked_value(current, "Update.current")?;
            Ok(HostFrame::Update {
                env,
                event: event as u8,
                current,
            })
        }
        other => Err(ProtocolError::new(format!("unknown host message type `{other}`"))),
    }
}

pub fn decode_worker(payload: &[u8]) -> Result<WorkerFrame, ProtocolError> {
    let raw = parse_raw(payload)?;
    match raw.kind.as_str() {
        "HelloAck" => {
            raw.reject_payload(&[])?;
            Ok(WorkerFrame::HelloAck(raw.into_envelope()?))
        }
        "Stopped" => {
            raw.reject_payload(&[])?;
            Ok(WorkerFrame::Stopped(raw.into_envelope()?))
        }
        "Ready" | "Value" => {
            raw.reject_payload(&["value"])?;
            let kind = if raw.kind == "Ready" { "Ready" } else { "Value" };
            let env = raw.into_envelope()?;
            let value = raw
                .value
                .ok_or_else(|| ProtocolError::new(format!("{kind}: missing field `value`")))?;
            let value = checked_value(value, &format!("{kind}.value"))?;
            Ok(if kind == "Ready" {
                WorkerFrame::Ready { env, value }
            } else {
                WorkerFrame::Value { env, value }
            })
        }
        "Error" => {
            raw.reject_payload(&["code", "message"])?;
            let env = raw.into_envelope()?;
            let code_text = raw
                .code
                .ok_or_else(|| ProtocolError::new("Error: missing field `code`"))?;
            let code = ErrorCode::parse(&code_text)
                .ok_or_else(|| ProtocolError::new(format!("Error: unknown code `{code_text}`")))?;
            let message = raw
                .message
                .ok_or_else(|| ProtocolError::new("Error: missing field `message`"))?;
            validate_short_message(&message)?;
            Ok(WorkerFrame::Error { env, code, message })
        }
        other => Err(ProtocolError::new(format!("unknown worker message type `{other}`"))),
    }
}

fn checked_value(value: i64, path: &str) -> Result<i32, ProtocolError> {
    if !(0..=MAX_VALUE).contains(&value) {
        return Err(ProtocolError::new(format!(
            "{path}: must be between 0 and {MAX_VALUE}"
        )));
    }
    Ok(value as i32)
}

fn raw_api(api: Option<String>) -> Result<String, ProtocolError> {
    let api = api.ok_or_else(|| ProtocolError::new("Load: missing field `api`"))?;
    if api != NUMBER_PANEL_API {
        return Err(ProtocolError::new(format!(
            "Load: unsupported api `{api}`"
        )));
    }
    Ok(api)
}

fn validate_events(events: &[u8]) -> Result<(), ProtocolError> {
    if !(1..=MAX_ACTIONS).contains(&events.len()) {
        return Err(ProtocolError::new(format!(
            "events must contain between 1 and {MAX_ACTIONS} entries"
        )));
    }
    for (i, event) in events.iter().enumerate() {
        if *event == 0 {
            return Err(ProtocolError::new("events must be between 1 and 255"));
        }
        if events[..i].contains(event) {
            return Err(ProtocolError::new(format!("duplicate event {event}")));
        }
    }
    Ok(())
}

fn validate_sha256(text: &str) -> Result<(), ProtocolError> {
    if text.len() != 64
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ProtocolError::new("sha256 must be 64 lowercase hex characters"));
    }
    Ok(())
}

fn validate_short_message(message: &str) -> Result<(), ProtocolError> {
    let trimmed = message.trim();
    if trimmed.is_empty() {
        return Err(ProtocolError::new("Error: message must not be empty"));
    }
    if trimmed.chars().count() > MAX_MESSAGE_CHARS {
        return Err(ProtocolError::new("Error: message is too long"));
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(ProtocolError::new("Error: message contains control characters"));
    }
    Ok(())
}

fn short_message(message: &str) -> String {
    let cleaned: String = message
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_MESSAGE_CHARS)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "worker error".to_string()
    } else {
        trimmed.to_string()
    }
}

pub fn valid_extension_id(id: &str) -> bool {
    let Some(slug) = id.strip_prefix("local.") else {
        return false;
    };
    let bytes = slug.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 40
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// Strict wire object. Unknown fields, duplicate fields, wrong types and
/// trailing bytes are rejected by serde_json before semantic validation.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFrame {
    protocol: u32,
    #[serde(rename = "type")]
    kind: String,
    id: String,
    generation: u64,
    request_id: u64,
    api: Option<String>,
    events: Option<Vec<u8>>,
    wasm_len: Option<u64>,
    sha256: Option<String>,
    value: Option<i64>,
    event: Option<i64>,
    current: Option<i64>,
    code: Option<String>,
    message: Option<String>,
}

impl RawFrame {
    fn into_envelope(&self) -> Result<Envelope, ProtocolError> {
        Envelope::new(self.id.clone(), self.generation, self.request_id)
    }

    fn reject_payload(&self, allowed: &[&str]) -> Result<(), ProtocolError> {
        let present = [
            ("api", self.api.is_some()),
            ("events", self.events.is_some()),
            ("wasm_len", self.wasm_len.is_some()),
            ("sha256", self.sha256.is_some()),
            ("value", self.value.is_some()),
            ("event", self.event.is_some()),
            ("current", self.current.is_some()),
            ("code", self.code.is_some()),
            ("message", self.message.is_some()),
        ];
        for (name, is_present) in present {
            if is_present && !allowed.contains(&name) {
                return Err(ProtocolError::new(format!(
                    "{}: field `{name}` is not allowed",
                    self.kind
                )));
            }
        }
        Ok(())
    }
}

fn parse_raw(payload: &[u8]) -> Result<RawFrame, ProtocolError> {
    if payload.is_empty() || payload.len() > MAX_FRAME_BYTES {
        return Err(ProtocolError::new(format!(
            "frame JSON must be between 1 and {MAX_FRAME_BYTES} bytes"
        )));
    }
    let raw: RawFrame =
        serde_json::from_slice(payload).map_err(|e| ProtocolError::new(format!("malformed frame: {e}")))?;
    if raw.protocol != PROTOCOL_VERSION {
        return Err(ProtocolError::new(format!(
            "unsupported protocol {}; expected {PROTOCOL_VERSION}",
            raw.protocol
        )));
    }
    Ok(raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env() -> Envelope {
        Envelope::new("local.counter", 7, 3).unwrap()
    }

    fn payload(text: &str) -> Vec<u8> {
        text.as_bytes().to_vec()
    }

    #[test]
    fn encodes_matches_documented_example_and_roundtrips() {
        let update = HostFrame::Update {
            env: env(),
            event: 1,
            current: 0,
        };
        let bytes = encode_host(&update).unwrap();
        let len = decode_len(bytes[..4].try_into().unwrap()).unwrap();
        assert_eq!(bytes.len(), 4 + len);
        assert_eq!(len, bytes.len() - 4);
        let json: serde_json::Value = serde_json::from_slice(&bytes[4..]).unwrap();
        assert_eq!(json["protocol"], 1);
        assert_eq!(json["type"], "Update");
        assert_eq!(json["id"], "local.counter");
        assert_eq!(json["generation"], 7);
        assert_eq!(json["request_id"], 3);
        assert_eq!(json["event"], 1);
        assert_eq!(json["current"], 0);
        assert_eq!(json.as_object().unwrap().len(), 7);
        assert_eq!(decode_host(&bytes[4..]).unwrap(), update);

        let value = encode_worker(&WorkerFrame::Value { env: env(), value: 1 }).unwrap();
        let json: serde_json::Value = serde_json::from_slice(&value[4..]).unwrap();
        assert_eq!(json.as_object().unwrap().len(), 6);
        assert_eq!(json["type"], "Value");
        assert_eq!(json["value"], 1);
        assert_eq!(
            decode_worker(&value[4..]).unwrap(),
            WorkerFrame::Value { env: env(), value: 1 }
        );

        let hello = HostFrame::Hello(env());
        let encoded = encode_host(&hello).unwrap();
        assert_eq!(decode_host(&encoded[4..]).unwrap(), hello);

        let load = HostFrame::Load(
            LoadHeader::new(env(), vec![1, 2, 3], b"\0asm\x01\0\0\0").unwrap(),
        );
        let encoded = encode_host(&load).unwrap();
        assert_eq!(decode_host(&encoded[4..]).unwrap(), load);

        for frame in [
            WorkerFrame::HelloAck(env()),
            WorkerFrame::Ready { env: env(), value: 0 },
            WorkerFrame::Error {
                env: env(),
                code: ErrorCode::BadValue,
                message: "guest returned an invalid value".into(),
            },
            WorkerFrame::Stopped(env()),
        ] {
            let encoded = encode_worker(&frame).unwrap();
            assert_eq!(decode_worker(&encoded[4..]).unwrap(), frame);
        }
    }

    #[test]
    fn rejects_lengths_protocol_fields_events_values_and_trailing_data() {
        assert!(decode_len([0, 0, 0, 0]).is_err());
        assert!(decode_len(((MAX_FRAME_BYTES + 1) as u32).to_le_bytes()).is_err());
        assert!(decode_len(((MAX_FRAME_BYTES) as u32).to_le_bytes()).is_ok());
        assert!(encode_payload(b"").is_err());
        assert!(encode_payload(&vec![b' '; MAX_FRAME_BYTES + 1]).is_err());
        assert!(serde_json::from_slice::<RawFrame>(b"[]").is_err());
        assert!(serde_json::from_slice::<RawFrame>(b"{\"protocol\":1} trailing").is_err());

        let valid = r#"{"protocol":1,"type":"Update","id":"local.counter","generation":7,"request_id":3,"event":1,"current":0}"#;
        assert!(decode_host_payload(valid).is_ok());
        assert!(decode_host_payload(&valid.replace("\"protocol\":1", "\"protocol\":2")).is_err());
        assert!(decode_host_payload(&valid.replace("\"generation\":7", "\"generation\":0")).is_err());
        assert!(decode_host_payload(&valid.replace("\"request_id\":3", "\"request_id\":0")).is_err());
        assert!(decode_host_payload(&valid.replace("\"id\":\"local.counter\"", "\"id\":\"counter\"")).is_err());
        assert!(decode_host_payload(&valid.replace("\"event\":1", "\"event\":0")).is_err());
        assert!(decode_host_payload(&valid.replace("\"current\":0", "\"current\":1000000")).is_err());
        assert!(decode_host_payload(&valid.replace("\"current\":0", "\"current\":-1")).is_err());
        assert!(decode_host_payload(&valid.replace("\"current\":0", "\"current\":1.5")).is_err());
        assert!(decode_host_payload(&valid.replace("\"current\":0", "\"extra\":1,\"current\":0")).is_err());
        assert!(decode_host_payload(&valid.replace("\"event\":1", "\"event\":1,\"event\":2")).is_err());
        assert!(decode_host_payload(&valid.replace("\"type\":\"Update\"", "\"type\":\"Bogus\"")).is_err());
        assert!(decode_host_payload(&valid.replace(",\"current\":0", "")).is_err());
        assert!(decode_host_payload(&valid.replace("\"current\":0", "\"current\":0,\"value\":1")).is_err());

        let update = HostFrame::Update { env: env(), event: 1, current: 0 };
        let encoded = encode_host(&update).unwrap();
        assert!(decode_worker(&encoded[4..]).is_err());

        // Load constraints.
        let base = r#"{"protocol":1,"type":"Load","id":"local.counter","generation":7,"request_id":2,"api":"kibo:ui/number-panel@1","events":[1,2],"wasm_len":8,"sha256":"0000000000000000000000000000000000000000000000000000000000000000"}"#;
        assert!(decode_host_payload(base).is_ok());
        assert!(decode_host_payload(&base.replace("number-panel@1", "other@1")).is_err());
        assert!(decode_host_payload(&base.replace("[1,2]", "[1,1]")).is_err());
        assert!(decode_host_payload(&base.replace("[1,2]", "[]")).is_err());
        assert!(decode_host_payload(&base.replace("[1,2]", "[1,2,3,4,5]")).is_err());
        assert!(decode_host_payload(&base.replace("\"wasm_len\":8", "\"wasm_len\":0")).is_err());
        assert!(decode_host_payload(&base.replace("\"wasm_len\":8", "\"wasm_len\":1048577")).is_err());
        assert!(decode_host_payload(&base.replace("\"wasm_len\":8", "\"wasm_len\":null")).is_err());
        assert!(decode_host_payload(&base.replace(",\"wasm_len\":8", ",\"wasm_len\":null")).is_err());
        assert!(decode_host_payload(&base.replace(
            "\"sha256\":\"0000000000000000000000000000000000000000000000000000000000000000\"",
            "\"sha256\":\"A000000000000000000000000000000000000000000000000000000000000000\""
        ))
        .is_err());
        assert!(decode_host_payload(&base.replace(
            ",\"sha256\":\"0000000000000000000000000000000000000000000000000000000000000000\"",
            ""
        ))
        .is_err());
    }

    #[test]
    fn rejects_worker_error_and_value_anomalies() {
        let base = r#"{"protocol":1,"type":"Value","id":"local.counter","generation":7,"request_id":3,"value":1}"#;
        assert!(decode_worker_payload(base).is_ok());
        assert!(decode_worker_payload(&base.replace("\"value\":1", "\"value\":-1")).is_err());
        assert!(decode_worker_payload(&base.replace("\"value\":1", "\"value\":1000000")).is_err());
        assert!(decode_worker_payload(&base.replace("\"value\":1", "\"value\":1.5")).is_err());
        assert!(decode_worker_payload(&base.replace("\"type\":\"Value\"", "\"type\":\"Ready\"")).is_ok());
        assert!(decode_worker_payload(&base.replace("\"type\":\"Value\"", "\"type\":\"Stopped\"")).is_err());

        let err = r#"{"protocol":1,"type":"Error","id":"local.counter","generation":7,"request_id":3,"code":"bad-value","message":"guest returned an invalid value"}"#;
        assert!(decode_worker_payload(err).is_ok());
        assert!(decode_worker_payload(&err.replace("bad-value", "mystery")).is_err());
        assert!(decode_worker_payload(&err.replace("guest returned an invalid value", "")).is_err());
        assert!(decode_worker_payload(&err.replace("guest returned an invalid value", "line\\nbreak")).is_err());
        assert!(decode_worker_payload(&err.replace(",\"message\":\"guest returned an invalid value\"", "")).is_err());
        assert!(decode_worker_payload(&err.replace("\"code\":\"bad-value\"", "\"code\":\"bad-value\",\"code\":\"internal\"")).is_err());
    }

    fn decode_host_payload(text: &str) -> Result<HostFrame, ProtocolError> {
        decode_host(&payload(text))
    }

    fn decode_worker_payload(text: &str) -> Result<WorkerFrame, ProtocolError> {
        decode_worker(&payload(text))
    }
}
