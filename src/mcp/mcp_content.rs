//! Presentation and searchable text extraction for MCP responses from mcp.McpContent.
//!
//! Unpacks declared Content-Encoding layers up to a bounded cap while keeping
//! original wire bytes intact when encoding or charset checks cannot decode text.

use super::mcp_search::SearchFilter;
use crate::core::{
    bytes, http_client,
    http_message::HttpMessage,
    web_socket_message::{Op, WebSocketMessage},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::borrow::Cow;

pub const MAX_DECODED_BYTES: usize = 64 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextEncoding {
    Utf8,
    Latin1,
}

struct BodyData<'a> {
    bytes: Cow<'a, [u8]>,
    decoded: bool,
}

pub fn format_message(message: Option<&HttpMessage>) -> Value {
    let Some(message) = message else {
        return Value::Null;
    };
    let body = decode_body(message);
    let charset = text_charset(message, body.decoded);
    let payload = payload_value(body.bytes.as_ref(), charset);
    if body.decoded {
        json!({
            "headers": message.header_text(),
            "body": payload,
            "wireBodyBase64": STANDARD.encode(message.body()),
        })
    } else {
        json!({
            "headers": message.header_text(),
            "body": payload,
        })
    }
}

fn decode_body(message: &HttpMessage) -> BodyData<'_> {
    let wire = message.body();
    if let Some(encoding) = message.header("Content-Encoding") {
        let trimmed = encoding.trim();
        if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("identity") {
            let max_bytes = MAX_DECODED_BYTES;
            if let Ok(Some(plain)) = http_client::decode_body(trimmed, wire, max_bytes) {
                return BodyData {
                    bytes: Cow::Owned(plain),
                    decoded: true,
                };
            }
        }
    }
    BodyData {
        bytes: Cow::Borrowed(wire),
        decoded: false,
    }
}

fn text_charset(message: &HttpMessage, content_decoded: bool) -> Option<TextEncoding> {
    if !content_decoded {
        if let Some(encoding) = message.header("Content-Encoding") {
            let trimmed = encoding.trim();
            if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("identity") {
                return None;
            }
        }
    }
    let declared = message.charset_name();
    if !declared.is_empty() {
        return parse_charset(&declared);
    }
    let content_type = message.header("Content-Type");
    let Some(ct) = content_type else {
        return Some(TextEncoding::Utf8);
    };
    if ct.trim().is_empty() {
        return Some(TextEncoding::Utf8);
    }
    let media = ct
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if media.starts_with("text/")
        || media.ends_with("/json")
        || media.ends_with("+json")
        || media.ends_with("/xml")
        || media.ends_with("+xml")
        || media.ends_with("/javascript")
        || media == "application/x-www-form-urlencoded"
        || media == "application/octet-stream"
        || media == "application/binary"
    {
        Some(TextEncoding::Utf8)
    } else {
        None
    }
}

fn parse_charset(name: &str) -> Option<TextEncoding> {
    match name.trim().to_ascii_lowercase().as_str() {
        "utf-8" | "utf8" | "us-ascii" | "ascii" => Some(TextEncoding::Utf8),
        "iso-8859-1" | "latin1" | "latin-1" | "iso_8859-1" => Some(TextEncoding::Latin1),
        _ => None,
    }
}

pub fn payload_value(raw: &[u8], charset: Option<TextEncoding>) -> Value {
    match decoded_text(raw, charset) {
        Some(text) => json!({ "text": text }),
        None => json!({ "base64": STANDARD.encode(raw) }),
    }
}

fn is_disallowed_control(ch: char) -> bool {
    let code = u32::from(ch);
    (code <= 0x1F || (0x7F..=0x9F).contains(&code)) && !matches!(ch, '\t' | '\n' | '\r')
}

pub fn decoded_text(raw: &[u8], charset: Option<TextEncoding>) -> Option<String> {
    if raw.is_empty() {
        return Some(String::new());
    }
    let charset = charset?;
    let text = match charset {
        TextEncoding::Utf8 => std::str::from_utf8(raw).ok()?.to_string(),
        TextEncoding::Latin1 => bytes::latin1(raw),
    };
    if text.chars().any(is_disallowed_control) {
        return None;
    }
    Some(text)
}

pub fn matches_http(filter: &SearchFilter, message: Option<&HttpMessage>) -> Result<bool, String> {
    let Some(message) = message else {
        return Ok(false);
    };
    if filter.matches(&message.header_text())? {
        return Ok(true);
    }
    let body = decode_body(message);
    let charset = text_charset(message, body.decoded);
    let Some(text) = decoded_text(body.bytes.as_ref(), charset) else {
        return Ok(false);
    };
    filter.matches(&text)
}

pub fn matches_ws(filter: &SearchFilter, frame: &WebSocketMessage) -> Result<bool, String> {
    let payload = frame
        .payload()
        .map_err(|err| format!("failed to read websocket payload: {err}"))?;
    if frame.meta.op != Op::Text {
        return filter.matches(&STANDARD.encode(payload.as_ref()));
    }
    let Some(text) = decoded_text(payload.as_ref(), Some(TextEncoding::Utf8)) else {
        return Ok(false);
    };
    filter.matches(&text)
}
