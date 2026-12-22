//! Local editor conversions from core.BodyEncoding.
use super::{bytes, http_message::HttpMessage};
use serde::de::{Deserializer, MapAccess, Visitor};
use serde_json::value::RawValue;
use std::{
    collections::HashMap,
    fmt::{self, Write},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

const FORM: &str = "application/x-www-form-urlencoded";
type Fields = Vec<(String, String)>;
mod editor;
pub use editor::RequestChange;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Form,
    Multipart,
    Json,
}

pub fn is_multipart(message: &HttpMessage) -> bool {
    message.header("Content-Type").is_some_and(|value| {
        value
            .to_ascii_lowercase()
            .starts_with("multipart/form-data")
    })
}
pub fn kind_of(message: &HttpMessage) -> Kind {
    if is_multipart(message) {
        Kind::Multipart
    } else if message
        .header("Content-Type")
        .is_some_and(|v| v.to_ascii_lowercase().contains("json"))
    {
        Kind::Json
    } else {
        Kind::Form
    }
}
pub fn new_boundary() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let counter = NEXT.fetch_add(1, Ordering::Relaxed);
    format!("----OpenSuiteFormBoundary{nanos:x}{counter:x}")
}
pub fn boundary_of(header: &str) -> Option<&str> {
    let i = header.to_ascii_lowercase().find("boundary=")?;
    let value = header[i + 9..].split(';').next()?.trim();
    let value = value
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(value);
    (!value.is_empty()).then_some(value)
}

fn decode(s: &str) -> String {
    let input = bytes::bytes(&s.replace('+', " "));
    percent_encoding::percent_decode(&input)
        .map(char::from)
        .collect()
}
fn encode(s: &str) -> String {
    let mut out = String::new();
    for b in bytes::bytes(s) {
        match b {
            b' ' => out.push('+'),
            b'-' | b'_' | b'.' | b'~' | b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' => {
                out.push(char::from(b))
            }
            _ => {
                let _ = write!(out, "%{b:02X}");
            }
        }
    }
    out
}
fn parse_form(body: &str) -> Fields {
    body.split('&')
        .filter(|p| !p.is_empty())
        .map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            (decode(name), decode(value))
        })
        .collect()
}

const MAX_JSON_DEPTH: usize = 128;

fn exceeds_json_depth(text: &str, max_depth: usize) -> bool {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for byte in text.bytes() {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'[' | b'{' => {
                depth += 1;
                if depth > max_depth {
                    return true;
                }
            }
            b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    false
}

// Visit in document order. Keep the original spelling of numbers and nested
// values, while decoding JSON strings and converting null to the empty field.
struct ObjectFields;
impl<'de> Visitor<'de> for ObjectFields {
    type Value = Fields;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON object")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Fields, A::Error> {
        let mut indexes = HashMap::new();
        let mut fields = Fields::new();
        while let Some((key, raw)) = map.next_entry::<String, &'de RawValue>()? {
            let text = raw.get();
            if exceeds_json_depth(text, MAX_JSON_DEPTH) {
                return Err(serde::de::Error::custom("JSON nesting depth exceeded"));
            }
            let value = if text == "null" {
                String::new()
            } else if text.starts_with('"') {
                serde_json::from_str::<String>(text).map_err(serde::de::Error::custom)?
            } else {
                text.to_owned()
            };
            let index = *indexes.entry(key.clone()).or_insert(fields.len());
            if index == fields.len() {
                fields.push((key, value));
            } else {
                fields[index].1 = value;
            }
        }
        Ok(fields)
    }
}
pub fn parse_json(body: &str) -> Option<Fields> {
    let mut decoder = serde_json::Deserializer::from_str(body);
    let fields = decoder.deserialize_map(ObjectFields).ok()?;
    decoder.end().ok()?;
    Some(fields)
}
fn field_name(head: &str) -> Option<&str> {
    let lower = head.to_ascii_lowercase();
    for (start, key) in lower.match_indices("name=\"") {
        if head[..start]
            .chars()
            .next_back()
            .is_some_and(char::is_alphanumeric)
        {
            continue;
        }
        return head[start + key.len()..].split_once('"').map(|p| p.0);
    }
    None
}
pub fn parse_multipart(body: &str, boundary: &str) -> Option<Fields> {
    if boundary.is_empty() {
        return None;
    }
    let marker = format!("--{boundary}");
    let (_, mut rest) = body.split_once(&marker)?;
    let mut fields = Vec::new();
    while !rest.starts_with("--") {
        let Some((part, tail)) = rest.split_once(&marker) else {
            break;
        };
        rest = tail;
        let part = part
            .strip_prefix("\r\n")
            .or_else(|| part.strip_prefix('\n'))
            .unwrap_or(part);
        let Some((head, value)) = part
            .split_once("\r\n\r\n")
            .or_else(|| part.split_once("\n\n"))
        else {
            continue;
        };
        let value = value
            .strip_suffix("\r\n")
            .or_else(|| value.strip_suffix('\n'))
            .unwrap_or(value);
        if let Some(name) = field_name(head) {
            fields.push((name.to_owned(), value.to_owned()));
        }
    }
    Some(fields)
}

fn render(fields: Fields, target: Kind, boundary: &str) -> Option<(String, String)> {
    let mut text = String::new();
    let content_type = match target {
        Kind::Form => {
            for (name, value) in fields {
                if !text.is_empty() {
                    text.push('&');
                }
                let _ = write!(text, "{}={}", encode(&name), encode(&value));
            }
            FORM.to_owned()
        }
        Kind::Multipart => {
            if boundary.is_empty() || boundary.contains(['\r', '\n']) {
                return None;
            }
            for (name, value) in fields {
                let name = name
                    .replace('\r', "%0D")
                    .replace('\n', "%0A")
                    .replace('"', "%22");
                let _ = write!(
                    text,
                    "--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
                );
            }
            let _ = write!(text, "--{boundary}--\r\n");
            format!("multipart/form-data; boundary={boundary}")
        }
        Kind::Json => {
            text.push('{');
            for (i, (name, value)) in fields.iter().enumerate() {
                if i != 0 {
                    text.push(',');
                }
                text.push_str(&serde_json::to_string(name).ok()?);
                text.push(':');
                text.push_str(&serde_json::to_string(value).ok()?);
            }
            text.push('}');
            "application/json".into()
        }
    };
    Some((content_type, text))
}

fn change(message: &mut HttpMessage, from: Kind, to: Kind, boundary: &str) -> bool {
    if !message.is_request() || message.body().is_empty() || from == to {
        return false;
    }
    let body = message.body_text();
    let fields = match from {
        Kind::Form => Some(parse_form(&body)),
        // JSON escapes produce Unicode scalars. Convert them to the same byte
        // representation as unescaped UTF-8 before rendering form fields.
        Kind::Json => match std::str::from_utf8(message.body()) {
            Ok(json) => parse_json(json).map(|fields| {
                fields
                    .into_iter()
                    .map(|(name, value)| {
                        (
                            bytes::latin1(name.as_bytes()),
                            bytes::latin1(value.as_bytes()),
                        )
                    })
                    .collect()
            }),
            Err(_) => parse_json(&body),
        },
        Kind::Multipart => message
            .header("Content-Type")
            .as_deref()
            .and_then(boundary_of)
            .and_then(|b| parse_multipart(&body, b)),
    };
    let Some((content_type, text)) = fields.and_then(|f| render(f, to, boundary)) else {
        return false;
    };
    message.set_header("Content-Type", &content_type);
    message.set_body(&bytes::bytes(&text));
    message.update_content_length();
    true
}

pub fn toggle(message: &mut HttpMessage, boundary: &str) -> bool {
    if is_multipart(message) {
        change(message, Kind::Multipart, Kind::Form, boundary)
    } else {
        change(message, Kind::Form, Kind::Multipart, boundary)
    }
}
pub fn convert(message: &mut HttpMessage, target: Kind, boundary: &str) -> bool {
    let from = kind_of(message);
    change(message, from, target, boundary)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn post(content_type: &str, body: &str) -> HttpMessage {
        let raw = format!(
            "POST /login HTTP/1.1\r\nHost: a.test\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        HttpMessage::new(raw.into_bytes())
    }

    #[test]
    fn form_json_form_roundtrip_matches_rust_body_encoding_test() {
        let mut msg = post(FORM, "a=1&b=two+%26");
        assert!(convert(&mut msg, Kind::Json, "B"));
        assert_eq!(msg.body_text(), r#"{"a":"1","b":"two &"}"#);
        assert_eq!(
            msg.header("Content-Type").as_deref(),
            Some("application/json")
        );
        assert_eq!(
            msg.header("Content-Length").as_deref(),
            Some(msg.body().len().to_string().as_str())
        );
        assert!(convert(&mut msg, Kind::Form, "B"));
        assert_eq!(msg.body_text(), "a=1&b=two+%26");
    }

    #[test]
    fn json_to_multipart_and_unreadable_json_left_alone() {
        let mut msg = post("application/json", r#"{"n":5,"s":"v"}"#);
        assert!(!convert(&mut msg, Kind::Json, "B"));
        assert!(convert(&mut msg, Kind::Multipart, "B"));
        let body = msg.body_text();
        assert!(body.contains("name=\"n\"\r\n\r\n5\r\n"));
        assert!(body.contains("name=\"s\"\r\n\r\nv\r\n"));

        let mut bad = post("application/json", "[1,2");
        assert!(!convert(&mut bad, Kind::Form, "B"));
        assert_eq!(bad.body_text(), "[1,2");
    }

    #[test]
    fn multipart_roundtrip_and_quoted_boundary_and_empty_requests() {
        let mut msg = post(FORM, "user=a+b&pw=%26x%3D1&empty=");
        assert!(toggle(&mut msg, "XB"));
        assert!(is_multipart(&msg));
        assert!(toggle(&mut msg, "unused"));
        assert_eq!(msg.header("Content-Type").as_deref(), Some(FORM));
        assert_eq!(msg.body_text(), "user=a+b&pw=%26x%3D1&empty=");

        let file_body = "--b1\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\nhello\r\n--b1--\r\n";
        let mut file_msg = post("multipart/form-data; boundary=\"b1\"", file_body);
        assert!(toggle(&mut file_msg, "x"));
        assert_eq!(file_msg.body_text(), "doc=hello");

        let mut get = HttpMessage::new(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec());
        assert!(!toggle(&mut get, "x"));
    }

    #[test]
    fn deeply_nested_json_is_left_alone_without_stack_overflow() {
        let deep = format!(
            "{}{}{}",
            r#"{"a":"#,
            "[".repeat(200_000),
            format!("{}{}", "]".repeat(200_000), "}")
        );
        let mut msg = post("application/json", &deep);
        assert!(!convert(&mut msg, Kind::Form, "B"));
        assert_eq!(msg.body_text(), deep);

        let ordinary = format!(r#"{{"a":{}1{}}}"#, "[".repeat(100), "]".repeat(100));
        let mut ok = post("application/json", &ordinary);
        assert!(convert(&mut ok, Kind::Form, "B"));
    }
}
