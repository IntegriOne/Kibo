use super::{Entry, Project, Result};
use base64::{Engine, prelude::BASE64_STANDARD};
use serde::Deserialize;
use std::fmt::Write;
use url::{Position, Url};

mod export;

#[derive(Deserialize)]
struct Har {
    log: Log,
}

#[derive(Deserialize)]
struct Log {
    entries: Vec<Exchange>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Exchange {
    #[serde(rename = "_openSuiteResponseBytes")]
    response_bytes: Option<usize>,
    #[serde(rename = "serverIPAddress")]
    server_ip: Option<String>,
    #[serde(rename = "_openSuiteListenerPort")]
    listener_port: Option<u16>,
    #[serde(rename = "_openSuiteEdited")]
    edited: Option<bool>,
    #[serde(default)]
    started_date_time: String,
    #[serde(rename = "_openSuiteOriginalTime")]
    original_time: Option<String>,
    time: Option<f64>,
    #[serde(rename = "_openSuiteDurationUnknown", default)]
    duration_unknown: bool,
    request: Request,
    response: Response,
    #[serde(rename = "_webSocketMessages", default)]
    frames: Vec<HarFrame>,
}

#[derive(Deserialize)]
struct HarFrame {
    #[serde(rename = "_openSuitePayloadEncoding")]
    encoding: Option<crate::websocket::PayloadEncoding>,
    #[serde(flatten)]
    frame: super::WebSocketFrame,
}

impl HarFrame {
    fn into_frame(self) -> super::WebSocketFrame {
        use crate::websocket::PayloadEncoding;
        let mut frame = self.frame;
        // Browser HAR files store binary messages as Base64. Prefer explicit
        // legacy encodings and leave captures with known wire lengths alone.
        if let Some(encoding) = self.encoding {
            frame.encoding = encoding;
        } else if frame.opcode == 2
            && frame.payload_bytes.is_none()
            && let Ok(bytes) = BASE64_STANDARD.decode(&frame.data)
        {
            frame.encoding = PayloadEncoding::Base64;
            frame.payload_bytes = Some(bytes.len() as u64);
        }
        frame
    }
}

#[derive(Deserialize)]
struct Request {
    method: String,
    url: Url,
    #[serde(flatten)]
    head: Head,
    #[serde(rename = "postData")]
    body: Option<Body>,
}

#[derive(Deserialize)]
struct Response {
    status: u16,
    #[serde(default, rename = "statusText")]
    reason: String,
    #[serde(flatten)]
    head: Head,
    content: Option<Body>,
}

#[derive(Deserialize)]
struct Head {
    #[serde(rename = "httpVersion")]
    version: Option<String>,
    #[serde(default)]
    headers: Vec<Header>,
}

#[derive(Deserialize)]
struct Header {
    name: String,
    value: String,
}

#[derive(Deserialize)]
struct Body {
    text: Option<String>,
    encoding: Option<String>,
}

impl Head {
    fn version(&self) -> &str {
        self.version.as_deref().unwrap_or("HTTP/1.1")
    }

    fn render(&self, mut line: String, body: Option<Body>) -> String {
        line.push_str("\r\n");
        for h in &self.headers {
            write!(line, "{}: {}\r\n", h.name, h.value).unwrap();
        }
        line.push_str("\r\n");
        if let Some(Body {
            text: Some(text),
            encoding,
        }) = body
        {
            if encoding.as_deref() == Some("base64") {
                match BASE64_STANDARD
                    .decode(text.trim())
                    .ok()
                    .and_then(|b| String::from_utf8(b).ok())
                {
                    Some(decoded) => line.push_str(&decoded),
                    None => write!(line, "[Base64]\r\n{text}").unwrap(),
                }
            } else {
                line.push_str(&text);
            }
        }
        line
    }
}

impl Project {
    pub fn from_har(data: &[u8]) -> Result<Self> {
        let har: Har = serde_json::from_slice(data)?;
        let mut entries = Vec::with_capacity(har.log.entries.len());
        for row in har.log.entries {
            let req = row.request;
            let res = row.response;
            let path = &req.url[Position::BeforePath..Position::AfterQuery];
            let request = req.head.render(
                format!("{} {path} {}", req.method, req.head.version()),
                req.body,
            );
            let response = res.head.render(
                format!("{} {} {}", res.head.version(), res.status, res.reason),
                res.content,
            );
            entries.push(Entry {
                transaction_id: None,
                tool: None,
                response_bytes: row.response_bytes,
                server_ip: row
                    .server_ip
                    .and_then(|ip| ip.trim().trim_matches(['[', ']']).parse().ok()),
                listener_port: row.listener_port.filter(|&v| v != 0),
                edited: row.edited,
                time: row.original_time.unwrap_or(row.started_date_time),
                // The original implementation uses -1 when the exchange had no recorded duration.
                duration_ms: row
                    .time
                    .filter(|ms| !row.duration_unknown && ms.is_finite() && *ms >= 0.),
                method: req.method,
                url: req.url,
                status: res.status,
                request,
                response,
                original_request: None,
                original_response: None,
                original_http_encoding: None,
                http_encoding: Default::default(),
                annotation: None,
                highlight: None,
                frames: row.frames.into_iter().map(HarFrame::into_frame).collect(),
            });
        }
        Ok(Self {
            entries,
            ..Self::default()
        })
    }
}
