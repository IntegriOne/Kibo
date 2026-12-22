use crate::{
    Annotation, Entry, Project, Result,
    core::{
        save_local_with,
        xml::{escaped_text, valid},
    },
};
use base64::{Engine, prelude::BASE64_STANDARD, write::EncoderWriter};
use serde::Deserialize;
use std::{io::Write, path::Path};
use url::Url;

#[derive(Deserialize)]
enum SavedItems {
    #[serde(rename = "items")]
    Items {
        #[serde(default)]
        item: Vec<Item>,
    },
}

#[derive(Deserialize)]
struct Item {
    // The original item layout has no fields for these Proxy history columns.
    // Optional attributes keep the existing sequence of child elements intact.
    #[serde(default, rename = "@_openSuiteDurationMs")]
    duration_ms: String,
    #[serde(default, rename = "@_openSuiteListenerPort")]
    listener_port: String,
    #[serde(default, rename = "@_openSuiteEdited")]
    edited: String,
    url: String,
    #[serde(default)]
    host: Host,
    #[serde(default)]
    time: String,
    #[serde(default)]
    method: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    request: Message,
    #[serde(default)]
    response: Message,
    #[serde(default)]
    responselength: String,
    #[serde(default)]
    comment: String,
}

#[derive(Deserialize, Default)]
struct Host {
    #[serde(rename = "@ip", default)]
    ip: String,
}

#[derive(Deserialize, Default)]
struct Message {
    #[serde(rename = "@base64", default)]
    base64: bool,
    #[serde(rename = "$text", default)]
    text: String,
}

impl Message {
    fn into_text(self) -> Result<(String, crate::core::bytes::PayloadEncoding)> {
        use crate::core::bytes::PayloadEncoding;
        if !self.base64 {
            return Ok((self.text, PayloadEncoding::Utf8));
        }
        let encoded: Vec<_> = self
            .text
            .bytes()
            .filter(|b| !b.is_ascii_whitespace())
            .collect();
        let bytes = BASE64_STANDARD.decode(encoded)?;
        // The viewer is text-based. Match the original byte-to-character view when UTF-8 is invalid.
        Ok(PayloadEncoding::decode(bytes))
    }
}

impl Item {
    fn into_entry(self) -> Result<Entry> {
        let url = Url::parse(self.url.trim()).map_err(|_| "invalid URL")?;
        if !supports(&url) {
            return Err("expected an HTTP or WebSocket URL".into());
        }
        let (request, request_encoding) = self
            .request
            .into_text()
            .map_err(|_| "invalid request base64")?;
        let (response, response_encoding) = self
            .response
            .into_text()
            .map_err(|_| "invalid response base64")?;
        let method = if self.method.trim().is_empty() {
            request
                .lines()
                .next()
                .and_then(|line| line.split_ascii_whitespace().next())
                .unwrap_or_default()
                .to_owned()
        } else {
            self.method.trim().to_owned()
        };
        let status = if self.status.trim().is_empty() {
            response
                .lines()
                .next()
                .and_then(|line| {
                    let mut words = line.split_ascii_whitespace();
                    words.next()?.strip_prefix("HTTP/")?;
                    words.next()?.parse().ok()
                })
                .unwrap_or(0)
        } else {
            self.status
                .trim()
                .parse()
                .map_err(|_| "invalid HTTP status")?
        };
        let annotation = (!self.comment.trim().is_empty()).then_some(Annotation {
            notes: self.comment,
            ..Default::default()
        });
        Ok(Entry {
            transaction_id: None,
            tool: None,
            server_ip: self.host.ip.trim().parse().ok(),
            edited: self.edited.trim().parse().ok(),
            response_bytes: self.responselength.trim().parse().ok(),
            listener_port: self.listener_port.trim().parse().ok().filter(|&v| v != 0),
            time: self.time,
            duration_ms: self
                .duration_ms
                .trim()
                .parse::<f64>()
                .ok()
                .filter(|ms| ms.is_finite() && *ms >= 0.),
            method,
            url,
            status,
            request,
            response,
            original_request: None,
            original_response: None,
            original_http_encoding: None,
            http_encoding: [request_encoding, response_encoding],
            annotation,
            highlight: None,
            frames: Vec::new(),
        })
    }
}

fn supports(url: &Url) -> bool {
    matches!(url.scheme(), "http" | "https" | "ws" | "wss")
}

fn field(out: &mut dyn Write, tag: &str, value: &str) -> std::io::Result<()> {
    writeln!(out, "    <{tag}>{}</{tag}>", escaped_text(value))
}

fn message(
    out: &mut dyn Write,
    tag: &str,
    value: &str,
    base64: bool,
    encoding: crate::core::bytes::PayloadEncoding,
) -> std::io::Result<()> {
    // XML 1.0 normalizes raw CRLF, even in CDATA. Keep carriage returns as
    // numeric references. For invalid XML characters preserve the whole field in Base64.
    if !base64 && encoding.is_utf8() && value.chars().all(valid) {
        write!(out, "    <{tag} base64=\"false\"><![CDATA[")?;
        let mut rest = value;
        while let Some(i) = rest.find(['\r', ']']) {
            out.write_all(rest[..i].as_bytes())?;
            rest = &rest[i..];
            if let Some(next) = rest.strip_prefix("]]>") {
                out.write_all(b"]]]]><![CDATA[>")?;
                rest = next;
            } else if let Some(next) = rest.strip_prefix('\r') {
                out.write_all(b"]]>&#13;<![CDATA[")?;
                rest = next;
            } else {
                out.write_all(b"]")?;
                rest = &rest[1..];
            }
        }
        return writeln!(out, "{rest}]]></{tag}>");
    }
    write!(out, "    <{tag} base64=\"true\">")?;
    let mut encoder = EncoderWriter::new(out, &BASE64_STANDARD);
    encoder.write_all(&encoding.bytes(value))?;
    writeln!(encoder.finish()?, "</{tag}>")
}

fn write_item(out: &mut dyn Write, e: &Entry, base64: bool) -> std::io::Result<()> {
    let path = e.url.path();
    let extension = path
        .rsplit('/')
        .next()
        .and_then(|name| name.rsplit_once('.'))
        .map(|(_, ext)| ext)
        .filter(|ext| !ext.is_empty())
        .unwrap_or("null");
    let mime = e
        .response
        .lines()
        .skip(1)
        .take_while(|line| !line.trim().is_empty())
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        .and_then(|(_, value)| value.split(';').next())
        .map(str::trim)
        .unwrap_or_default();
    let protocol = if matches!(e.url.scheme(), "https" | "wss") {
        "https"
    } else {
        "http"
    };
    write!(out, "  <item")?;
    if let Some(ms) = e.duration_ms.filter(|ms| ms.is_finite() && *ms >= 0.) {
        write!(out, " _openSuiteDurationMs=\"{ms}\"")?;
    }
    if let Some(port) = e.listener_port.filter(|&port| port != 0) {
        write!(out, " _openSuiteListenerPort=\"{port}\"")?;
    }
    if let Some(edited) = e.edited {
        write!(out, " _openSuiteEdited=\"{edited}\"")?;
    }
    writeln!(out, ">")?;
    field(out, "time", &e.time)?;
    field(out, "url", e.url.as_str())?;
    writeln!(
        out,
        "    <host ip=\"{}\">{}</host>",
        e.server_ip.map(|ip| ip.to_string()).unwrap_or_default(),
        escaped_text(e.url.host_str().unwrap_or_default())
    )?;
    field(
        out,
        "port",
        &e.url
            .port_or_known_default()
            .unwrap_or_default()
            .to_string(),
    )?;
    field(out, "protocol", protocol)?;
    field(out, "method", &e.method)?;
    field(out, "path", path)?;
    field(out, "extension", extension)?;
    message(out, "request", &e.request, base64, e.http_encoding[0])?;
    let status = if e.status == 0 {
        String::new()
    } else {
        e.status.to_string()
    };
    field(out, "status", &status)?;
    field(out, "responselength", &e.response_len().to_string())?;
    field(out, "mimetype", mime)?;
    message(out, "response", &e.response, base64, e.http_encoding[1])?;
    field(
        out,
        "comment",
        e.annotation.as_ref().map_or("", |a| &a.notes),
    )?;
    writeln!(out, "  </item>")
}

impl Project {
    pub fn export_items_xml(&self, path: &Path, indices: &[usize]) -> Result<usize> {
        // Restore capture order: Logger and Organizer list the newest matches first.
        let mut indices = indices.to_vec();
        indices.sort_unstable();
        indices.dedup();
        self.export_history_xml(path, &indices, true)
    }

    /// Proxy's single-row Save item follows the original request, two LF bytes, response format.
    pub fn export_history_item(&self, path: &Path, index: usize) -> Result<()> {
        let entry = self
            .entries
            .get(index)
            .ok_or("Invalid exchange selection")?;
        save_local_with(path, |out| {
            out.write_all(entry.request.as_bytes())?;
            out.write_all(b"\n\n")?;
            out.write_all(entry.response.as_bytes())?;
            Ok(())
        })
    }

    /// Preserve the Proxy table's order, independent of Logger's capture-order exports.
    pub fn export_history_xml(
        &self,
        path: &Path,
        indices: &[usize],
        base64: bool,
    ) -> Result<usize> {
        for &index in indices {
            let entry = self
                .entries
                .get(index)
                .ok_or("Invalid exchange selection")?;
            if !supports(&entry.url) {
                return Err(
                    format!("Exchange #{} has an unsupported URL scheme", index + 1).into(),
                );
            }
        }
        save_local_with(path, |out| {
            writeln!(
                out,
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<items exportTool=\"Kibo\">"
            )?;
            for &index in indices {
                write_item(out, &self.entries[index], base64)?;
            }
            writeln!(out, "</items>")?;
            Ok(())
        })?;
        Ok(indices.len())
    }

    pub fn from_items_xml(xml: &[u8]) -> Result<Self> {
        // The default XML resolver handles predefined entities only; the declaration is never fetched.
        let SavedItems::Items { item } = quick_xml::de::from_reader(xml)?;
        let mut entries = Vec::with_capacity(item.len());
        for (index, item) in item.into_iter().enumerate() {
            entries.push(
                item.into_entry()
                    .map_err(|e| format!("Saved item #{}: {e}", index + 1))?,
            );
        }
        Ok(Self {
            entries,
            ..Self::default()
        })
    }
}
