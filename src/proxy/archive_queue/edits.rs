//! Editing rules for offline copies. The source exchange and any original
//! messages from the legacy archive stay intact.
use crate::{
    Entry, Project,
    core::{
        DraftInfo,
        bytes::{PayloadEncoding, latin1},
        http_message::HttpMessage,
    },
};
use std::borrow::Cow;

/// The queue and the saved copy use the same interpretation of edited start lines.
pub struct HttpSummary<'a> {
    pub method: &'a str,
    pub url: Cow<'a, url::Url>,
    pub status: u16,
}

impl<'a> HttpSummary<'a> {
    /// Copy only the two displayed messages. A review copy does not inherit
    /// the archive's annotations, older drafts, or WebSocket conversation.
    pub fn snapshot(
        self,
        request: &str,
        response: &str,
        http_encoding: [PayloadEncoding; 2],
    ) -> Entry {
        Entry {
            transaction_id: None,
            tool: Some("Proxy".into()),
            http_encoding,
            response_bytes: None,
            server_ip: None,
            listener_port: None,
            edited: None,
            time: chrono::Local::now().to_rfc3339(),
            duration_ms: None,
            method: self.method.to_owned(),
            url: self.url.into_owned(),
            status: if response.is_empty() { 0 } else { self.status },
            request: request.to_owned(),
            response: response.to_owned(),
            original_request: None,
            original_response: None,
            original_http_encoding: None,
            annotation: None,
            highlight: None,
            frames: Vec::new(),
        }
    }

    pub fn new(entry: &'a Entry, request: Option<&'a str>, response: Option<&str>) -> Self {
        let mut result = Self {
            method: &entry.method,
            url: Cow::Borrowed(&entry.url),
            status: entry.status,
        };
        if let Some(line) = request.and_then(|raw| raw.lines().next())
            && Some(line) != entry.request.lines().next()
        {
            let mut parts = line.split_ascii_whitespace();
            result.method = parts.next().unwrap_or_default();
            if let Some(path) = parts.next()
                && (path.starts_with('/')
                    || path.starts_with("http://")
                    || path.starts_with("https://"))
                && let Ok(url) = if path.starts_with('/') {
                    url::Url::parse(&format!("{}{path}", entry.origin()))
                } else {
                    url::Url::parse(path)
                }
                && matches!(url.scheme(), "http" | "https")
            {
                result.url = Cow::Owned(url);
            }
        }
        if let Some(raw) = response {
            result.status = raw
                .lines()
                .next()
                .and_then(|line| line.split_ascii_whitespace().nth(1))
                .and_then(|code| code.parse().ok())
                .unwrap_or_default();
        }
        result
    }
}

/// Only the additions to the file are needed when a save finishes.
#[derive(Clone, Default)]
pub struct EditedCopies {
    pub http: Vec<(usize, Entry)>,
    pub frames: Vec<(usize, String, DraftInfo)>,
}

impl std::fmt::Debug for EditedCopies {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EditedCopies")
            .field("http", &self.http.len())
            .field("frames", &self.frames.len())
            .finish()
    }
}

impl EditedCopies {
    pub fn apply(self, project: &mut Project) {
        if !self.http.is_empty() {
            project.header_audit = None;
            project
                .entries
                .extend(self.http.into_iter().map(|(_, entry)| entry));
        }
        for (_, text, info) in self.frames {
            project.push_draft(text, info);
        }
    }
}

#[derive(Clone, Copy)]
pub struct CopyOptions {
    pub fix_newlines: bool,
    pub update_length: bool,
    pub update_response_length: bool,
}

impl CopyOptions {
    pub fn edited_copy(
        &self,
        original: &Entry,
        request: Option<String>,
        response: Option<String>,
    ) -> Option<Entry> {
        self.edited_copy_encoded(original, request, response, original.http_encoding)
    }

    pub fn edited_copy_encoded(
        &self,
        original: &Entry,
        request: Option<String>,
        response: Option<String>,
        encodings: [PayloadEncoding; 2],
    ) -> Option<Entry> {
        let finalize = |raw: String, source: &str, side: usize, response_to| {
            let changed_encoding = original.http_encoding[side] != encodings[side];
            if raw == source && !changed_encoding {
                return None;
            }
            let raw = self.format_encoded(raw, response_to, encodings[side]);
            (raw != source || changed_encoding).then_some(raw)
        };
        let request = request.and_then(|raw| finalize(raw, &original.request, 0, None));
        let method = request
            .as_deref()
            .and_then(|raw| raw.split_ascii_whitespace().next())
            .unwrap_or(&original.method);
        let response = response.and_then(|raw| finalize(raw, &original.response, 1, Some(method)));
        if request.is_none() && response.is_none() {
            return None;
        }
        let mut copy = original.http_copy();
        let summary = HttpSummary::new(original, request.as_deref(), response.as_deref());
        copy.method = summary.method.to_owned();
        copy.status = summary.status;
        if let Cow::Owned(url) = summary.url {
            if url.origin() != original.url.origin() {
                copy.server_ip = None;
            }
            copy.url = url;
        }
        if let Some(raw) = request {
            copy.replace_recorded_http(false, raw, encodings[0]);
        }
        if let Some(raw) = response {
            copy.replace_recorded_http(true, raw, encodings[1]);
        }
        Some(copy)
    }

    pub fn format_message(&self, raw: String, response_to: Option<&str>) -> String {
        self.format_encoded(raw, response_to, PayloadEncoding::Utf8)
    }

    fn format_encoded(
        &self,
        mut raw: String,
        response_to: Option<&str>,
        encoding: PayloadEncoding,
    ) -> String {
        let trim = response_to.is_none() && self.fix_newlines;
        let length = if response_to.is_some() {
            self.update_response_length
        } else {
            self.update_length
        };
        if !trim && !length {
            return raw;
        }
        let mut message = HttpMessage::new(encoding.bytes(&raw).into_owned());
        let at = message.body_offset();
        let head = &message.raw()[..at];
        if (!head.ends_with(b"\r\n\r\n") && !head.ends_with(b"\n\n"))
            || head
                .windows(2)
                .position(|w| w == b"\n\n")
                .is_some_and(|first| first + 2 < at)
            || message.has_header("Transfer-Encoding")
        {
            return raw;
        }
        if let Some(method) = response_to {
            let status = message.status_code();
            // Without a body, the original length can describe a representation,
            // not the captured bytes (for example, a HEAD response).
            if method == "HEAD"
                || matches!(status, 0 | 100..=199 | 204 | 304)
                || (method == "CONNECT" && (200..300).contains(&status))
            {
                return raw;
            }
        } else if trim && !message.has_header("Content-Encoding") {
            let body_len = message.raw().len() - at;
            let end = raw
                .trim_end_matches(['\r', '\n'])
                .len()
                .max(raw.len().saturating_sub(body_len));
            if end < raw.len() {
                raw.truncate(end);
                if length {
                    message.set_raw(encoding.bytes(&raw).into_owned());
                }
            }
        }
        if !length {
            return raw;
        }
        message.update_content_length();
        if encoding == PayloadEncoding::Latin1 {
            return latin1(message.raw());
        }
        std::str::from_utf8(message.raw()).map_or(raw, str::to_owned)
    }
}
