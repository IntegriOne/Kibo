//! Project history shared by local WebSocket listeners and HAR imports.

pub mod ws_history_filter;

use crate::core::history_filter::WebSocketHistory;
use crate::{Project, WebSocketFrame};
use regex::{Regex, RegexBuilder};

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Outgoing,
    Incoming,
    Other,
}

impl Direction {
    pub fn from_capture(value: &str) -> Self {
        let value = value.trim();
        if ["send", "sent", "outgoing", "c2s"]
            .iter()
            .any(|name| value.eq_ignore_ascii_case(name))
        {
            Self::Outgoing
        } else if ["receive", "received", "incoming", "s2c"]
            .iter()
            .any(|name| value.eq_ignore_ascii_case(name))
        {
            Self::Incoming
        } else {
            Self::Other
        }
    }
}

pub use crate::core::bytes::PayloadEncoding;

/// The text representation currently stored in a WebSocket draft. A captured
/// frame retains its original metadata even after the editor changes format.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum DraftFormat {
    #[default]
    Utf8,
    Hex,
    Base64,
    Latin1,
}

impl From<PayloadEncoding> for DraftFormat {
    fn from(encoding: PayloadEncoding) -> Self {
        match encoding {
            PayloadEncoding::Utf8 => Self::Utf8,
            PayloadEncoding::Latin1 => Self::Latin1,
            PayloadEncoding::Base64 => Self::Base64,
        }
    }
}

impl std::fmt::Display for DraftFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Utf8 => "UTF-8",
            Self::Hex => "Hex",
            Self::Base64 => "Base64",
            Self::Latin1 => "Latin-1",
        })
    }
}

impl DraftFormat {
    /// Unlike best-effort history previews, conversions must reject malformed
    /// input so the user can correct it without overwriting the original text.
    pub fn bytes(self, text: &str) -> Result<Vec<u8>, &'static str> {
        use base64::{Engine, prelude::BASE64_STANDARD};
        let compact = || {
            text.bytes()
                .filter(|c| !c.is_ascii_whitespace())
                .collect::<Vec<_>>()
        };
        match self {
            Self::Utf8 => Ok(text.as_bytes().to_vec()),
            Self::Hex => {
                hex::decode(compact()).map_err(|_| "Enter complete hexadecimal byte pairs.")
            }
            Self::Base64 => BASE64_STANDARD
                .decode(compact())
                .map_err(|_| "Invalid Base64 draft."),
            Self::Latin1 => text
                .chars()
                .map(|c| u8::try_from(c as u32))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| "The draft contains characters outside Latin-1."),
        }
    }

    pub fn convert(self, text: &str, target: Self) -> Result<String, &'static str> {
        use base64::{Engine, prelude::BASE64_STANDARD};
        if self == target {
            return Ok(text.to_owned());
        }
        let bytes = self.bytes(text)?;
        match target {
            Self::Utf8 => String::from_utf8(bytes).map_err(|_| "These bytes are not valid UTF-8."),
            Self::Hex => Ok(hex::encode_upper(bytes)),
            Self::Base64 => Ok(BASE64_STANDARD.encode(bytes)),
            Self::Latin1 => Ok(crate::core::bytes::latin1(&bytes)),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct DraftDisplay {
    pub format: DraftFormat,
    pub opcode: u8,
}

impl crate::core::DraftInfo {
    pub fn socket_display(&self) -> DraftDisplay {
        self.socket_display.unwrap_or_else(|| DraftDisplay {
            format: self
                .recorded_frame
                .map_or(DraftFormat::Utf8, |f| f.encoding.into()),
            opcode: if self.recorded_frame.is_some_and(|frame| frame.opcode == 2) {
                2
            } else {
                1
            },
        })
    }
}

/// Metadata of a captured frame copied to a local draft; not a send configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct RecordedFrame {
    pub opcode: u8,
    pub direction: Direction,
    #[serde(default, skip_serializing_if = "PayloadEncoding::is_utf8")]
    pub encoding: PayloadEncoding,
}

impl From<&WebSocketFrame> for RecordedFrame {
    fn from(frame: &WebSocketFrame) -> Self {
        Self {
            opcode: frame.opcode,
            direction: Direction::from_capture(&frame.direction),
            encoding: frame.encoding,
        }
    }
}

#[derive(Default)]
pub struct FrameFilter {
    pub query: String,
    pub direction: Option<Direction>,
    pub opcode: Option<u8>,
    pub exchange: Option<usize>,
    pub in_scope_only: bool,
}

pub type FrameIndex = (usize, usize);

pub fn websocket_url(url: &url::Url) -> String {
    match url.scheme() {
        "http" | "https" => url.as_str().replacen("http", "ws", 1),
        _ => url.to_string(),
    }
}

/// Payload edits belong to the copy. Annotations follow its history row
/// until that row is removed, at which point the last review stays readable.
#[derive(Clone)]
pub struct SavedMessage {
    pub url: String,
    pub frame: WebSocketFrame,
    pub review: FrameReview,
    source: Option<FrameIndex>,
    edit: Option<PayloadEdit>,
}

#[derive(Clone)]
struct PayloadEdit {
    text: String,
    encoding: PayloadEncoding,
    len: usize,
}

impl SavedMessage {
    /// A local copy made before the frame has a history key. Never borrow a
    /// connection or link annotations to a future row at a guessed index.
    pub(crate) fn detached(url: String, frame: WebSocketFrame) -> Self {
        Self {
            url,
            frame,
            review: FrameReview::default(),
            source: None,
            edit: None,
        }
    }

    pub fn review_source(&self, project: &Project) -> Option<FrameIndex> {
        self.source.filter(|&key| project.frame(key).is_some())
    }

    /// Report a text change so a color update does not reset the editor cursor.
    pub fn refresh_review(&mut self, project: &Project) -> bool {
        let Some(key) = self.review_source(project) else {
            return false;
        };
        let review = project.frame_review(key);
        let text_changed = review.map_or("", |r| r.notes.as_str()) != self.review.notes;
        match review {
            Some(review) if review != &self.review => self.review.clone_from(review),
            None => self.review = FrameReview::default(),
            _ => {}
        }
        text_changed
    }

    /// Called before compaction, using the same keys as remove_frames.
    pub fn before_history_removal<'a>(
        messages: impl Iterator<Item = &'a mut Self>,
        project: &Project,
        keys: &std::collections::BTreeSet<FrameIndex>,
    ) {
        let removed: Vec<_> = keys.iter().copied().collect();
        for message in messages {
            message.rebase_source(project, &removed);
        }
    }

    fn rebase_source(&mut self, project: &Project, removed: &[FrameIndex]) {
        let Some(key @ (exchange, index)) = self.source else {
            return;
        };
        let start = removed.partition_point(|&(i, _)| i < exchange);
        let end = removed.partition_point(|&k| k < key);
        if removed.get(end) == Some(&key) {
            self.refresh_review(project);
            self.source = None;
        } else {
            self.source = Some((exchange, index - (end - start)));
        }
    }

    pub fn text(&self) -> &str {
        self.edit
            .as_ref()
            .map_or(&self.frame.data, |edit| &edit.text)
    }

    pub fn edited(&self) -> bool {
        self.edit.is_some()
    }

    pub fn encoding(&self) -> PayloadEncoding {
        self.edit
            .as_ref()
            .map_or(self.frame.encoding, |edit| edit.encoding)
    }

    pub fn payload_len(&self) -> u64 {
        self.edit
            .as_ref()
            .map_or_else(|| self.frame.payload_len(), |edit| edit.len as u64)
    }

    pub fn payload(&self) -> std::borrow::Cow<'_, [u8]> {
        self.encoding().bytes(self.text())
    }

    /// Hex cells overwrite bytes of the archive copy without resizing the frame.
    /// Returning to the captured bytes also restores its original representation.
    pub fn replace_payload(&mut self, bytes: &[u8]) {
        let original = self.frame.encoding.bytes(&self.frame.data);
        let len = self.edit.as_ref().map_or(original.len(), |edit| edit.len);
        if !matches!(self.frame.opcode, 1 | 2) || bytes.len() != len {
            return;
        }
        if bytes == original.as_ref() {
            self.revert();
            return;
        }
        let (text, encoding) = if self.frame.opcode == 2 {
            use base64::{Engine, prelude::BASE64_STANDARD};
            (BASE64_STANDARD.encode(bytes), PayloadEncoding::Base64)
        } else {
            PayloadEncoding::decode(bytes.to_vec())
        };
        self.edit = Some(PayloadEdit {
            text,
            encoding,
            len: bytes.len(),
        });
    }

    pub fn edit(&mut self, text: String) {
        if self.frame.opcode != 1 {
            return;
        }
        if text == self.frame.data {
            self.revert();
            return;
        }
        // Keep the byte mapping of Latin-1 captures when changing an ASCII
        // portion of the text. Unicode outside the mapping requires UTF-8.
        let encoding = if self.encoding() == PayloadEncoding::Latin1
            && text.chars().all(|ch| ch <= '\u{ff}')
        {
            PayloadEncoding::Latin1
        } else {
            PayloadEncoding::Utf8
        };
        self.edit = Some(PayloadEdit {
            len: encoding.byte_len(&text),
            text,
            encoding,
        });
    }

    pub fn revert(&mut self) {
        self.edit = None;
    }

    pub fn into_draft(self) -> (String, crate::core::DraftInfo) {
        let recorded = RecordedFrame::from(&self.frame);
        let encoding = self.encoding();
        let socket_display = (encoding != recorded.encoding).then_some(DraftDisplay {
            format: encoding.into(),
            opcode: if recorded.opcode == 2 { 2 } else { 1 },
        });
        let info = crate::core::DraftInfo {
            websocket: true,
            socket_url: Some(self.url),
            recorded_frame: Some(recorded),
            socket_display,
            ..Default::default()
        };
        (self.edit.map_or(self.frame.data, |edit| edit.text), info)
    }
}

impl WebSocketFrame {
    pub fn history_port(&self, exchange: &crate::Entry) -> Option<u16> {
        self.listener_port
            .filter(|&p| p != 0)
            .or(exchange.listener_port)
            .filter(|&p| p != 0)
    }
}

impl WebSocketHistory {
    pub fn compile(&self) -> Result<Option<Regex>, &'static str> {
        for (value, error) in [
            (&self.port, "Enter a destination port from 0 to 65535."),
            (
                &self.listener_port,
                "Enter a listener port from 1 to 65535.",
            ),
        ] {
            if !value.trim().is_empty() && value.trim().parse::<u16>().is_err() {
                return Err(error);
            }
        }
        if self.listener_port.trim().parse::<u16>() == Ok(0) {
            return Err("Enter a listener port from 1 to 65535.");
        }
        if self.term.is_empty() {
            return Ok(None);
        }
        let pattern = if self.regex {
            self.term.clone()
        } else {
            regex::escape(&self.term)
        };
        RegexBuilder::new(&pattern)
            .case_insensitive(!self.case)
            .size_limit(1 << 20)
            .build()
            .map(Some)
            .map_err(|_| "The search expression is invalid or too large.")
    }
}

#[derive(Default, Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct FrameReview {
    pub notes: String,
    pub highlighted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<crate::core::Highlight>,
}

impl FrameReview {
    pub fn highlight(&self) -> Option<crate::core::Highlight> {
        // Older projects stored only a flag and displayed yellow.
        self.highlighted
            .then_some(self.color.unwrap_or(crate::core::Highlight::Yellow))
    }
}

pub type Reviews =
    std::collections::BTreeMap<usize, std::collections::BTreeMap<usize, FrameReview>>;

impl Project {
    pub fn saved_message(&self, key: FrameIndex) -> Option<SavedMessage> {
        let mut frame = self.frame(key).filter(|f| f.has_payload())?.clone();
        let entry = &self.entries[key.0];
        frame.listener_port = frame.history_port(entry);
        Some(SavedMessage {
            source: Some(key),
            url: websocket_url(&entry.url),
            frame,
            review: self.frame_review(key).cloned().unwrap_or_default(),
            edit: None,
        })
    }

    /// Number the model before filtering, as in the legacy history table.
    /// A specific control or continuation opcode switches to diagnostic frames.
    pub fn websocket_history_rows(
        &self,
        quick: &str,
        exchange: Option<usize>,
        scoped: bool,
        filter: &WebSocketHistory,
        pattern: Option<&Regex>,
    ) -> Vec<(usize, FrameIndex)> {
        let quick = quick.trim().to_lowercase();
        let port = filter.port.trim().parse::<u16>().ok();
        let listener = filter.listener_port.trim().parse::<u16>().ok();
        let diagnostic = filter.opcode.is_some_and(|code| !matches!(code, 1 | 2));
        let mut rows = self.frame_rows(&FrameFilter::default());
        rows.reverse();
        rows.into_iter()
            .filter(|&(i, j)| diagnostic || matches!(self.entries[i].frames[j].opcode, 1 | 2))
            .enumerate()
            .filter(|&(_, key @ (i, j))| {
                let entry = &self.entries[i];
                let frame = &entry.frames[j];
                if exchange.is_some_and(|e| i != e)
                    || filter.opcode.is_some_and(|code| code != frame.opcode)
                    || ((scoped || filter.scope) && !self.scope.contains(&entry.url))
                    || (port.is_some() && entry.url.port_or_known_default() != port)
                    || (listener.is_some() && frame.history_port(entry) != listener)
                {
                    return false;
                }
                let direction = Direction::from_capture(&frame.direction);
                if (filter.hide_out && direction == Direction::Outgoing)
                    || (filter.hide_in && direction == Direction::Incoming)
                {
                    return false;
                }
                if filter.notes || filter.highlighted {
                    let review = self.frame_review(key);
                    if (filter.notes && review.is_none_or(|v| v.notes.trim().is_empty()))
                        || (filter.highlighted && review.is_none_or(|v| !v.highlighted))
                    {
                        return false;
                    }
                }
                let url = entry.url.as_str();
                if !quick.is_empty()
                    && !url.to_lowercase().contains(&quick)
                    && !frame.data.to_lowercase().contains(&quick)
                {
                    return false;
                }
                pattern.is_none_or(|re| {
                    let hit = re.is_match(url) || (frame.has_payload() && re.is_match(&frame.data));
                    hit != filter.negative
                })
            })
            .collect()
    }

    pub fn frame_review(&self, (i, j): FrameIndex) -> Option<&FrameReview> {
        self.frame_reviews.get(&i)?.get(&j)
    }

    /// Remove messages while leaving the HTTP exchanges and surviving annotations intact.
    pub fn remove_frames(&mut self, keys: &std::collections::BTreeSet<FrameIndex>) -> usize {
        let mut removed = 0;
        let mut rows = keys.iter().peekable();
        while let Some(&(i, _)) = rows.next() {
            while rows.next_if(|&&(other, _)| other == i).is_some() {}
            let Some(entry) = self.entries.get_mut(i) else {
                continue;
            };
            let mut old = self.frame_reviews.remove(&i).unwrap_or_default();
            let mut kept = std::collections::BTreeMap::new();
            let mut next = 0;
            let mut index = 0;
            entry.frames.retain(|_| {
                let j = index;
                index += 1;
                if keys.contains(&(i, j)) {
                    removed += 1;
                    return false;
                }
                if let Some(review) = old.remove(&j) {
                    kept.insert(next, review);
                }
                next += 1;
                true
            });
            if !kept.is_empty() {
                self.frame_reviews.insert(i, kept);
            }
        }
        removed
    }

    pub fn set_frame_review(&mut self, key @ (i, j): FrameIndex, value: FrameReview) -> bool {
        if self.frame(key).is_none() || self.frame_review(key) == Some(&value) {
            return false;
        }
        if value == FrameReview::default() {
            let Some(row) = self.frame_reviews.get_mut(&i) else {
                return false;
            };
            if row.remove(&j).is_none() {
                return false;
            }
            if row.is_empty() {
                self.frame_reviews.remove(&i);
            }
        } else {
            self.frame_reviews.entry(i).or_default().insert(j, value);
        }
        true
    }

    /// Returns (exchange index, frame index) pairs in reverse capture order.
    pub fn frame_rows(&self, filter: &FrameFilter) -> Vec<FrameIndex> {
        let needle = filter.query.trim().to_lowercase();
        let mut rows = Vec::new();
        for (i, exchange) in self.entries.iter().enumerate().rev() {
            if exchange.frames.is_empty()
                || filter.exchange.is_some_and(|selected| selected != i)
                || (filter.in_scope_only && !self.scope.contains(&exchange.url))
            {
                continue;
            }
            let address_matches =
                needle.is_empty() || exchange.url.as_str().to_lowercase().contains(&needle);
            for (j, frame) in exchange.frames.iter().enumerate().rev() {
                if filter
                    .direction
                    .is_some_and(|direction| direction != Direction::from_capture(&frame.direction))
                    || filter.opcode.is_some_and(|opcode| opcode != frame.opcode)
                {
                    continue;
                }
                if address_matches || frame.data.to_lowercase().contains(&needle) {
                    rows.push((i, j));
                }
            }
        }
        // Frames are stored under their HTTP upgrade, but messages from two
        // live connections can alternate. Keep undated HAR rows in file order
        // and merge each run of timestamped messages, newest first.
        if filter.exchange.is_none() {
            let time = |&(i, j): &FrameIndex| self.entries[i].frames[j].time;
            for run in rows.split_mut(|key| time(key).is_none()) {
                run.sort_by(|a, b| {
                    time(b)
                        .partial_cmp(&time(a))
                        .unwrap_or(std::cmp::Ordering::Equal)
                });
            }
        }
        rows
    }

    pub fn frame(&self, (exchange, frame): FrameIndex) -> Option<&WebSocketFrame> {
        self.entries.get(exchange)?.frames.get(frame)
    }
}
