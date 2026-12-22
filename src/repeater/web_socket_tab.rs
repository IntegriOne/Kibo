//! Local WebSocket message history and editor from WebSocketTab.
use crate::core::{
    read_local, save_local_with,
    web_socket_message::{Direction, Op, WebSocketMessage},
};
use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize, Serializer, ser::SerializeSeq};
use std::{collections::VecDeque, io, path::Path, time::UNIX_EPOCH};
use url::Url;

pub const MAX_FRAMES: usize = 5000;
pub const MAX_HISTORY_BYTES: usize = 64 << 20;
const PAGE: usize = 16 * 1024;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FrameState {
    pub direction: String,
    pub opcode: i32,
    pub time: i64,
    pub payload: Vec<u8>,
    pub manually_generated: bool,
    pub connection_id: i32,
}

impl FrameState {
    pub fn from_saved(message: &WebSocketMessage, manual: bool) -> io::Result<Self> {
        let m = &message.meta;
        let time = m.time.duration_since(UNIX_EPOCH).map_or_else(
            |e| -(e.duration().as_millis().min(i64::MAX as u128) as i64),
            |v| v.as_millis().min(i64::MAX as u128) as i64,
        );
        Ok(Self {
            direction: match m.direction {
                Direction::C2S => "→",
                Direction::S2C => "←",
            }
            .into(),
            opcode: match m.op {
                Op::Continuation => 0,
                Op::Text => 1,
                Op::Binary => 2,
                Op::Close => 8,
                Op::Ping => 9,
                Op::Pong => 10,
                Op::Other => -1,
            },
            time,
            payload: message.payload()?.to_vec(),
            manually_generated: manual,
            connection_id: m.connection_id,
        })
    }
}

pub fn type_name(opcode: i32) -> String {
    match opcode {
        0 => "Continuation",
        1 => "Text",
        2 => "Binary",
        8 => "Close",
        9 => "Ping",
        10 => "Pong",
        -1 => "Other",
        _ => return format!("0x{opcode:X}"),
    }
    .into()
}
pub fn web_socket_uri(typed: &str) -> Option<Url> {
    let text = typed.trim();
    if text.chars().any(|ch| ch.is_whitespace() || ch == '\\') {
        return None;
    }
    let (_, tail) = text.split_once("://")?;
    if tail.starts_with('/') {
        return None;
    }
    let uri = Url::parse(text).ok()?;
    (matches!(uri.scheme(), "ws" | "wss") && uri.has_host()).then_some(uri)
}
pub fn preview(payload: &[u8]) -> String {
    if let Ok(text) = std::str::from_utf8(payload) {
        let mut result = String::new();
        let mut units = 0;
        for ch in text.chars() {
            units += ch.len_utf16();
            if units > 140 {
                if result.encode_utf16().count() == 140 {
                    result.pop();
                }
                result.push('…');
                break;
            }
            result.push(if matches!(ch, '\r' | '\n' | '\t') {
                ' '
            } else {
                ch
            });
        }
        return result;
    }
    let mut result = payload
        .iter()
        .take(24)
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ");
    if payload.len() > 24 {
        result.push_str(" …");
    }
    result
}

struct Row {
    state: FrameState,
    cells: [String; 6],
    folded: String,
}
impl Row {
    fn new(state: FrameState) -> Self {
        let summary = preview(&state.payload);
        let folded = summary.to_lowercase();
        let when = (state.time > 0)
            .then(|| {
                DateTime::from_timestamp_millis(state.time).map(|t| {
                    t.with_timezone(&Local)
                        .format("%H:%M:%S %-d %b %Y")
                        .to_string()
                })
            })
            .flatten()
            .unwrap_or_default();
        let direction = match state.direction.as_str() {
            "→" => "→ To server",
            "←" => "← To client",
            other => other,
        };
        let cells = [
            summary,
            direction.to_owned(),
            if state.manually_generated {
                "✓".into()
            } else {
                String::new()
            },
            state.payload.len().to_string(),
            when,
            if state.connection_id > 0 {
                state.connection_id.to_string()
            } else {
                String::new()
            },
        ];
        Self {
            state,
            cells,
            folded,
        }
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Draft {
    pub text: String,
    pub hex: bool,
    pub opcode: i32,
}
impl Draft {
    pub fn from_frame(frame: &FrameState) -> Self {
        let (text, hex) = match std::str::from_utf8(&frame.payload) {
            Ok(s) => (s.to_owned(), false),
            Err(_) => (hex::encode_upper(&frame.payload), true),
        };
        Self {
            text,
            hex,
            opcode: frame.opcode,
        }
    }
    pub fn bytes(&self) -> Result<Vec<u8>, hex::FromHexError> {
        if !self.hex {
            return Ok(self.text.as_bytes().to_vec());
        }
        hex::decode(
            self.text
                .bytes()
                .filter(|b| !b.is_ascii_whitespace())
                .collect::<Vec<_>>(),
        )
    }
    fn switch_format(&mut self) -> Result<(), String> {
        let bytes = self.bytes().map_err(|e| e.to_string())?;
        self.text = if self.hex {
            String::from_utf8(bytes).map_err(|_| "These bytes are not valid UTF-8.".to_owned())?
        } else {
            hex::encode_upper(bytes)
        };
        self.hex = !self.hex;
        Ok(())
    }
}

/// A sortable column of saved WebSocket history.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HistoryColumn {
    /// Text or hex preview.
    Message,
    /// Recorded direction.
    Direction,
    /// Whether the frame was marked manually generated.
    Manual,
    /// Payload length in bytes.
    Length,
    /// Recorded timestamp.
    Time,
    /// Recorded connection identifier.
    ConnectionId,
}

pub struct WebSocketTab {
    pub url: String,
    pub draft: Draft,
    pub next_received: bool,
    frames: VecDeque<Row>,
    held: usize,
    search: String,
    sort: Option<HistoryColumn>,
    ascending: bool,
    visible: Vec<usize>,
    selected: Option<usize>,
    scroll_to: Option<usize>,
    page: usize,
    show_hex: bool,
    valid_utf8: bool,
    error: Option<String>,
}
impl WebSocketTab {
    pub fn new(url: &str) -> Self {
        Self {
            url: url.trim().to_owned(),
            draft: Draft {
                opcode: 1,
                ..Draft::default()
            },
            next_received: true,
            frames: VecDeque::new(),
            held: 0,
            search: String::new(),
            sort: None,
            ascending: true,
            visible: Vec::new(),
            selected: None,
            scroll_to: None,
            page: 0,
            show_hex: false,
            valid_utf8: true,
            error: None,
        }
    }
    pub fn history(&self) -> impl ExactSizeIterator<Item = &FrameState> {
        self.frames.iter().map(|row| &row.state)
    }

    /// Writes the saved frames in their original order as plaintext JSON.
    /// Search, sorting, and draft contents do not affect the archive.
    ///
    /// # Errors
    /// Fails if the bounded file cannot be written or a frame cannot be serialized.
    pub fn save_history(&self, path: &Path) -> crate::Result<()> {
        save_local_with(path, |out| {
            let mut serializer = serde_json::Serializer::new(out);
            let mut rows = serializer.serialize_seq(Some(self.frames.len()))?;
            for frame in self.history() {
                rows.serialize_element(frame)?;
            }
            rows.end()?;
            Ok(())
        })
    }

    /// Replaces the saved history from a local JSON archive without changing the draft.
    ///
    /// # Errors
    /// Unreadable, oversized, or malformed archives leave the current history unchanged.
    pub fn load_history(&mut self, path: &Path) -> crate::Result<()> {
        let frames: Vec<FrameState> = serde_json::from_slice(&read_local(path)?)?;
        self.set_history(frames);
        Ok(())
    }

    /// Return the total payload bytes, including rows hidden by the query.
    pub fn history_bytes(&self) -> usize {
        self.held
    }
    /// Iterate over matching frames in view order, without changing saved order.
    pub fn visible_history(&self) -> impl ExactSizeIterator<Item = &FrameState> {
        self.visible.iter().map(|&i| &self.frames[i].state)
    }
    /// Filter the previews by a trimmed, case-insensitive literal substring.
    pub fn set_search(&mut self, query: &str) {
        self.search.clear();
        self.search.push_str(query);
        self.refresh();
    }
    /// Sort the visible rows, or restore saved order when `column` is `None`.
    pub fn set_sort(&mut self, column: Option<HistoryColumn>, ascending: bool) {
        self.sort = column;
        self.ascending = ascending;
        self.refresh();
    }
    /// Select a row by its zero-based index in the filtered and sorted view.
    pub fn select_visible(&mut self, view_index: usize) -> bool {
        let Some(&index) = self.visible.get(view_index) else {
            return false;
        };
        self.select(index);
        true
    }
    /// Consume the pending scroll target and translate it into current view order.
    pub fn take_scroll_target(&mut self) -> Option<usize> {
        let index = self.scroll_to.take()?;
        self.visible.iter().position(|&i| i == index)
    }
    pub fn selected_frame(&self) -> Option<&FrameState> {
        Some(&self.frames.get(self.selected?)?.state)
    }
    /// Borrow the original bytes, independently of the viewer's format or page.
    pub fn selected_payload(&self) -> Option<&[u8]> {
        self.selected_frame().map(|frame| frame.payload.as_slice())
    }
    /// Delete the selected saved row without changing the local draft.
    pub fn delete_selected(&mut self) -> bool {
        let Some(index) = self.selected.take() else {
            return false;
        };
        let Some(row) = self.frames.remove(index) else {
            return false;
        };
        self.held -= row.state.payload.len();
        self.scroll_to = self.scroll_to.and_then(|i| match i.cmp(&index) {
            std::cmp::Ordering::Less => Some(i),
            std::cmp::Ordering::Equal => None,
            std::cmp::Ordering::Greater => Some(i - 1),
        });
        self.refresh();
        true
    }
    /// Copy the selected saved frame into the independent local draft.
    pub fn copy_selected_to_draft(&mut self) -> bool {
        let Some(frame) = self.selected_frame() else {
            return false;
        };
        self.draft = Draft::from_frame(frame);
        self.error = None;
        true
    }
    /// Replace the draft input in its current format and clear any old error.
    pub fn set_draft_text(&mut self, text: &str) {
        self.draft.text.clear();
        self.draft.text.push_str(text);
        self.error = None;
    }

    /// Writes the editor draft as plaintext JSON without saving any history.
    ///
    /// # Errors
    /// Fails if the draft cannot be serialized or the bounded file cannot be written.
    pub fn save_draft(&self, path: &Path) -> crate::Result<()> {
        save_local_with(path, |out| {
            serde_json::to_writer(out, &self.draft)?;
            Ok(())
        })
    }

    /// Restores the local editor as entered, including incomplete hex input.
    /// The saved history and its selection are left unchanged.
    ///
    /// # Errors
    /// An unreadable, oversized or malformed draft leaves the editor unchanged.
    pub fn load_draft(&mut self, path: &Path) -> crate::Result<()> {
        let draft = serde_json::from_slice(&read_local(path)?)?;
        self.draft = draft;
        self.error = None;
        Ok(())
    }

    /// Convert the local draft, leaving its format and text intact on failure.
    pub fn toggle_draft_format(&mut self) -> bool {
        self.error = self.draft.switch_format().err();
        self.error.is_none()
    }
    /// Return the last draft conversion error, if any.
    pub fn draft_error(&self) -> Option<&str> {
        self.error.as_deref()
    }
    /// Return the current format, or `None` when no history row is selected.
    pub fn viewer_hex(&self) -> Option<bool> {
        self.selected_frame().map(|_| self.show_hex)
    }
    /// Change the viewer format without modifying the saved bytes or draft.
    pub fn set_viewer_hex(&mut self, hex: bool) {
        if self.selected_frame().is_some() {
            self.show_hex = hex;
        }
    }
    /// Return the zero-based page index and the total pages for the selection.
    pub fn viewer_page(&self) -> Option<(usize, usize)> {
        let len = self.selected_payload()?.len();
        Some((self.page, len.div_ceil(PAGE).max(1)))
    }
    /// Select a page, clamping an out-of-range index to the last page.
    pub fn set_viewer_page(&mut self, page: usize) {
        if let Some((_, pages)) = self.viewer_page() {
            self.page = page.min(pages - 1);
        }
    }
    /// Render just the current page as uppercase hex or UTF-8 (lossy for binary).
    pub fn viewer_text(&self) -> Option<String> {
        let data = self.selected_payload()?;
        let mut start = self.page * PAGE;
        let mut end = (start + PAGE).min(data.len());
        if !self.show_hex && self.valid_utf8 {
            // Move both boundaries forward so adjacent pages meet between characters.
            for boundary in [&mut start, &mut end] {
                while *boundary < data.len() && data[*boundary] & 0xc0 == 0x80 {
                    *boundary += 1;
                }
            }
        }
        let chunk = &data[start..end];
        Some(if self.show_hex {
            chunk
                .chunks(16)
                .map(hex::encode_upper)
                .collect::<Vec<_>>()
                .join("\n")
        } else {
            String::from_utf8_lossy(chunk).into_owned()
        })
    }
    pub fn set_history(&mut self, frames: impl IntoIterator<Item = FrameState>) {
        self.clear();
        // Loading a snapshot must not evict previously saved rows. Apply
        // retention on subsequent additions, as in the original implementation's addFrame.
        for frame in frames {
            self.held += frame.payload.len();
            self.frames.push_back(Row::new(frame));
        }
        self.refresh();
        self.scroll_to = self.frames.len().checked_sub(1);
    }
    fn push(&mut self, frame: FrameState) {
        let len = frame.payload.len();
        // Match the original rule that the newest record survives even if
        // that single record exceeds the history budget.
        while !self.frames.is_empty()
            && (self.frames.len() >= MAX_FRAMES
                || self.held.saturating_add(len) > MAX_HISTORY_BYTES)
        {
            if let Some(old) = self.frames.pop_front() {
                self.held -= old.state.payload.len();
                self.selected = self.selected.and_then(|i| i.checked_sub(1));
            }
        }
        self.held += len;
        self.frames.push_back(Row::new(frame));
    }
    pub fn append_recorded(&mut self, frame: FrameState) {
        let incoming = frame.direction == "←";
        self.push(frame);
        self.refresh();
        let last = self.frames.len() - 1;
        if self.visible.contains(&last) {
            self.scroll_to = Some(last);
            if self.next_received && incoming {
                self.select(last)
            }
        } else {
            self.scroll_to = None;
        }
    }
    pub fn clear(&mut self) {
        self.frames.clear();
        self.held = 0;
        self.visible.clear();
        self.selected = None;
        self.scroll_to = None;
        self.page = 0;
    }
    fn select(&mut self, idx: usize) {
        let Some(row) = self.frames.get(idx) else {
            return;
        };
        self.selected = Some(idx);
        self.page = 0;
        self.valid_utf8 = std::str::from_utf8(&row.state.payload).is_ok();
        self.show_hex = !self.valid_utf8;
    }
    fn refresh(&mut self) {
        let query = self.search.trim().to_lowercase();
        let rows = &self.frames;
        self.visible.clear();
        self.visible
            .extend((0..rows.len()).filter(|&i| rows[i].folded.contains(query.as_str())));
        if self.selected.is_some_and(|i| !self.visible.contains(&i)) {
            self.selected = None;
        }
        let Some(col) = self.sort else { return };
        self.visible.sort_by(|&a, &b| {
            let left = &rows[a];
            let right = &rows[b];
            let order = match col {
                HistoryColumn::Message => left.cells[0].cmp(&right.cells[0]),
                HistoryColumn::Direction => left.cells[1].cmp(&right.cells[1]),
                HistoryColumn::Manual => left
                    .state
                    .manually_generated
                    .cmp(&right.state.manually_generated),
                HistoryColumn::Length => left.state.payload.len().cmp(&right.state.payload.len()),
                HistoryColumn::Time => left.state.time.cmp(&right.state.time),
                HistoryColumn::ConnectionId => {
                    left.state.connection_id.cmp(&right.state.connection_id)
                }
            };
            if self.ascending {
                order
            } else {
                order.reverse()
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(dir: &str, payload: &[u8], time: i64, conn: i32) -> FrameState {
        FrameState {
            direction: dir.into(),
            opcode: 1,
            time,
            payload: payload.to_vec(),
            manually_generated: false,
            connection_id: conn,
        }
    }

    #[test]
    fn websocket_uri_and_preview_match_contract() {
        assert!(web_socket_uri("wss://app.example/ws").is_some());
        assert!(web_socket_uri("ws://127.0.0.1:8080/chat").is_some());
        assert!(web_socket_uri("https://app.example/ws").is_none());
        assert!(web_socket_uri("ws:///chat").is_none());
        assert!(web_socket_uri("ws://app.example/a b").is_none());

        assert_eq!(preview(b"hello\r\nworld"), "hello  world");
        assert_eq!(preview(&[0xff, 0x00, 0xab]), "FF 00 AB");
    }

    #[test]
    fn query_and_sort_change_view_order_without_reordering_saved_history() {
        let mut tab = WebSocketTab::new("");
        tab.set_history([
            frame("→", b"[cat] a long message", 10, 2),
            frame("←", b"[CAT]", 2, 10),
            frame("←", b"cat without brackets", 1, 3),
            frame("←", b"[cat]", 3, 2),
        ]);

        tab.set_search("  [Cat]  ");
        tab.set_sort(Some(HistoryColumn::Length), true);
        assert_eq!(
            tab.visible_history().map(|f| f.time).collect::<Vec<_>>(),
            [2, 3, 10]
        );
        assert!(tab.select_visible(1));
        tab.set_sort(Some(HistoryColumn::ConnectionId), false);
        assert_eq!(
            tab.visible_history().map(|f| f.time).collect::<Vec<_>>(),
            [2, 10, 3]
        );
        assert_eq!(tab.selected_frame().unwrap().time, 3);
        assert!(!tab.select_visible(3));
        assert_eq!(
            tab.history().map(|f| f.time).collect::<Vec<_>>(),
            [10, 2, 1, 3]
        );

        tab.set_search("without brackets");
        assert!(tab.selected_frame().is_none());
        assert_eq!(tab.visible_history().count(), 1);
        tab.set_search("");
        tab.set_sort(None, true);
        assert_eq!(
            tab.visible_history().map(|f| f.time).collect::<Vec<_>>(),
            [10, 2, 1, 3]
        );
    }

    #[test]
    fn viewer_pages_preserve_utf8_across_boundaries() {
        let mut text = "a".repeat(PAGE - 1);
        text.push_str("🧪end");
        let mut tab = WebSocketTab::new("");
        tab.set_history([frame("←", text.as_bytes(), 1, 2)]);
        assert!(tab.viewer_text().is_none());
        assert!(tab.select_visible(0));
        assert_eq!(tab.viewer_hex(), Some(false));
        assert_eq!(tab.viewer_page(), Some((0, 2)));
        let first = tab.viewer_text().unwrap();
        tab.set_viewer_page(usize::MAX);
        assert_eq!(tab.viewer_page(), Some((1, 2)));
        assert_eq!(tab.viewer_text().as_deref(), Some("end"));
        assert_eq!(first + &tab.viewer_text().unwrap(), text);
    }

    #[test]
    fn editor_conversion_preserves_bytes_and_restores_error_state_on_edit() {
        let mut tab = WebSocketTab::new("");
        let mut binary = frame("←", &[0xff, 0x00], 1, 2);
        binary.opcode = 2;
        tab.set_history([binary]);
        assert!(!tab.copy_selected_to_draft());
        assert!(tab.select_visible(0));
        assert!(tab.copy_selected_to_draft());
        assert_eq!(tab.viewer_hex(), Some(true));
        assert_eq!(tab.viewer_text().as_deref(), Some("FF00"));
        assert_eq!(tab.draft.opcode, 2);
        assert!(!tab.toggle_draft_format());
        assert!(tab.draft_error().is_some());
        assert_eq!(tab.draft.bytes().unwrap(), [0xff, 0x00]);

        tab.set_draft_text("0 x");
        assert!(tab.draft_error().is_none());
        assert!(!tab.toggle_draft_format());
        assert_eq!(tab.draft.text, "0 x");
        assert!(tab.draft.hex);
        tab.set_draft_text("c3\n A9");
        assert!(tab.toggle_draft_format());
        assert_eq!(tab.draft.text, "é");
        assert!(!tab.draft.hex);
        assert!(tab.toggle_draft_format());
        assert_eq!(tab.draft.text, "C3A9");
        assert!(tab.draft_error().is_none());

        tab.set_viewer_hex(false);
        assert_eq!(tab.viewer_text().as_deref(), Some("�\0"));
        assert_eq!(tab.selected_frame().unwrap().payload, [0xff, 0x00]);
        assert!(tab.copy_selected_to_draft());
        assert_eq!(tab.draft.bytes().unwrap(), [0xff, 0x00]);
    }

    #[test]
    fn draft_file_round_trip_preserves_unfinished_hex_and_history_selection() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("draft.json");
        let mut source = WebSocketTab::new("");
        source.draft = Draft {
            text: "FF 0".into(),
            hex: true,
            opcode: 2,
        };
        source.save_draft(&path).unwrap();

        let mut restored = WebSocketTab::new("");
        restored.set_history([frame("←", b"saved", 1, 2)]);
        assert!(restored.select_visible(0));
        restored.load_draft(&path).unwrap();
        assert_eq!(restored.selected_payload(), Some(b"saved".as_slice()));
        assert_eq!(restored.draft.text, "FF 0");
        assert_eq!(restored.draft.opcode, 2);
        assert!(restored.draft.hex);
        assert!(restored.draft_error().is_none());

        std::fs::write(&path, b"{invalid JSON").unwrap();
        assert!(restored.load_draft(&path).is_err());
        assert_eq!(restored.draft.text, "FF 0");
        assert_eq!(restored.history().len(), 1);
    }

    #[test]
    fn delete_selected_removes_only_the_saved_row_chosen_in_view_order() {
        let mut tab = WebSocketTab::new("");
        tab.set_history([
            frame("→", b"longer", 1, 5),
            frame("←", &[0xff, 0x00], 2, 5),
            frame("←", b"short", 3, 5),
        ]);
        tab.set_sort(Some(HistoryColumn::Length), true);
        assert_eq!(tab.take_scroll_target(), Some(1));
        assert_eq!(tab.take_scroll_target(), None);
        assert!(tab.select_visible(0));
        assert_eq!(tab.selected_payload(), Some(&[0xff, 0x00][..]));
        assert!(tab.copy_selected_to_draft());
        assert!(tab.delete_selected());
        assert!(!tab.delete_selected());
        assert_eq!(tab.history().map(|f| f.time).collect::<Vec<_>>(), [1, 3]);
        assert_eq!(tab.history_bytes(), 11);
        assert!(tab.viewer_text().is_none());
        assert_eq!(tab.draft.bytes().unwrap(), [0xff, 0x00]);

        tab.clear();
        assert_eq!(tab.history_bytes(), 0);
        assert_eq!(tab.visible_history().count(), 0);
        assert_eq!(tab.draft.bytes().unwrap(), [0xff, 0x00]);
    }

    #[test]
    fn restore_keeps_saved_rows_until_the_next_recorded_append() {
        let mut tab = WebSocketTab::new("");
        tab.set_history((0..=MAX_FRAMES).map(|time| frame("←", b"old", time as i64, 1)));
        assert_eq!(tab.history().len(), MAX_FRAMES + 1);
        assert!(tab.select_visible(2));

        tab.next_received = false;
        tab.append_recorded(frame("←", b"new", 9000, 2));
        assert_eq!(tab.history().len(), MAX_FRAMES);
        assert_eq!(tab.history().next().unwrap().time, 2);
        assert_eq!(tab.selected_frame().unwrap().time, 2);
        assert_eq!(tab.history_bytes(), MAX_FRAMES * 3);

        tab.set_search("old");
        tab.next_received = true;
        tab.append_recorded(frame("←", b"filtered out", 9001, 2));
        assert!(tab.selected_frame().is_none());
        assert_eq!(tab.take_scroll_target(), None);
    }

    #[test]
    fn append_keeps_the_newest_record_when_it_alone_exceeds_the_byte_budget() {
        let mut tab = WebSocketTab::new("");
        let over_budget = FrameState {
            payload: vec![0xff; MAX_HISTORY_BYTES + 1],
            time: 2,
            ..FrameState::default()
        };
        tab.set_history([frame("←", b"old", 1, 1)]);
        tab.append_recorded(over_budget);
        assert_eq!(tab.history().len(), 1);
        assert_eq!(tab.history().next().unwrap().time, 2);
        assert_eq!(tab.history_bytes(), MAX_HISTORY_BYTES + 1);

        tab.append_recorded(frame("→", b"new", 3, 1));
        assert_eq!(tab.history().len(), 1);
        assert_eq!(tab.history().next().unwrap().time, 3);
        assert_eq!(tab.history_bytes(), 3);
    }

    #[test]
    fn history_file_round_trip_keeps_saved_order_hidden_rows_and_binary_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("history.json");
        let mut source = WebSocketTab::new("");
        source.set_history([frame("→", b"visible", 9, 3), frame("←", &[0xff, 0], 2, 7)]);
        source.set_search("visible");
        assert_eq!(source.visible_history().len(), 1);
        source.save_history(&path).unwrap();

        let mut restored = WebSocketTab::new("");
        restored.set_draft_text("unsaved edit");
        restored.load_history(&path).unwrap();
        let rows: Vec<_> = restored.history().collect();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].payload, b"visible");
        assert_eq!(rows[1].payload, [0xff, 0]);
        assert_eq!(rows[1].connection_id, 7);
        assert_eq!(restored.draft.text, "unsaved edit");

        std::fs::write(&path, br#"[{"payload":[256]}]"#).unwrap();
        assert!(restored.load_history(&path).is_err());
        assert_eq!(restored.history().len(), 2);
        assert_eq!(restored.draft.text, "unsaved edit");
    }

    #[test]
    fn round_trip_saved_frame_keeps_metadata_and_raw_payload() {
        let mut message = WebSocketMessage::new(
            42,
            "fixture.invalid",
            Direction::S2C,
            Op::Binary,
            vec![0xff, 0],
            false,
        );
        message.meta.time = UNIX_EPOCH + std::time::Duration::from_millis(1234);
        let record = FrameState::from_saved(&message, true).unwrap();
        let snapshot = serde_json::to_value([record]).unwrap();
        assert_eq!(snapshot[0]["connectionId"], 42);
        assert_eq!(snapshot[0]["manuallyGenerated"], true);
        let mut tab = WebSocketTab::new("");
        tab.set_history(serde_json::from_value::<Vec<FrameState>>(snapshot).unwrap());
        tab.set_search("ff 00");
        assert!(tab.select_visible(0));
        let restored = tab.selected_frame().unwrap();
        assert_eq!(restored.payload, [0xff, 0]);
        assert_eq!(restored.time, 1234);
        assert_eq!(restored.opcode, 2);
        assert_eq!(restored.direction, "←");
    }

    #[test]
    fn history_ordering_filtering_selection_and_draft_conversion_work() {
        let mut tab = WebSocketTab::new("wss://app.example/ws");
        tab.set_history([
            frame("→", b"ping", 1000, 1),
            frame("←", b"pong-alpha", 2000, 1),
            frame("←", b"hello-beta", 3000, 2),
        ]);
        assert_eq!(tab.history().count(), 3);

        tab.append_recorded(frame("←", b"newest", 4000, 2));
        assert_eq!(tab.selected_frame().unwrap().payload, b"newest");

        tab.search = "alpha".into();
        tab.refresh();
        assert_eq!(tab.visible, vec![1]);
        assert!(tab.selected_frame().is_none());

        let binary = frame("←", &[0xff, 0xfe], 5000, 2);
        let mut draft = Draft::from_frame(&binary);
        assert!(draft.hex);
        assert_eq!(draft.text, "FFFE");
        assert!(draft.switch_format().is_err());

        let text_frame = frame("→", b"ok", 6000, 2);
        let mut text_draft = Draft::from_frame(&text_frame);
        assert!(!text_draft.hex);
        text_draft.switch_format().unwrap();
        assert!(text_draft.hex);
        assert_eq!(text_draft.text, "6F6B");
    }
}
