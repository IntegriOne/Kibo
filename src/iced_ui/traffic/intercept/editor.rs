//! Convert Iced's line and UTF-8 byte positions at the editor boundary.
use super::{Action, Draft, FrameAction, PayloadEncoding, Queue, Target, text_editor};
use crate::message_view::{BodyCharset, CharsetMode, entity_charset, sections};
use kibo::editor_keys::{self, Command, Document, EditorKeys};
use kibo::script::api::messages::EditorCharset;
use text_editor::{Content, Cursor, Position};

/// Identifies a message while a menu or native file picker owns focus.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct InterceptEditor {
    pub(crate) target: Target,
    pub(super) revision: u64,
}

impl Target {
    pub(crate) fn input(self, event: text_editor::Action) -> Action {
        match self {
            Target::Http(id, side) => Action::Input(id, side, event),
            Target::Frame(id) => Action::Frame(id, FrameAction::Input(event)),
            Target::Local(id) => Action::LiveInput(id, event),
        }
    }

    pub(crate) fn command(self, key: Command) -> Action {
        match self {
            Target::Http(id, side) => Action::EditKey(id, side, key),
            Target::Frame(id) => Action::Frame(id, FrameAction::Key(key)),
            Target::Local(id) => Action::LiveKey(id, key),
        }
    }
}

pub(super) fn typed(event: text_editor::Action, encode: bool) -> text_editor::Action {
    use text_editor::{
        Action::Edit,
        Edit::{Insert, Paste},
    };
    match event {
        Edit(Insert(ch)) if encode && !ch.is_control() => {
            Edit(Paste(kibo::convert::url_encode_key(&ch.to_string()).into()))
        }
        other => other,
    }
}

fn caret(raw: &str, editor: &Content) -> usize {
    let Position { line, column } = editor.cursor().position;
    editor_keys::caret_at(raw, line, column)
}

fn position(raw: &str, caret: usize) -> Position {
    let (line, column) = editor_keys::line_column(raw, caret);
    Position { line, column }
}

// Iced's default Enter inserts LF. Replace only that keystroke, never
// rewrite pasted data, encoded bodies, or existing mixed line endings.
fn preserve_enter(text: &str, editor: &Content, event: text_editor::Action) -> text_editor::Action {
    use text_editor::{
        Action::Edit,
        Edit::{Enter, Paste},
    };
    if matches!(event, Edit(Enter)) {
        let cursor = editor.cursor();
        let line = cursor
            .position
            .line
            .min(cursor.selection.unwrap_or(cursor.position).line);
        let ending = editor_keys::line_ending_at(text, line);
        if ending != "\n" {
            return Edit(Paste(ending.to_owned().into()));
        }
    }
    event
}

pub(super) fn input(
    history: &mut EditorKeys,
    editor: &mut Content,
    raw: &str,
    event: text_editor::Action,
) -> Option<String> {
    let before = event.is_edit().then(|| caret(raw, editor));
    let event = preserve_enter(raw, editor, event);
    editor.perform(event);
    let before = before?;
    let text = editor.text();
    if text == raw {
        return None;
    }
    history.record_change(raw, before, &text, caret(&text, editor));
    Some(text)
}

pub(super) fn command(
    history: &mut EditorKeys,
    editor: &mut Content,
    raw: &str,
    command: Command,
) -> Option<String> {
    let mut doc = Document {
        text: raw.to_owned(),
        caret: caret(raw, editor),
    };
    if !history.apply(command, &mut doc) {
        return None;
    }
    *editor = Content::with_text(&doc.text);
    editor.move_to(Cursor {
        position: position(&doc.text, doc.caret),
        selection: None,
    });
    Some(doc.text)
}

impl Queue {
    pub(crate) fn archive_editor(&self) -> Option<InterceptEditor> {
        self.editor_key()
            .filter(|key| !matches!(key.target, Target::Local(_)))
    }

    pub(crate) fn editor_key(&self) -> Option<InterceptEditor> {
        Some(self.message_key(self.search_target()?))
    }

    pub(crate) fn tool_key(&self) -> Option<InterceptEditor> {
        Some(self.message_key(self.tool_target()?))
    }

    fn message_key(&self, target: Target) -> InterceptEditor {
        InterceptEditor {
            target,
            // A local ID identifies the held message. Delayed edits also need
            // the draft version, independent of changes to the archive.
            revision: match target {
                Target::Local(id) => self.live_edits.get(&id).map_or(0, |draft| draft.revision),
                _ => self.pending.revision(),
            },
        }
    }

    pub(crate) fn copy_content(&self, key: InterceptEditor) -> Option<(&Content, &str)> {
        if self.editor_key() != Some(key) {
            return None;
        }
        match key.target {
            Target::Http(id, side) => {
                let draft = self.edits.get(&(id, side))?;
                Some((&draft.editor, draft.text()))
            }
            Target::Frame(id) => {
                let row = self.saved.get(&id)?;
                Some((row.editor.as_ref()?, row.message.text()))
            }
            Target::Local(id) => Some((self.live_editor(id)?, self.live_edits.get(&id)?.text())),
        }
    }

    pub(crate) fn draft_text(&self, id: usize, response: bool) -> Option<&str> {
        self.edits.get(&(id, response)).map(Draft::text)
    }

    pub(crate) fn live_text(&self, id: u64) -> Option<&str> {
        self.live_edits.get(&id).map(Draft::text)
    }

    fn frame_editor(&self, key: InterceptEditor) -> bool {
        match key.target {
            Target::Frame(_) => true,
            Target::Http(..) => false,
            Target::Local(id) => self
                .live()
                .is_some_and(|item| item.id == id && item.websocket_frame().is_some()),
        }
    }

    pub(crate) fn encode_copy_typing(&self, key: InterceptEditor) -> bool {
        if self.frame_editor(key) {
            self.encode_frame
        } else {
            self.encode_http
        }
    }

    pub(crate) fn toggle_copy_typing(&mut self, key: InterceptEditor) {
        if self.frame_editor(key) {
            self.encode_frame = !self.encode_frame;
        } else {
            self.encode_http = !self.encode_http;
        }
    }

    /// The editor and its side belong to one held message or archive revision.
    pub(crate) fn http_editor_key(&self) -> Option<(InterceptEditor, bool)> {
        let key = self.editor_key()?;
        let response = match key.target {
            Target::Http(_, response) => response,
            Target::Local(id) => {
                let item = self.live().filter(|item| item.id == id)?;
                if item.websocket_frame().is_some() || !item.is_editable() {
                    return None;
                }
                item.response
            }
            Target::Frame(_) => return None,
        };
        Some((key, response))
    }

    pub(crate) fn set_http_copy(
        &mut self,
        key: InterceptEditor,
        text: String,
    ) -> Result<(), String> {
        const STALE: &str = "The selected message changed. Choose the field again.";
        if self
            .http_editor_key()
            .is_none_or(|(current, _)| current != key)
        {
            return Err(STALE.into());
        }
        let draft = match key.target {
            Target::Http(id, response) => self.edits.get_mut(&(id, response)),
            Target::Local(id) => self.live_edits.get_mut(&id),
            Target::Frame(_) => None,
        }
        .ok_or(STALE)?;
        if draft.text() == text {
            return Ok(());
        }
        let before = caret(draft.text(), &draft.editor);
        let after = kibo::editor_keys::caret_after_change(draft.text(), before, &text);
        if !draft.replace_text(text, after) {
            return Err(draft.encoding_error.take().unwrap_or_else(|| STALE.into()));
        }
        self.pending_paste = None;
        if matches!(key.target, Target::Http(..)) {
            self.pending.invalidate();
        }
        self.search.invalidate();
        Ok(())
    }

    pub(crate) fn replace_editor_selection(
        &mut self,
        key: InterceptEditor,
        cursor: Cursor,
        original: &str,
        replacement: String,
    ) -> bool {
        // Revalidate the row, message side and editing mode after focus left the editor.
        let Some((editor, _)) = self.copy_content(key) else {
            return false;
        };
        let Some(anchor) = cursor.selection else {
            return false;
        };
        let start = [cursor.position, anchor]
            .into_iter()
            .min_by_key(|p| (p.line, p.column));
        if editor.cursor() != cursor
            || crate::edit_menu::editor_selection(editor).as_deref() != Some(original)
        {
            return false;
        }
        let paste = text_editor::Action::Edit(text_editor::Edit::Paste(replacement.into()));
        let select = |editor: &mut Content| {
            editor.move_to(Cursor {
                position: editor.cursor().position,
                selection: start,
            });
        };
        let apply = |draft: &mut Draft| {
            if !draft.input(paste.clone()) {
                return false;
            }
            select(&mut draft.editor);
            true
        };
        let changed = match key.target {
            Target::Http(id, response) => self.edits.get_mut(&(id, response)).is_some_and(apply),
            Target::Local(id) => self.live_edits.get_mut(&id).is_some_and(apply),
            Target::Frame(id) => {
                let Some(row) = self.saved.get_mut(&id) else {
                    return false;
                };
                let Some(editor) = &mut row.editor else {
                    return false;
                };
                let Some(text) = input(&mut row.history, editor, row.message.text(), paste) else {
                    return false;
                };
                select(editor);
                row.set_text(text);
                true
            }
        };
        if !changed {
            return false;
        }
        // Inspector edits can replace a selection without moving the cursor.
        // A pending clipboard or file read belongs to the previous selection.
        self.pending_paste = None;
        if !matches!(key.target, Target::Local(_)) {
            self.pending.invalidate();
        }
        self.search.invalidate();
        true
    }
}

/// Text used by Iced and undo. The original byte mapping stays in Draft::raw.
pub(super) struct Decoded {
    // An explicit editor override stays fixed across header edits and undo.
    fixed: Option<PayloadEncoding>,
    fallback: bool,
    original_label: Option<String>,
    // A UTF-8 archive already contains Unicode text. Until its declaration
    // changes it needs no extra conversion, even on undo.
    original: Option<EditorCharset>,
    pub(super) charset: Option<EditorCharset>,
    // ASCII and byte-preserving views can share Draft::raw.
    text: Option<String>,
}

impl Decoded {
    fn open(raw: &str, encoding: PayloadEncoding, settings: &BodyCharset) -> Option<Self> {
        if encoding == PayloadEncoding::Base64 {
            return None;
        }
        let (headers, body) = sections(raw);
        let original_label = entity_charset(headers);
        let fixed = (settings.mode != CharsetMode::Auto).then_some(encoding);
        if fixed.is_none() && encoding == PayloadEncoding::Utf8 {
            return Some(Self {
                fixed,
                fallback: false,
                original_label,
                original: None,
                charset: None,
                text: None,
            });
        }
        let opened = settings.open(headers, body, encoding);
        let fallback = opened.is_none() && fixed.is_some() && !body.is_empty();
        let (charset, text) = match opened {
            Some((charset, display)) => {
                let text = (display != body).then(|| format!("{headers}{display}"));
                (charset, text)
            }
            None if encoding == PayloadEncoding::Utf8 => (EditorCharset::for_text("UTF-8")?, None),
            None => (EditorCharset::latin1(), None),
        };
        Some(Self {
            fixed,
            fallback,
            original_label,
            original: Some(charset.clone()),
            charset: Some(charset),
            text,
        })
    }

    fn store(
        &self,
        text: &str,
    ) -> Result<Option<(EditorCharset, String, PayloadEncoding)>, String> {
        let (headers, body) = sections(text);
        // Derive the codec from this revision, never from the previous edit.
        // Undo can return to a generic UTF-16 header or a malformed declaration.
        let label = entity_charset(headers);
        let charset = match label.as_deref() {
            _ if self.fixed.is_some() => self.original.clone(),
            Some(name)
                if self
                    .original_label
                    .as_deref()
                    .is_some_and(|old| old.eq_ignore_ascii_case(name)) =>
            {
                self.original.clone()
            }
            // A partially typed label has no codec yet.
            Some(name) => EditorCharset::for_text(name).or_else(|| self.original.clone()),
            None => self.original.as_ref().map(|_| EditorCharset::latin1()),
        };
        let Some(charset) = charset else {
            return Ok(None);
        };
        if self.fixed != Some(PayloadEncoding::Utf8) && headers.chars().any(|ch| ch > '\u{ff}') {
            return Err(
                "Edit not applied. HTTP headers contain characters outside Latin-1.".into(),
            );
        }
        let body = charset.store(body).ok_or_else(|| {
            format!(
                "Edit not applied. The body contains characters that {} cannot represent.",
                charset.label()
            )
        })?;
        if self.fixed == Some(PayloadEncoding::Utf8) {
            // Keep UTF-8 storage when possible. An edit in a different
            // charset may need the reversible one-character-per-byte form.
            let mut bytes = headers.as_bytes().to_vec();
            bytes.extend(kibo::core::bytes::bytes(&body));
            let (raw, encoding) = PayloadEncoding::decode(bytes);
            return Ok(Some((charset, raw, encoding)));
        }
        Ok(Some((
            charset,
            format!("{headers}{body}"),
            PayloadEncoding::Latin1,
        )))
    }
}

impl Draft {
    pub(super) fn new(raw: String, encoding: PayloadEncoding, settings: &BodyCharset) -> Self {
        let decoded = Decoded::open(&raw, encoding, settings);
        Self::from_parts(raw, encoding, decoded, settings.clone())
    }

    pub(super) fn websocket(text: String) -> Self {
        Self::from_parts(text, PayloadEncoding::Utf8, None, BodyCharset::default())
    }

    fn from_parts(
        raw: String,
        encoding: PayloadEncoding,
        decoded: Option<Decoded>,
        body_charset: BodyCharset,
    ) -> Self {
        let editor = Content::with_text(
            decoded
                .as_ref()
                .and_then(|d| d.text.as_deref())
                .unwrap_or(&raw),
        );
        Self {
            editor,
            raw,
            revision: 0,
            live_change: Default::default(),
            field_edit: None,
            hex: None,
            hex_history: Default::default(),
            encoding,
            body_charset,
            decoded,
            encoding_error: None,
            pretty: None,
            preview: false,
            history: EditorKeys::default(),
        }
    }

    pub(super) fn text(&self) -> &str {
        if self.hex.is_some() {
            return &self.raw;
        }
        self.decoded
            .as_ref()
            .and_then(|d| d.text.as_deref())
            .unwrap_or(&self.raw)
    }

    pub(super) fn encoding_notice(&self) -> Option<super::View<'_>> {
        if self.preview || self.hex.is_some() {
            return None;
        }
        if let Some(error) = &self.encoding_error {
            return Some(crate::widgets::label(error.as_str()).size(13).into());
        }
        let decoded = self.decoded.as_ref()?;
        decoded.fixed?;
        let name = decoded.charset.as_ref()?.label();
        let info = if decoded.fallback {
            format!("Selected charset unavailable for this body. Kept {name}.")
        } else {
            format!("Body character set · {name}")
        };
        Some(crate::widgets::label(info).size(13).into())
    }

    pub(super) fn leave_hex(&mut self) {
        let Some(hex) = self.hex.take() else {
            return;
        };
        self.hex_history = hex.history;
        if self.decoded.is_none() {
            self.decoded = Decoded::open(&self.raw, self.encoding, &self.body_charset);
        }
        self.encoding_error = None;
        if self.editor.text() != self.text() {
            self.editor = Content::with_text(self.text());
        }
    }

    // Validate first so a failed conversion never consumes an undo step.
    fn commit(&mut self, text: String, before: Option<usize>) -> bool {
        let old = self
            .decoded
            .as_ref()
            .and_then(|d| d.text.as_ref())
            .unwrap_or(&self.raw);
        if *old == text {
            return false;
        }
        let stored = match self
            .decoded
            .as_ref()
            .map(|decoded| decoded.store(&text))
            .transpose()
        {
            Ok(stored) => stored.flatten(),
            Err(error) => {
                self.encoding_error = Some(error);
                return false;
            }
        };
        if let Some(before) = before {
            self.history
                .record_change(old, before, &text, caret(&text, &self.editor));
        }
        if let (Some(decoded), Some((charset, raw, encoding))) = (&mut self.decoded, stored) {
            decoded.charset = Some(charset);
            decoded.text = (raw != text).then_some(text);
            self.encoding = encoding;
            self.raw = raw;
        } else {
            if let Some(decoded) = &mut self.decoded {
                decoded.charset = None;
                decoded.text = None;
                self.encoding = PayloadEncoding::Utf8;
            }
            self.raw = text;
        }
        // Typing, paste, selection replacements and undo/redo all commit here.
        self.revision = self.revision.wrapping_add(1);
        self.live_change.take();
        self.field_edit = None;
        self.hex_history.invalidate_bytes();
        self.encoding_error = None;
        true
    }

    fn replace_text(&mut self, text: String, after: usize) -> bool {
        let before = caret(self.text(), &self.editor);
        let old = std::mem::replace(&mut self.editor, Content::with_text(&text));
        self.editor.move_to(Cursor {
            position: position(&text, after),
            selection: None,
        });
        if !self.commit(text, Some(before)) {
            self.editor = old;
            return false;
        }
        true
    }

    pub(super) fn input(&mut self, event: text_editor::Action) -> bool {
        if !event.is_edit() {
            self.editor.perform(event);
            return false;
        }
        let cursor = self.editor.cursor();
        let before = caret(self.text(), &self.editor);
        let event = preserve_enter(self.text(), &self.editor, event);
        self.editor.perform(event);
        let changed = self.commit(self.editor.text(), Some(before));
        if !changed && self.encoding_error.is_some() {
            self.editor = Content::with_text(self.text());
            self.editor.move_to(cursor);
        }
        changed
    }

    pub(super) fn command(&mut self, key: Command) -> bool {
        let old = self
            .decoded
            .as_ref()
            .and_then(|d| d.text.as_ref())
            .unwrap_or(&self.raw);
        if key == Command::DeleteLine {
            let next = kibo::editor_keys::delete_line(old, caret(old, &self.editor));
            return self.replace_text(next.text, next.caret);
        }
        let cursor = self.editor.cursor();
        let Some(text) = command(&mut self.history, &mut self.editor, old, key) else {
            return false;
        };
        if self.commit(text, None) {
            return true;
        }
        // A rejected revision must not leave the widget ahead of the stored
        // bytes, or consume the corresponding undo/redo step.
        let reverse = if key == Command::Undo {
            Command::Redo
        } else {
            Command::Undo
        };
        let mut rejected = Document {
            text: self.editor.text(),
            caret: 0,
        };
        self.history.apply(reverse, &mut rejected);
        self.editor = Content::with_text(self.text());
        self.editor.move_to(cursor);
        false
    }
}
