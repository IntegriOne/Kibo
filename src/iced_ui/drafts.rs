//! Local Repeater drafts. A saved response always comes from the explicit
//! source exchange, never a lookup by URL or a live request.
use super::{App, Message as M, Tab, View, message_view::Layout, traffic, widgets::*};
use iced::{
    Center, Fill,
    widget::{column, *},
};

mod appearance;
mod decode;
mod editor;
pub(crate) mod runtime;
mod strip;
#[cfg(test)]
mod tests;
mod view;
pub(crate) mod websocket;
use crate::Popup;
use iced::Task;
use kibo::core::{DraftGroup, DraftInfo as Info, bytes::PayloadEncoding};
use std::{
    future::Future,
    path::{Path, PathBuf},
};
pub(crate) use strip::{Command, Dialog};

struct Revision {
    text: String,
    encoding: PayloadEncoding,
    cursor: text_editor::Cursor,
    prefix: usize,
    target: Option<String>,
    socket_display: Option<kibo::websocket::DraftDisplay>,
}

type History = Vec<Revision>;
const UNDO_BYTES: usize = 128 * 1024;
const UNDO_CLEARED_MSG: &str =
    "Draft exceeds 128 KiB undo limit; previous undo history was cleared. Draft preserved.";
const UNDO_UNAVAILABLE_MSG: &str =
    "Draft exceeds 128 KiB undo limit; undo is unavailable for this tab. Draft preserved.";

// Only the active tab owns a rendered editor. Keep selections and undo state
// alongside inactive drafts without duplicating their saved request text.
pub(crate) struct Inactive {
    cursor: Option<text_editor::Cursor>,
    pane: crate::message_view::Pane,
    original: bool,
    hex: editor::Hex,
    undo: History,
    redo: History,
    undo_notice: Option<&'static str>,
}

#[derive(Default)]
pub struct Tabs {
    pending_paste: Option<iced::widget::Id>,
    pub(crate) inactive: Vec<Option<Box<Inactive>>>,
    strip: strip::State,
    pub(crate) pointer: iced::Point,
    closed: Vec<(String, Info)>,
    pub original: bool,
    pub(super) decoded: String,
    pub(super) pane: crate::message_view::Pane,
    search_starts: Vec<usize>,
    syntax: crate::message_view::Syntax,
    prefix: usize,
    hex: editor::Hex,
    undo: History,
    redo: History,
    undo_notice: Option<&'static str>,
    pub(crate) runtime: runtime::RepeaterRuntime,
}

impl Tabs {
    pub(crate) fn configure(
        &mut self,
        p: &crate::settings::Preferences,
        old: Option<&crate::settings::Preferences>,
    ) {
        self.pane.configure(0, p, old);
        for tab in self.inactive.iter_mut().flatten() {
            tab.pane.configure(0, p, old);
            if old.is_none_or(|o| o.pretty != p.pretty) {
                tab.cursor = None;
                tab.hex = Default::default();
            }
        }
    }
}

#[derive(Clone, Debug)]
pub enum Event {
    Strip(Command),
    Send,
    Cancel,
    PumpRuntime,
    HistoryStep(bool),
    HistoryJump(usize),
    ExportHistory,
    HistoryExportFinished(Option<Result<PathBuf, String>>),
    SetGroupSendMode(usize, kibo::repeater::settings::SendMode),
    SendGroupNow(usize, kibo::repeater::settings::SendMode),
    SendAll { parallel: bool },
    SetHttpMode(kibo::core::http_mode::HttpMode),
    TabOverride(runtime::OverrideChange),
    Ws(websocket::WsAction),
    Find(String),
    Byte(usize),
    HexInput(String),
    ApplyByte,
    Next(bool),
    Undo(bool),
    SmartDecode,
    DecodeOrDeleteLine,
    PreviewDecode(bool),
    CopyDecoded,
    Clipboard { cut: bool },
    Duplicate,
    Rename(String),
    Close,
    Reopen,
    Original(bool),
    RestoreRecorded,
    ExportFinished(ExportResult),
    Move(bool),
}

#[derive(Clone, Debug)]
pub struct ExportResult {
    name: &'static str,
    result: Option<Result<PathBuf, String>>,
}

impl App {
    pub(super) fn start_draft_paste(&mut self) -> iced::widget::Id {
        let id = iced::widget::Id::unique();
        self.drafts.pending_paste = Some(id.clone());
        id
    }

    pub(super) fn take_draft_paste(&mut self, id: &iced::widget::Id) -> bool {
        self.drafts
            .pending_paste
            .take_if(|pending| pending == id)
            .is_some()
    }

    pub(super) fn begin_address_paste(&mut self) -> Task<M> {
        let id = self.start_draft_paste();
        iced::clipboard::read().map(move |value| {
            M::EditMenu(crate::edit_menu::Command::AddressPasted(id.clone(), value))
        })
    }

    pub(super) fn cancel_draft_paste(&mut self) {
        self.drafts.pending_paste = None;
    }

    pub(super) fn finish_address_paste(&mut self, id: iced::widget::Id, value: Option<String>) {
        if !self.take_draft_paste(&id) {
            return;
        }
        if self.tab != Tab::Repeater
            || self.drafts.original
            || self.draft_hidden()
            || self.socket_tab()
            || self.popup.is_some()
        {
            return;
        }
        let Some((text, target)) = value
            .as_deref()
            .and_then(kibo::repeater::request_from_address)
        else {
            self.status = "The clipboard does not hold an HTTP host or URL.".into();
            return;
        };
        if self.project.drafts.is_empty() {
            self.insert_draft(
                text,
                Info {
                    target_origin: Some(target),
                    ..Default::default()
                },
            );
            return;
        }
        if self.project.drafts[self.draft].len() > UNDO_BYTES {
            self.status = "Draft too large to replace with undo. Draft unchanged.".into();
            return;
        }
        self.project.ensure_draft_numbers();
        self.store_draft_state(text, Some(target), self.editors[0].cursor());
        self.load_draft_view();
    }

    pub(super) fn change_draft_request(
        &mut self,
        change: kibo::core::body_encoding::RequestChange,
    ) {
        let Some(raw) = self.project.drafts.get(self.draft) else {
            return;
        };
        match change.apply(raw) {
            Ok(next) if raw.len().max(next.len()) <= UNDO_BYTES => {
                self.store_draft_text(next, self.editors[0].cursor());
                self.load_draft_view();
            }
            Ok(_) => self.status = "Draft too large to replace with undo. Draft unchanged.".into(),
            Err(reason) => self.status = reason.into(),
        }
    }

    pub(super) fn draft_source(&self) -> Option<usize> {
        self.project
            .draft_info
            .get(self.draft)?
            .source
            .filter(|&i| i < self.project.entries.len())
    }

    pub(super) fn request_encoding(&self, index: usize) -> PayloadEncoding {
        match self.project.draft_info.get(index) {
            Some(info) if !info.websocket && info.request_encoding == PayloadEncoding::Latin1 => {
                PayloadEncoding::Latin1
            }
            _ => PayloadEncoding::Utf8,
        }
    }

    fn matches_recorded(&self, entry: &kibo::Entry) -> bool {
        self.matches_request(&entry.request, entry.http_encoding[0])
    }

    fn matches_request(&self, request: &str, stored: PayloadEncoding) -> bool {
        let draft = &self.project.drafts[self.draft];
        let encoding = self.request_encoding(self.draft);
        if encoding == stored
            || (draft.is_ascii() && request.is_ascii() && stored == PayloadEncoding::Latin1)
        {
            draft == request
        } else {
            encoding.bytes(draft) == stored.bytes(request)
        }
    }

    // The response pane follows the selected history snapshot, even when
    // the draft came straight from Intercept and has no saved source row.
    pub(super) fn editor_item_encodings(
        &self,
        menu: crate::edit_menu::Menu,
    ) -> [PayloadEncoding; 2] {
        let mut encodings = self
            .active_http_snapshot()
            .map(|snap| [snap.request_encoding, snap.response_encoding])
            .or_else(|| {
                self.draft_source()
                    .map(|i| self.project.entries[i].http_encoding)
            })
            .unwrap_or_default();
        if menu == crate::edit_menu::Menu::Draft {
            encodings[0] = self.request_encoding(self.draft);
        }
        encodings
    }

    pub(super) fn editor_item_parts(&self, menu: crate::edit_menu::Menu) -> Option<(&str, &str)> {
        use crate::edit_menu::Menu;
        if self.tab != Tab::Repeater || self.socket_tab() || self.draft_hidden() {
            return None;
        }
        let recorded = self
            .draft_source()
            .and_then(|i| self.project.entries.get(i));
        match menu {
            Menu::Draft if !self.drafts.original => {
                let request = self.project.drafts.get(self.draft)?.as_str();
                let target = self
                    .project
                    .draft_info
                    .get(self.draft)
                    .and_then(|info| info.target_origin.as_deref());
                let response = if let Some(snap) = self.active_http_snapshot() {
                    if self.matches_request(&snap.request, snap.request_encoding)
                        && target.is_none_or(|origin| origin == snap.service_url)
                    {
                        snap.response.as_str()
                    } else {
                        ""
                    }
                } else {
                    recorded
                        .filter(|entry| {
                            self.matches_recorded(entry)
                                && target.is_none_or(|target| target == entry.origin())
                        })
                        .map_or("", |entry| entry.response.as_str())
                };
                (!request.is_empty()).then_some((request, response))
            }
            Menu::Saved(response) => {
                if response && let Some(snap) = self.active_http_snapshot() {
                    return (!snap.response.is_empty()).then_some((&snap.request, &snap.response));
                }
                let entry = recorded?;
                let (request, reply) = (entry.request.as_str(), entry.response.as_str());
                let shown = if response { reply } else { request };
                (!shown.is_empty()).then_some((request, reply))
            }
            _ => None,
        }
    }

    pub(super) fn export_editor_item_with(
        &self,
        menu: crate::edit_menu::Menu,
        pick: impl Future<Output = Option<PathBuf>> + Send + 'static,
    ) -> Task<M> {
        let Some(parts) = self.editor_item_parts(menu) else {
            return Task::none();
        };
        Self::write_item_with(parts, self.editor_item_encodings(menu), "item", pick)
    }

    pub(super) async fn pick_editor_item(file_name: &'static str) -> Option<PathBuf> {
        crate::outputs::EXPORTS
            .async_dialog()
            .set_title("Save item to a new file")
            .set_file_name(file_name)
            .save_file()
            .await
            .map(|file| file.path().to_owned())
    }

    fn write_item_with(
        (request, response): (&str, &str),
        [request_encoding, response_encoding]: [PayloadEncoding; 2],
        name: &'static str,
        pick: impl Future<Output = Option<PathBuf>> + Send + 'static,
    ) -> Task<M> {
        let (request, response) = (request.to_owned(), response.to_owned());
        Self::write_editor_export_with(name, pick, move |path| {
            kibo::repeater::export_recorded_bytes(
                path,
                &request_encoding.bytes(&request),
                &response_encoding.bytes(&response),
            )
        })
    }

    pub(super) fn write_editor_export_with(
        name: &'static str,
        pick: impl Future<Output = Option<PathBuf>> + Send + 'static,
        write: impl FnOnce(&Path) -> kibo::Result<()> + Send + 'static,
    ) -> Task<M> {
        Task::perform(
            async move {
                let path = pick.await?;
                let written = kibo::core::resource_pool::spawn_blocking_managed(
                    kibo::core::resource_pool::ThreadClass::Io,
                    "ui-drafts-write",
                    move || {
                    write(&path).map(|()| path).map_err(|e| e.to_string())
                })
                .await;
                Some(written.map_err(|e| e.to_string()).and_then(|result| result))
            },
            move |result| M::DraftAction(Event::ExportFinished(ExportResult { name, result })),
        )
    }

    pub(super) fn export_saved_finished(&mut self, ExportResult { name, result }: ExportResult) {
        match result {
            Some(Ok(path)) => self.status = format!("Saved {name} to {}", path.display()),
            Some(Err(error)) => self.status = format!("Could not save {name}: {error}"),
            None => {}
        }
    }

    pub(super) fn open_draft(&mut self, index: usize) {
        if index >= self.project.drafts.len() {
            return;
        }
        self.reveal_tab(index);
        if index == self.draft {
            self.popup = None;
            return;
        }
        let t = &mut self.drafts;
        t.inactive
            .resize_with(self.project.drafts.len(), Default::default);
        if let Some(slot) = t.inactive.get_mut(self.draft) {
            *slot = Some(Box::new(Inactive {
            cursor: Some(self.editors[0].cursor()),
            pane: std::mem::take(&mut t.pane),
            original: t.original,
            hex: std::mem::take(&mut t.hex),
            undo: std::mem::take(&mut t.undo),
            redo: std::mem::take(&mut t.redo),
            undo_notice: t.undo_notice.take(),
        }));
        }
        self.load_draft(index);
    }

    fn sync_undo_status(&mut self) {
        if let Some(msg) = self.drafts.undo_notice {
            self.status = msg.into();
        } else if self.status == UNDO_CLEARED_MSG || self.status == UNDO_UNAVAILABLE_MSG {
            self.status.clear();
        }
    }

    pub(crate) fn load_draft(&mut self, index: usize) {
        if index < self.project.drafts.len() {
            self.draft = index;
            self.traffic.active_response = false;
            if let Some(saved) = self.drafts.inactive.get_mut(index).and_then(Option::take) {
                let active = saved.pane.matches.active;
                self.drafts.pane = saved.pane;
                self.drafts.undo = saved.undo;
                self.drafts.redo = saved.redo;
                self.drafts.undo_notice = saved.undo_notice;
                self.drafts.original = saved.original && self.draft_source().is_some();
                self.load_draft_view();
                self.drafts.hex = saved.hex;
                let hits = &mut self.drafts.pane.matches;
                hits.active = active.filter(|&i| i < hits.ranges.len());
                if let Some(cursor) = saved.cursor {
                    self.editors[0].move_to(cursor);
                }
            } else {
                self.reset_draft_editor();
                self.load_draft_view();
            }
            self.sync_undo_status();
            if matches!(self.traffic.layout, Layout::Single(true)) {
                self.traffic.layout = Layout::Single(false);
            }
            self.popup = None;
        }
    }

    pub(super) fn ensure_repeater_start_tab(&mut self) {
        if self.tab == Tab::Repeater && self.project.drafts.is_empty() && !self.showing_tool_intro()
        {
            self.project.push_draft(String::new(), Info::default());
            self.load_draft(0);
        }
    }

    pub(super) fn create_draft(&mut self, text: String, source: Option<usize>) {
        self.insert_draft(
            text,
            Info {
                source,
                ..Default::default()
            },
        );
    }

    fn reusable_blank_draft(&self) -> Option<usize> {
        let mut visible = self.visible_draft_indices();
        let i = visible.next().filter(|_| visible.next().is_none())?;
        let unused = self.project.drafts.get(i).is_some_and(String::is_empty)
            && self.project.draft_info.get(i).is_none_or(|info| {
                !info.websocket
                    && info.source.is_none()
                    && info.group.is_none()
                    && info.target_origin.is_none()
                    && info.name.trim().is_empty()
                    && info.http_mode == Default::default()
                    && info.overrides.is_empty()
                    && !info.override_sni
                    && !info.encode_typing
            })
            && self
                .drafts
                .runtime
                .http
                .get(&self.tab_id_at(i))
                .is_none_or(|rt| rt.history.is_empty() && !rt.sending)
            && if i == self.draft {
                self.drafts.undo.is_empty() && self.drafts.redo.is_empty()
            } else {
                self.drafts
                    .inactive
                    .get(i)
                    .and_then(Option::as_ref)
                    .is_none_or(|tab| tab.undo.is_empty() && tab.redo.is_empty())
            };
        unused.then_some(i)
    }

    pub(super) fn receive_http_draft(
        &mut self,
        text: String,
        request_encoding: PayloadEncoding,
        source: Option<usize>,
        target_origin: Option<String>,
    ) {
        let Some(i) = self.reusable_blank_draft() else {
            self.insert_draft(
                text,
                Info {
                    source,
                    target_origin,
                    request_encoding,
                    ..Default::default()
                },
            );
            return;
        };
        self.open_draft(i);
        self.project.ensure_draft_numbers();
        self.project.draft_info[i].source = source;
        self.project.draft_info[i].request_encoding = request_encoding;
        self.project.draft_info[i].target_origin = target_origin;
        self.project.drafts[i] = text;
        self.load_draft(i);
        self.mark_dirty();
        self.go(Tab::Repeater, 0);
    }

    fn reopen_closed_draft(&mut self, text: String, info: Info) {
        let Some(i) = self.reusable_blank_draft() else {
            self.insert_draft(text, info);
            return;
        };
        self.open_draft(i);
        self.project.draft_info[i] = info;
        self.project.ensure_draft_numbers();
        self.project.drafts[i] = text;
        if let Some(slot) = self.drafts.inactive.get_mut(i) {
            *slot = None;
        }
        self.load_draft(i);
        self.mark_dirty();
        self.go(Tab::Repeater, 0);
    }

    pub(crate) fn create_socket_draft(&mut self, text: String) {
        self.insert_socket_draft(text, None, None);
    }

    pub(super) fn create_recorded_socket_draft(&mut self, key: kibo::websocket::FrameIndex) {
        if let Some(message) = self.project.saved_message(key) {
            let conn_id = message.frame.connection_id;
            self.open_socket_copy(message, conn_id);
        }
    }

    fn open_socket_copy(&mut self, message: kibo::websocket::SavedMessage, conn_id: Option<u64>) {
        use kibo::websocket::Direction;
        let frame = kibo::repeater::web_socket_tab::FrameState {
            direction: match Direction::from_capture(&message.frame.direction) {
                Direction::Outgoing => "→",
                Direction::Incoming => "←",
                Direction::Other => "—",
            }
            .to_owned(),
            opcode: i32::from(message.frame.opcode),
            time: message
                .frame
                .time
                .map_or(0, |secs| (secs * 1000.0).round() as i64),
            payload: message.payload().into_owned(),
            manually_generated: false,
            connection_id: conn_id.unwrap_or(0).min(i32::MAX as u64) as i32,
        };
        let (text, mut info) = message.into_draft();
        info.socket_connection_id = conn_id;
        self.insert_draft(text, info);
        self.seed_ws_runtime_for_tab(self.draft, Some(frame));
    }

    pub(crate) fn save_socket_copy(&mut self, message: kibo::websocket::SavedMessage, open: bool) {
        if open {
            self.open_socket_copy(message, None);
        } else {
            let (text, info) = message.into_draft();
            self.project.push_draft(text, info);
            if self.project.drafts.len() == 1 {
                self.load_draft(0);
            }
            self.mark_dirty();
        }
    }

    fn insert_socket_draft(
        &mut self,
        text: String,
        socket_url: Option<String>,
        recorded_frame: Option<kibo::websocket::RecordedFrame>,
    ) {
        self.insert_draft(
            text,
            Info {
                websocket: true,
                socket_url,
                recorded_frame,
                ..Default::default()
            },
        );
    }

    fn insert_draft(&mut self, text: String, info: Info) {
        self.project.push_draft(text, info);
        if self.project.drafts.len() == 1 {
            self.load_draft(0);
        } else {
            self.open_draft(self.project.drafts.len() - 1);
        }
        self.mark_dirty();
        self.go(Tab::Repeater, 0);
    }

    fn reset_draft_editor(&mut self) {
        self.drafts.pending_paste = None;
        self.traffic.active_response = false;
        self.drafts.undo.clear();
        self.drafts.redo.clear();
        self.drafts.undo_notice = None;
        self.drafts.original = false;
        self.drafts.pane = Default::default();
        self.drafts
            .pane
            .configure(0, &self.settings.store.current, None);
        self.drafts.prefix = 0;
        self.drafts.syntax = Default::default();
        self.drafts.search_starts.clear();
        self.drafts.hex = Default::default();
        self.drafts.pane.options.mode = if self.settings.store.current.pretty
            && self
                .project
                .drafts
                .get(self.draft)
                .is_some_and(|s| !s.is_empty())
        {
            crate::message_view::Mode::Pretty
        } else {
            crate::message_view::Mode::Raw
        };
    }

    pub(super) fn edit_draft(&mut self, action: text_editor::Action) {
        self.traffic.active_response = false;
        let cursor = self.editors[0].cursor();
        let action = match action {
            text_editor::Action::Edit(text_editor::Edit::Insert(ch))
                if !ch.is_control() && self.encode_typing() =>
            {
                let value = kibo::convert::url_encode_key(&ch.to_string());
                text_editor::Action::Edit(text_editor::Edit::Paste(value.into()))
            }
            other => other,
        };
        let changed = action.is_edit();
        self.editors[0].perform(action);
        if changed {
            self.commit_draft_edit(cursor);
        }
    }

    fn delete_draft_line(&mut self) {
        use text_editor::{Action, Cursor, Edit, Position};
        if self.tab != Tab::Repeater || self.drafts.original || self.draft_hidden() {
            return;
        }
        if self.popup == Some(Popup::Editor(crate::edit_menu::Menu::Draft)) {
            self.popup = None;
        } else if self.popup.is_some() {
            return;
        }
        let editor = &mut self.editors[0];
        let cursor = editor.cursor();
        let Position { line, column } = cursor.position;
        let Some(current) = editor.line(line) else {
            return;
        };
        let col = current.text[..current.text.floor_char_boundary(column)]
            .chars()
            .count();
        let end = if line + 1 < editor.line_count() {
            Position {
                line: line + 1,
                column: 0,
            }
        } else {
            Position {
                line,
                column: current.text.len(),
            }
        };
        if end.line == line && end.column == 0 {
            return;
        }
        editor.move_to(Cursor {
            position: end,
            selection: Some(Position { line, column: 0 }),
        });
        editor.perform(Action::Edit(Edit::Delete));
        if let Some(next) = editor.line(line) {
            let column = next
                .text
                .char_indices()
                .nth(col)
                .map_or(next.text.len(), |(i, _)| i);
            editor.move_to(Cursor {
                position: Position { line, column },
                selection: None,
            });
        }
        self.commit_draft_edit(cursor);
    }

    fn commit_draft_edit(&mut self, cursor: text_editor::Cursor) {
        if self.project.drafts.is_empty() {
            self.project.push_draft(String::new(), Info::default());
        }
        let next = self.draft_text();
        self.store_draft_text(next, cursor);
    }

    pub(crate) fn store_draft_text(&mut self, next: String, cursor: text_editor::Cursor) {
        if next == self.project.drafts[self.draft] {
            return;
        }
        self.project.ensure_draft_numbers();
        let target = self.project.draft_info[self.draft].target_origin.clone();
        self.store_draft_state(next, target, cursor);
    }

    fn store_draft_state(
        &mut self,
        next: String,
        target: Option<String>,
        cursor: text_editor::Cursor,
    ) {
        let display = self.project.draft_info[self.draft].socket_display;
        let mut encoding = self.request_encoding(self.draft);
        if encoding == PayloadEncoding::Latin1 && next.chars().any(|ch| ch > '\u{ff}') {
            encoding = PayloadEncoding::Utf8;
        }
        self.store_revision(next, target, cursor, display, encoding);
    }

    fn store_revision(
        &mut self,
        next: String,
        target: Option<String>,
        cursor: text_editor::Cursor,
        display: Option<kibo::websocket::DraftDisplay>,
        encoding: PayloadEncoding,
    ) {
        let current = &mut self.project.drafts[self.draft];
        let info = &mut self.project.draft_info[self.draft];
        if next == *current
            && target == info.target_origin
            && display == info.socket_display
            && encoding == info.request_encoding
        {
            return;
        }
        self.drafts.pending_paste = None;
        let (headers, body) = crate::message_view::sections(&next);
        self.drafts.syntax =
            crate::message_view::Syntax::new(headers, body, self.drafts.pane.options.body_only);
        let old = std::mem::replace(current, next);
        let old_encoding = std::mem::replace(&mut info.request_encoding, encoding);
        let old_target = std::mem::replace(&mut info.target_origin, target);
        let old_display = std::mem::replace(&mut info.socket_display, display);
        // Bound snapshots without cloning the previous draft on every keystroke.
        self.drafts.redo.clear();
        if old.len().max(current.len()) <= UNDO_BYTES {
            if self.drafts.undo.len() == 32 {
                self.drafts.undo.remove(0);
            }
            self.drafts.undo.push(Revision {
                text: old,
                encoding: old_encoding,
                cursor,
                prefix: self.drafts.prefix,
                target: old_target,
                socket_display: old_display,
            });
            self.drafts.undo_notice = None;
            self.sync_undo_status();
        } else {
            let had_history = !self.drafts.undo.is_empty();
            self.drafts.undo.clear();
            self.drafts.undo_notice = Some(if had_history {
                UNDO_CLEARED_MSG
            } else {
                UNDO_UNAVAILABLE_MSG
            });
            self.sync_undo_status();
        }
        self.mark_dirty();
        self.find_draft(None);
        self.sync_inspector_fields(self.draft_source());
    }

    pub(super) fn draft_event(&mut self, event: Event) -> Task<M> {
        use self::Event::*;
        let count = self.project.drafts.len();
        self.project.ensure_draft_numbers();
        self.drafts.inactive.resize_with(count, Default::default);
        let index = self.draft;
        match event {
            Strip(command) => return self.strip_event(command),
            Send => return self.repeater_send_active(),
            Cancel => {
                self.repeater_cancel_active();
                return Task::none();
            }
            PumpRuntime => return self.pump_repeater_runtime(),
            HistoryStep(forward) => return self.repeater_history_step(forward),
            HistoryJump(pos) => return self.repeater_history_jump(pos),
            ExportHistory => {
                self.popup = None;
                return self.export_repeater_history();
            }
            HistoryExportFinished(res) => self.history_export_finished(res),
            SetGroupSendMode(i, mode) => self.set_group_send_mode(i, mode),
            SendGroupNow(i, mode) => {
                self.popup = None;
                if let Some(group) = self.group(i).cloned() {
                    let members: Vec<usize> = (0..self.project.drafts.len())
                        .filter(|&k| self.group(k) == Some(&group) && !self.socket_tab_at(k))
                        .collect();
                    return self.repeater_send_group(members, mode);
                }
            }
            SendAll { parallel } => {
                self.popup = None;
                return self.repeater_send_all(parallel);
            }
            SetHttpMode(mode) => self.set_tab_http_mode(mode),
            TabOverride(change) => {
                if let runtime::OverrideChange::StreamTimeout(ref raw) = change {
                    self.drafts.strip.tab_stream_draft = raw.clone();
                }
                self.apply_tab_override(change);
            }
            Ws(action) => return self.ws_action(action),
            Reopen => {
                self.popup = None;
                if let Some((text, info)) = self.drafts.closed.pop() {
                    self.reopen_closed_draft(text, info);
                }
            }
            Find(q) => {
                self.drafts.pane.query = q;
                self.find_draft(None);
            }
            Next(forward) => {
                self.find_draft(Some(forward));
                if self.tab == Tab::Repeater
                    && !self.drafts.original
                    && !self.draft_hidden()
                    && (self.socket_tab()
                        || self.drafts.pane.options.mode != crate::message_view::Mode::Hex)
                    && self.drafts.pane.matches.active.is_some()
                {
                    return operation::focus("draft-editor");
                }
            }
            ExportFinished(result) => self.export_saved_finished(result),
            Clipboard { cut } => return self.draft_clipboard(cut),
            _ if index >= count => {}
            Byte(i) => return self.select_byte(i),
            HexInput(value) => self.drafts.hex.input(value),
            ApplyByte => self.apply_byte(),
            SmartDecode | DecodeOrDeleteLine => {
                self.decode_draft_selection(matches!(event, DecodeOrDeleteLine));
                if self.tab == Tab::Repeater
                    && !self.drafts.original
                    && !self.draft_hidden()
                    && !self.socket_tab()
                {
                    return operation::focus("draft-editor");
                }
            }
            PreviewDecode(response) => self.preview_decoded_selection(response),
            CopyDecoded => {
                if self.popup == Some(Popup::Decoded) {
                    self.popup = None;
                    return iced::clipboard::write(std::mem::take(&mut self.drafts.decoded));
                }
            }
            Undo(redo) => {
                let (from, to) = if redo {
                    (&mut self.drafts.redo, &mut self.drafts.undo)
                } else {
                    (&mut self.drafts.undo, &mut self.drafts.redo)
                };
                if let Some(previous) = from.pop() {
                    let info = &mut self.project.draft_info[index];
                    to.push(Revision {
                        text: std::mem::replace(&mut self.project.drafts[index], previous.text),
                        encoding: std::mem::replace(&mut info.request_encoding, previous.encoding),
                        cursor: self.editors[0].cursor(),
                        prefix: self.drafts.prefix,
                        target: std::mem::replace(&mut info.target_origin, previous.target),
                        socket_display: std::mem::replace(
                            &mut info.socket_display,
                            previous.socket_display,
                        ),
                    });
                    self.load_draft_view();
                    self.restore_history_cursor(previous.cursor, previous.prefix);
                    self.mark_dirty();
                    self.find_draft(None);
                }
            }
            Rename(name) => {
                if self.project.draft_info[index].name != name {
                    self.mark_dirty();
                }
                self.project.draft_info[index].name = name;
            }
            Duplicate => {
                let original = &self.project.draft_info[index];
                if original.websocket {
                    self.insert_socket_draft(String::new(), original.socket_url.clone(), None);
                } else {
                    let target_origin = original.target_origin.clone().or_else(|| {
                        self.draft_source()
                            .map(|i| self.project.entries[i].origin())
                    });
                    self.insert_draft(
                        self.project.drafts[index].clone(),
                        Info {
                            target_origin,
                            request_encoding: original.request_encoding,
                            ..Default::default()
                        },
                    );
                }
            }
            Original(show) => {
                self.drafts.pending_paste = None;
                self.drafts.original = show && self.draft_source().is_some();
                if matches!(self.traffic.layout, Layout::Single(true)) {
                    self.traffic.layout = Layout::Single(false);
                }
            }
            RestoreRecorded => {
                if self.tab != Tab::Repeater || !self.drafts.original || self.socket_tab() {
                    return Task::none();
                }
                let Some(source) = self.draft_source() else {
                    return Task::none();
                };
                let entry = &self.project.entries[source];
                let current = &self.project.drafts[index];
                if self.matches_recorded(entry) {
                    return Task::none();
                }
                let (original, encoding) = entry.http_encoding[0].editor_copy(&entry.request);
                if current.len().max(original.len()) > UNDO_BYTES {
                    self.status = "Request too large (over 128 KiB undo limit) to restore with undo. Draft unchanged.".into();
                    return Task::none();
                }
                self.drafts.original = false;
                self.store_revision(original, None, self.editors[0].cursor(), None, encoding);
                self.load_draft_view();
            }
            Move(right) => {
                let dest = if right {
                    index + 1
                } else {
                    index.saturating_sub(1)
                };
                if dest < count && dest != index {
                    if self.group(dest).is_some_and(|g| g.collapsed)
                        && self.group(dest) != self.group(index)
                    {
                        // Step over an entire folded group as one block without absorbing or unfolding it.
                        let target_group = self.group(dest).cloned();
                        let mut to = dest;
                        if right {
                            while to + 1 < count && self.group(to + 1) == target_group.as_ref() {
                                to += 1;
                            }
                        } else {
                            while to > 0 && self.group(to - 1) == target_group.as_ref() {
                                to -= 1;
                            }
                        }
                        self.drafts
                            .inactive
                            .resize_with(self.project.drafts.len(), Default::default);
                        let text = self.project.drafts.remove(index);
                        let info = self.project.draft_info.remove(index);
                        let saved = self.drafts.inactive.remove(index);
                        self.project.drafts.insert(to, text);
                        self.project.draft_info.insert(to, info);
                        self.drafts.inactive.insert(to, saved);
                        self.draft = to;
                        self.mark_dirty();
                    } else {
                        if self.project.draft_info[index].group
                            != self.project.draft_info[dest].group
                        {
                            self.project.draft_info[index].group =
                                self.project.draft_info[dest].group.clone();
                        }
                        self.drafts
                            .inactive
                            .resize_with(self.project.drafts.len(), Default::default);
                        self.project.drafts.swap(index, dest);
                        self.project.draft_info.swap(index, dest);
                        self.drafts.inactive.swap(index, dest);
                        self.draft = dest;
                        self.reveal_tab(dest);
                        self.mark_dirty();
                    }
                }
            }
            Close => {
                let _ = self.request_close_drafts(strip::Close::Current, index);
            }
        }
        Task::none()
    }

    pub(super) fn repeater(&self) -> View<'_> {
        let count = self.project.drafts.len();
        let tabs = self.tab_strip();
        if let Some(group) = self.group(self.draft).filter(|g| g.collapsed) {
            let note = container(label(format!(
                "Group \"{}\" is folded away. Click its block in the tab strip to unfold it.",
                group.name
            )))
            .padding(20)
            .center(Fill);
            return if self.drafts.strip.bottom {
                column![note, hline(), tabs].into()
            } else {
                column![tabs, hline(), note].into()
            };
        }

        if self.socket_tab() {
            let body = self.with_inspector(self.socket_editor());
            let strip = paper(tabs, BG).width(Fill);
            return if self.drafts.strip.bottom {
                column![body, hline(), strip]
            } else {
                column![strip, hline(), body]
            }
            .width(Fill)
            .height(Fill)
            .into();
        }

        let rt = self.active_http_runtime();
        let sending = rt.is_some_and(|r| r.sending);
        let group_send_mode = self.group(self.draft).map(|g| g.send_mode);
        let send_label = group_send_mode.map_or("Send", |m| m.button_label());

        let mut controls = row![].align_y(Center).spacing(6);
        if count > 0 {
            controls = controls.push(if sending {
                btn(send_label, M::Ignore)
            } else {
                primary(send_label, M::DraftAction(Event::Send))
            });
            if group_send_mode.is_some() {
                controls = controls.push(btn("▾", strip::send(Command::Show(Dialog::SendMenu))));
            }
            controls = controls.push(if sending {
                btn("Cancel", M::DraftAction(Event::Cancel))
            } else {
                btn("Cancel", M::Ignore)
            });

            let has_overrides = self
                .project
                .draft_info
                .get(self.draft)
                .is_some_and(|i| !i.overrides.is_empty());
            controls = controls.push(btn(
                if has_overrides { "⚙*" } else { "⚙" },
                strip::send(Command::Show(Dialog::TabSettings)),
            ));

            // History for the active tab.
            let hist_len = rt.map_or(0, |r| r.history.len());
            let hist_pos = rt.and_then(|r| r.history_pos);
            let can_back = hist_pos.is_some_and(|p| p > 0);
            let can_fwd = hist_pos.is_some_and(|p| p + 1 < hist_len);
            controls = controls
                .push(btn(
                    "‹",
                    if can_back {
                        M::DraftAction(Event::HistoryStep(false))
                    } else {
                        M::Ignore
                    },
                ))
                .push(btn(
                    "›",
                    if can_fwd {
                        M::DraftAction(Event::HistoryStep(true))
                    } else {
                        M::Ignore
                    },
                ));
            if hist_len > 0 {
                let pos_display = format!("{}/{hist_len}", hist_pos.map_or(0, |p| p + 1));
                let open = self.popup == Some(Popup::Draft(Dialog::HistoryMenu));
                let toggle = control(
                    row![
                        bold(pos_display).size(12),
                        label(if open { "▴" } else { "▾" }).size(12)
                    ]
                    .align_y(Center)
                    .spacing(6),
                    strip::send(Command::Show(Dialog::HistoryMenu)),
                    if open { SELECTED } else { HEAD },
                );
                controls = controls.push(container(toggle).id(strip::HISTORY_BUTTON));
            }
        } else {
            controls = controls.push(primary("New draft", M::NewDraft(String::new())));
        }

        let source = self.draft_source();
        let target = self
            .project
            .draft_info
            .get(self.draft)
            .and_then(|info| info.target_origin.as_deref())
            .filter(|_| !self.drafts.original);

        if let Some(i) = source.filter(|_| self.drafts.original) {
            controls = controls.push(btn("Edit draft", M::DraftAction(Event::Original(false))));
            if !self.matches_recorded(&self.project.entries[i]) {
                controls = controls.push(btn(
                    "Restore draft (undoable)",
                    M::DraftAction(Event::RestoreRecorded),
                ));
            }
        }

        controls = controls.push(space().width(Fill));
        if count > 0 {
            let version_label = self.tab_version_label(self.draft);
            controls = controls.push(
                control(
                    bold(version_label).size(12),
                    strip::send(Command::Show(Dialog::HttpVersion)),
                    HEAD,
                )
                .padding([4, 8]),
            );
        }

        let target_label = if let Some(t) = target {
            format!("Target: {t}")
        } else if let Some(i) = source {
            format!("Target: {}", self.project.entries[i].origin())
        } else {
            "Target: Not specified".to_owned()
        };
        if self.can_configure_target() {
            controls = controls.push(
                control(
                    bold(target_label).wrapping(text::Wrapping::None),
                    strip::send(Command::Show(Dialog::Target)),
                    CLEAR,
                )
                .padding([3, 6]),
            );
        } else {
            controls = controls.push(bold(target_label).wrapping(text::Wrapping::None));
        }

        let content: View = self.messages(source);

        let status_text = rt.map_or("Ready", |r| r.status.as_str());
        let timing_text = rt.map_or("", |r| r.size_timing.as_str());
        let status_bar = paper(
            row![
                label(status_text).size(12),
                space().width(Fill),
                label(timing_text).size(12),
            ]
            .align_y(Center)
            .padding([3, 14]),
            BG,
        )
        .width(Fill);

        let body = column![
            paper(controls, BG).padding([10, 14]).width(Fill),
            hline(),
            content,
            hline(),
            status_bar,
        ]
        .height(Fill);
        let strip = paper(tabs, BG).width(Fill);
        if self.drafts.strip.bottom {
            column![body, hline(), strip]
        } else {
            column![strip, hline(), body]
        }
        .width(Fill)
        .height(Fill)
        .into()
    }
}
