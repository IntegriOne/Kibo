//! Live loopback approvals take precedence over offline review of archive copies.
use kibo::core::bytes::PayloadEncoding;
use kibo::core::history_filter::ProxyLogging;
use kibo::proxy::archive_queue::{ArchiveQueue, HttpSummary, Item};
use kibo::proxy::intercept_exclusion;
use kibo::proxy::local_listener::{Decision, Held, WebSocketFrameKind};
mod archived;
mod editor;
mod hex_view;
mod live;
mod manual_issue;
mod save;
mod search;
mod table;
mod transfer;
mod views;
use super::{E, PAGE, Part, divider};
use crate::{App, Message as M, Popup, Tab, View, message_view, settings, widgets::*};
pub(crate) use archived::FrameAction;
pub(crate) use editor::InterceptEditor;
use iced::Task;
use iced::{
    Center, Fill,
    widget::{column, *},
};
use iced::{Color, Padding, Point, Size, widget::canvas};
use kibo::editor_keys::{Command, EditorKeys};
pub(crate) use kibo::websocket::websocket_url;
#[cfg(test)]
pub(crate) use manual_issue::Event as IssueEvent;
pub(crate) use manual_issue::{
    open_history_issue_command, open_history_issue_with_evidence_command,
};
pub(crate) use save::Export;
pub(crate) use search::Target;
use std::collections::{BTreeMap, BTreeSet};

const COLUMNS: [(&str, u16); 7] = [
    ("Time", 158),
    ("Type", 89),
    ("Direction", 214),
    ("Method", 144),
    ("URL", 1610),
    ("Status code", 215),
    ("Length", 146),
];
const ORANGE: Color = Color::from_rgb8(228, 96, 43);
#[derive(Clone, Copy, PartialEq)]
enum RowKind {
    Http,
    WebSocketUpgrade,
    WebSocketFrame,
    EventStream,
}
const BANNER_HEIGHT: f32 = 26.;
const BANNER_TOP: f32 = 5.;

#[derive(Default)]
pub(crate) struct Queue {
    pub(crate) enabled: bool,
    logging_notice_dismissed: bool,
    pub(crate) held: Vec<Held>,
    captures: Vec<kibo::proxy::local_listener::ResponseCapture>,
    queued_bytes: usize,
    selected_live: Option<u64>,
    live_http_pane: Option<message_view::Pane>,
    live_frame_pane: Option<message_view::Pane>,
    live_frame_text: Option<(u64, String)>,
    live_note: Option<(u64, text_editor::Content)>,
    live_edits: BTreeMap<u64, Draft>,
    saved: BTreeMap<usize, archived::Row>,
    pending: ArchiveQueue,
    table: table::Table,
    column_widths: Option<[u16; 7]>,
    pub(crate) issue: Option<Box<manual_issue::Form>>,
    search: search::Search,
    pub(crate) pending_paste: Option<Id>,
    encode_http: bool,
    encode_frame: bool,
    removed: BTreeSet<usize>,
    edits: BTreeMap<(usize, bool), Draft>,
}

struct Draft {
    editor: text_editor::Content,
    hex: Option<hex_view::HexView>,
    hex_history: hex_view::History,
    encoding: PayloadEncoding,
    body_charset: message_view::BodyCharset,
    decoded: Option<editor::Decoded>,
    encoding_error: Option<String>,
    history: EditorKeys,
    raw: String,
    revision: u64,
    live_change: std::cell::OnceCell<Option<live::EditSize>>,
    // Unapplied Inspector input belongs to this draft, never to a queue position.
    field_edit: Option<Box<super::inspector::FieldEdit>>,
    pretty: Option<bool>,
    preview: bool,
}

impl Queue {
    pub(super) fn field_edit(
        &mut self,
        target: Target,
    ) -> Option<&mut Option<Box<super::inspector::FieldEdit>>> {
        let draft = match target {
            Target::Local(id) => self.live_edits.get_mut(&id)?,
            Target::Http(id, side) => self.edits.get_mut(&(id, side))?,
            Target::Frame(_) => return None,
        };
        Some(&mut draft.field_edit)
    }

    fn pending_field(&self, id: u64, active: Option<(u64, usize)>) -> Option<usize> {
        if let Some((owner, section)) = active
            && id == owner
        {
            return Some(section);
        }
        Some(self.live_edits.get(&id)?.field_edit.as_ref()?.section())
    }

    pub(crate) fn reset_logging_notice(&mut self) {
        self.logging_notice_dismissed = false;
    }

    pub(super) fn current(&self) -> Option<usize> {
        match self.pending.current()? {
            Item::Http(id) if self.live().is_none() => Some(id),
            _ => None,
        }
    }
    pub(super) fn visible(&self, id: usize) -> bool {
        !self.pending.rows().contains(&Item::Http(id)) && !self.removed.contains(&id)
    }
    pub(super) fn removed_count(&self) -> usize {
        self.removed.len()
    }
    pub(crate) fn draft(&self, id: usize, response: bool) -> Option<&str> {
        self.edits.get(&(id, response)).map(|d| d.raw.as_str())
    }

    pub(crate) fn editor(&self, id: usize, response: bool) -> Option<&text_editor::Content> {
        self.edits
            .get(&(id, response))
            .filter(|d| !d.preview && d.hex.is_none())
            .map(|d| &d.editor)
    }

    pub(super) fn http_encoding(
        &self,
        id: usize,
        entry: &kibo::Entry,
        response: bool,
    ) -> PayloadEncoding {
        let original = entry.http_encoding[usize::from(response)];
        let Some(draft) = self.edits.get(&(id, response)) else {
            return original;
        };
        let encoding = draft.encoding;
        if encoding == PayloadEncoding::Latin1 && draft.raw.chars().any(|ch| ch > '\u{ff}') {
            PayloadEncoding::Utf8
        } else {
            encoding
        }
    }

    fn encodings(&self, id: usize, entry: &kibo::Entry) -> [PayloadEncoding; 2] {
        [false, true].map(|side| self.http_encoding(id, entry, side))
    }

    fn changed_http(&self, id: usize, entry: &kibo::Entry, response: bool) -> bool {
        self.draft(id, response).is_some_and(|raw| {
            let original = if response {
                &entry.response
            } else {
                &entry.request
            };
            raw != original
                || self.http_encoding(id, entry, response)
                    != entry.http_encoding[usize::from(response)]
        })
    }

    fn http_hex(&self) -> Option<&hex_view::HexView> {
        let id = self.current()?;
        self.edits
            .get(&(id, self.pending.is_response(id)))?
            .hex
            .as_ref()
    }

    pub(super) fn preview(&self, id: usize, response: bool) -> Option<&str> {
        self.edits
            .get(&(id, response))
            .filter(|d| d.preview)
            .map(|d| d.raw.as_str())
    }

    // Preserve the archive. A changed exchange becomes a separate, locally edited record.
    fn take_copy(
        &mut self,
        id: usize,
        original: &kibo::Entry,
        settings: &settings::Settings,
    ) -> Option<kibo::Entry> {
        let encodings = self.encodings(id, original);
        let request = self.edits.remove(&(id, false)).map(|draft| draft.raw);
        let response = self.edits.remove(&(id, true)).map(|draft| draft.raw);
        settings
            .copy_options()
            .edited_copy_encoded(original, request, response, encodings)
    }

    fn add(&mut self, ids: impl IntoIterator<Item = usize>) {
        for id in ids {
            if !self.removed.contains(&id) {
                self.pending.add_http(id);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Menu {
    SaveEdits,
    RecordIssue,
    LiveContext(u64),
    ArchiveContext(u64),
    Forward,
    Drop,
    More,
    Help,
    Listeners,
    Clear(usize),
    LiveOptions,
    SearchOptions,
    Exclude(u64),
}

#[derive(Debug, Clone)]
pub enum Action {
    HttpMode(Target, message_view::Mode),
    Issue(manual_issue::Event),
    Organize(Target, u64),
    AddToSiteMap(Target, u64),
    ToIntruder(Target, u64),
    Transfer(InterceptEditor, super::Destination),
    CompareSide {
        target: Target,
        revision: u64,
        response: bool,
    },
    CompareOriginal(InterceptEditor),
    CompareIntercepted(u64),
    CompareRelatedRequest(u64),
    CompareSaved(u64),
    Scroll(f32),
    ColumnWidths(Option<[u16; 7]>),
    Export(Export, u64),
    Search(Target, message_view::Action),
    ReviewFrames(Vec<kibo::websocket::FrameIndex>),
    ReviewCapture {
        request_id: u64,
        response_id: u64,
    },
    ArchiveContext(Item, u64),
    ArchiveDraft {
        id: usize,
        revision: u64,
    },
    ReviewArchiveField {
        id: usize,
        side: bool,
        revision: u64,
    },
    ReviewOtherSide(u64),
    ArchiveDecision {
        revision: u64,
        forward: bool,
        all: bool,
    },
    Frame(usize, FrameAction),
    Toggle,
    DismissLoggingNotice,
    LiveSelect(u64),
    LiveContext(u64),
    LiveNavigate(u64),
    LiveExclude(u64, intercept_exclusion::Kind),
    LiveNote(u64, text_editor::Action),
    LiveColor(u64, Option<kibo::core::Highlight>),
    LiveDraft(u64),
    LiveCopyLinks(u64),
    LiveCopyCurl(u64),
    LiveOpenResponseInBrowser(u64),
    LiveSaveItem(u64),
    LiveReviewField(u64),
    LiveEdit(u64),
    LivePreview(u64),
    LiveInput(u64, text_editor::Action),
    LiveKey(u64, Command),
    LiveRevert(u64),
    LiveDecide(u64, Decision),
    LiveBatch(Vec<u64>, Decision),
    LivePane(u64, message_view::Action),
    LiveNotes(u64),
    Select(usize),
    Forward,
    ForwardAll,
    ShowResponse,
    ShowRequest,
    Edit,
    OpenHex(usize, bool),
    HttpHex(usize, bool, hex_view::Action),
    Preview(usize, bool),
    Input(usize, bool, text_editor::Action),
    EditKey(usize, bool, Command),
    SaveCopy,
    Revert,
    Navigate(Item),
    Drop,
    DropAll,
    LoadHistory,
    LoadSelected,
    Restore,
    RemoveSelected,
    Clear,
}
use self::Action as A;
fn send(action: A) -> M {
    M::Traffic(E::Intercept(action))
}
fn menu(kind: Menu) -> M {
    M::Toggle(Popup::Intercept(kind))
}

impl App {
    fn edited_live_ids(&self) -> impl Iterator<Item = u64> + '_ {
        let q = &self.traffic.intercept;
        let active = self.traffic.fields.pending_live_field();
        q.held
            .iter()
            .filter(move |item| {
                item.is_pending()
                    && (q.live_change(item).is_some() || q.pending_field(item.id, active).is_some())
            })
            .map(|item| item.id)
    }

    pub(crate) fn live_intercept_edit_count(&self) -> usize {
        self.edited_live_ids().count()
    }

    pub(crate) fn live_intercept_edit_label(&self) -> Option<String> {
        match self.live_intercept_edit_count() {
            0 => None,
            1 => Some("1 live draft".into()),
            n => Some(format!("{n} live drafts")),
        }
    }

    // Closing a project discards both queues. Project files can only include
    // archived edits. A live decision stays with its connection.
    pub(crate) fn has_intercept_edits(&self) -> bool {
        self.edited_live_ids().next().is_some() || self.has_archived_intercept_edits()
    }

    pub(crate) fn has_archived_intercept_edits(&self) -> bool {
        self.pending_archive_input().is_some() || self.pending_intercept_edits().next().is_some()
    }

    fn archive_input_pending(&self, target: Target) -> bool {
        let queue = &self.traffic.intercept;
        match target {
            Target::Http(id, side) => queue.edits.get(&(id, side)).is_some_and(|draft| {
                draft.hex.as_ref().is_some_and(hex_view::HexView::pending)
                    || draft.field_edit.is_some()
                    || self
                        .traffic
                        .fields
                        .pending_intercept_field()
                        .is_some_and(|(owner, _)| owner == target)
            }),
            Target::Frame(id) => queue.saved.get(&id).is_some_and(archived::Row::pending_hex),
            Target::Local(_) => false,
        }
    }

    fn pending_archive_side(&self, id: usize) -> Option<bool> {
        [false, true]
            .into_iter()
            .find(|&side| self.archive_input_pending(Target::Http(id, side)))
    }

    fn archive_field_command(&self, id: usize) -> Option<M> {
        let side = self.pending_archive_side(id)?;
        Some(send(A::ReviewArchiveField {
            id,
            side,
            revision: self.traffic.intercept.pending.revision(),
        }))
    }

    pub(crate) fn pending_archive_input(&self) -> Option<Target> {
        let queue = &self.traffic.intercept;
        queue
            .edits
            .keys()
            .map(|&(id, side)| Target::Http(id, side))
            .chain(queue.saved.keys().copied().map(Target::Frame))
            .find(|&target| self.archive_input_pending(target))
    }

    fn reveal_pending_field(&mut self, target: Target) -> bool {
        let q = &mut self.traffic.intercept;
        let Some(section) = self.traffic.fields.review_field(target, q) else {
            return false;
        };
        let draft = match target {
            Target::Local(id) => q.live_edits.get_mut(&id),
            Target::Http(id, side) => q.edits.get_mut(&(id, side)),
            Target::Frame(_) => None,
        };
        if let Some(draft) = draft {
            draft.preview = false;
        }
        q.pending_paste = None;
        self.traffic.inspector_open = Some(true);
        self.traffic.notes.open = false;
        self.traffic.sections[section] = true;
        self.popup = None;
        true
    }

    pub(crate) fn review_archive_input(&mut self, target: Target) -> Task<M> {
        let item = match target {
            Target::Http(id, _) => Item::Http(id),
            Target::Frame(id) => Item::Frame(id),
            Target::Local(_) => return Task::none(),
        };
        if !self.traffic.intercept.pending.select(item) {
            return Task::none();
        }
        self.popup = None;
        if !self.intercept_page() {
            self.go(Tab::Proxy, 0);
        }
        let q = &mut self.traffic.intercept;
        if let Target::Http(id, side) = target
            && q.pending.is_response(id) != side
        {
            q.pending.show_response(id, side);
        }
        if q.live().is_some() {
            self.status = "Review the unfinished archive edit once the live queue is clear.".into();
            return Task::none();
        }
        q.table.reveal();
        let hex = match target {
            Target::Http(id, side) => q.edits.get_mut(&(id, side)).and_then(|d| d.hex.as_mut()),
            Target::Frame(id) => q.saved.get_mut(&id).and_then(|row| row.hex.as_mut()),
            Target::Local(_) => None,
        };
        if let Some(hex) = hex {
            self.status = "Apply or cancel the pending hex byte before continuing.".into();
            let reveal = hex.reveal();
            return Task::batch([self.sync_intercept_table(), reveal]);
        }
        self.reveal_pending_field(target);
        self.status = "Apply or cancel the pending Inspector edit before continuing.".into();
        self.sync_intercept_table()
    }

    pub(crate) fn review_active_field(&mut self) -> Option<Task<M>> {
        match self.traffic.fields.pending_intercept_field()?.0 {
            Target::Local(id) => self.review_pending_field(id),
            target @ Target::Http(..) => Some(self.review_archive_input(target)),
            Target::Frame(_) => None,
        }
    }

    /// An Inspector form is a separate edit until Apply. Keep it attached to
    /// its held row when another command would change or copy the old draft.
    pub(crate) fn review_pending_field(&mut self, id: u64) -> Option<Task<M>> {
        let item = self.traffic.intercept.live()?;
        if item.id != id || !item.is_pending() || !self.reveal_pending_field(Target::Local(id)) {
            return None;
        }
        if !self.intercept_page() {
            self.go(Tab::Proxy, 0);
            self.traffic.intercept.table.reveal();
        }
        self.status =
            format!("Message #{id} is still held. Apply or cancel the pending Inspector edit.");
        Some(self.sync_intercept_table())
    }

    pub(crate) fn review_intercept_edits(&mut self) -> Task<M> {
        let live = self.edited_live_ids().next();
        if let Some(id) = live {
            self.go(Tab::Proxy, 0);
            let q = &mut self.traffic.intercept;
            q.select_live(Some(id));
            q.table.reveal();
            if self.reveal_pending_field(Target::Local(id)) {
                self.status = "Apply the Inspector edit before using Save item.".into();
            } else {
                self.status =
                    "Right-click and choose Save item to keep a copy of this live edit.".into();
            }
            return self.sync_intercept_table();
        }
        if let Some(target) = self.pending_archive_input() {
            return self.review_archive_input(target);
        }
        let Some((item, response)) = self.pending_intercept_edits().next() else {
            return Task::none();
        };
        self.go(Tab::Proxy, 0);
        let q = &mut self.traffic.intercept;
        q.pending.select(item);
        if let Item::Http(id) = item {
            q.pending.show_response(id, response);
        }
        if q.live().is_some() {
            self.status = "Your edited copy will appear when the local queue is clear.".into();
            return Task::none();
        }
        q.table.reveal();
        self.sync_intercept_table()
    }

    pub(crate) fn intercept_page(&self) -> bool {
        self.tab == Tab::Proxy && self.page() == 0
    }
    pub(crate) fn intercept_response(&self) -> bool {
        if let Some(item) = self.traffic.intercept.live() {
            return self.intercept_page() && item.response && item.websocket_frame().is_none();
        }
        self.intercept_page()
            && self
                .traffic
                .intercept
                .current()
                .is_some_and(|id| self.traffic.intercept.pending.is_response(id))
    }
    pub(crate) fn intercept_waiting(&self) -> bool {
        let q = &self.traffic.intercept;
        !q.held.is_empty() || !q.pending.rows().is_empty()
    }

    pub(crate) fn awaiting_intercept_response(&self) -> bool {
        !self.traffic.intercept.captures.is_empty()
    }

    pub(crate) fn intercept_wait_details(&self) -> String {
        let captures = &self.traffic.intercept.captures;
        let mut detail = self.intercept_summary();
        for capture in captures.iter().take(6) {
            detail.push_str(&format!(
                "\nRequest #{} · waiting {}s",
                capture.request_id,
                capture.elapsed().as_secs()
            ));
        }
        if captures.len() > 6 {
            detail.push_str(&format!("\n{} more waiting", captures.len() - 6));
        }
        detail
    }

    pub(crate) fn intercept_summary(&self) -> String {
        let q = &self.traffic.intercept;
        let state = if q.enabled { "on" } else { "off" };
        let mut summary = format!(
            "Intercept {state} · {} held · {} saved",
            q.held.len(),
            q.pending.rows().len()
        );
        if self.awaiting_intercept_response() {
            summary.push_str(&format!(" · {} awaiting response", q.captures.len()));
        }
        summary
    }
    pub(crate) fn queue_local_history(&mut self, rows: std::ops::Range<usize>) {
        let q = &mut self.traffic.intercept;
        if !q.enabled || rows.is_empty() {
            return;
        }
        q.pending.enqueue_capture(
            &self.project,
            rows.filter(|id| !q.removed.contains(id)),
            &self.settings.review_rules(),
            self.settings.websocket_review(),
            |id, message| {
                q.saved.insert(id, archived::Row::new(id, message));
            },
        );
    }

    pub(crate) fn intercept_key(&self, event: &iced::keyboard::Event) -> Option<M> {
        use iced::keyboard::{Event, Key, key::Named};
        let queue = &self.traffic.intercept;
        if let Some(hex) = queue
            .http_hex()
            .or_else(|| queue.current_frame()?.hex.as_ref())
            && !self.traffic.notes.open
        {
            let Event::KeyPressed { key, modifiers, .. } = event else {
                return None;
            };
            let action = match key {
                Key::Named(Named::Escape) if modifiers.is_empty() && hex.pending() => {
                    hex_view::Action::Cancel
                }
                Key::Character(key) if modifiers.command() && !modifiers.alt() => {
                    match (key.as_str(), modifiers.shift()) {
                        ("s" | "S", false) => hex_view::Action::FocusSearch,
                        (".", false) => hex_view::Action::Next(true),
                        (",", false) => hex_view::Action::Next(false),
                        ("c", false) => return Some(M::Copy(hex.selected())),
                        ("z", false) => hex_view::Action::Undo,
                        ("y", false) | ("z" | "Z", true) => hex_view::Action::Redo,
                        _ => return None,
                    }
                }
                _ => return None,
            };
            return Some(match queue.pending.current()? {
                Item::Frame(id) => send(A::Frame(id, FrameAction::Hex(action))),
                Item::Http(id) => send(A::HttpHex(id, queue.pending.is_response(id), action)),
            });
        }
        if let Event::KeyPressed {
            key: Key::Character(key),
            modifiers,
            ..
        } = event
            && modifiers.command()
            && !modifiers.alt()
            && !modifiers.shift()
            && matches!(key.as_str(), "." | ",")
            && let Some(target) = self.traffic.intercept.search_target()
        {
            return Some(target.event(message_view::Action::Next(key.as_str() == ".")));
        }
        let Event::KeyPressed {
            key: Key::Named(key),
            modifiers,
            ..
        } = event
        else {
            return None;
        };
        let q = &self.traffic.intercept;
        if q.live().is_some() && modifiers.is_empty() {
            if (self.traffic.notes.open || self.traffic.selection.is_some())
                && !self.inspector_closed()
            {
                return None;
            }
            if *key == Named::Enter
                && let Some(item) = q.live()
                && item.is_editable()
            {
                return Some(send(A::LiveEdit(item.id)));
            }
            return q.live_navigation(*key);
        }
        if !modifiers.is_empty()
            || q.current()
                .is_some_and(|id| q.editor(id, self.intercept_response()).is_some())
            || q.archived_editor().is_some()
            || self.traffic.notes.open
            || self.traffic.selection.is_some()
        {
            return None;
        }
        let index = q.pending.selected();
        let rows = q.pending.rows();
        if *key == Named::Enter {
            return match q.pending.current()? {
                Item::Http(_) => Some(send(A::Edit)),
                Item::Frame(id) => Some(send(A::Frame(id, FrameAction::Edit))),
            };
        }
        let next = q.table.destination(*key, index, rows.len())?;
        Some(send(A::Navigate(rows[next])))
    }

    fn save_intercept_copies(&mut self, action: &Action) {
        let q = &mut self.traffic.intercept;
        if q.edits.is_empty() {
            return;
        }
        let ids = match action {
            A::Toggle if !q.enabled => return,
            A::ForwardAll | A::Toggle => q
                .pending
                .rows()
                .iter()
                .filter_map(|item| match item {
                    Item::Http(id)
                        if q.edits.contains_key(&(*id, false))
                            || q.edits.contains_key(&(*id, true)) =>
                    {
                        Some(*id)
                    }
                    _ => None,
                })
                .collect::<Vec<_>>(),
            A::Forward | A::SaveCopy => q.current().into_iter().collect(),
            _ => return,
        };
        let start = self.project.entries.len();
        for id in ids {
            let original = &self.project.entries[id];
            let copy = if matches!(action, A::SaveCopy) {
                // Keep the editor and its undo history if formatting cancels the edit.
                let Some(copy) = q.stage_copy(id, original, self.settings.copy_options()) else {
                    self.status =
                        "No changes to save after formatting. The draft is still open.".into();
                    return;
                };
                q.pending.replace_http(id, self.project.entries.len());
                q.edits.remove(&(id, false));
                q.edits.remove(&(id, true));
                Some(copy)
            } else {
                q.take_copy(id, original, &self.settings)
            };
            if let Some(copy) = copy {
                self.project.entries.push(copy);
            }
        }
        let end = self.project.entries.len();
        if end > start {
            self.project.header_audit = None;
            self.reset_issue_selection();
            self.archive_added(start..end);
            self.traffic.inspect = None;
            self.mark_dirty();
            self.status = if end - start == 1 {
                "Saved an edited copy in this project".to_owned()
            } else {
                format!("Saved {} edited copies in this project", end - start)
            };
        }
    }

    pub(crate) fn intercept_copy_url(&self) -> Option<String> {
        let queue = &self.traffic.intercept;
        if let Some(item) = queue.live() {
            return Some(queue.live_url(item));
        }
        if let Some(frame) = queue.current_frame() {
            return Some(frame.message.url.clone());
        }
        let id = queue.current()?;
        let entry = self.project.entries.get(id)?;
        Some(
            HttpSummary::new(entry, queue.draft(id, false), None)
                .url
                .to_string(),
        )
    }

    pub(crate) fn saved_partner_action(&self) -> Option<(&'static str, M)> {
        let q = &self.traffic.intercept;
        if !self.intercept_page() || q.live().is_some() {
            return None;
        }
        let response = q.pending.other_http_side(&self.project)?;
        let label = if response {
            "Review saved response"
        } else {
            "Review saved request"
        };
        Some((label, send(A::ReviewOtherSide(q.pending.revision()))))
    }

    pub(super) fn intercept_action(&mut self, action: Action) -> Task<M> {
        if let A::ReviewCapture {
            request_id,
            response_id,
        } = action
        {
            self.review_capture(request_id, response_id);
            return Task::none();
        }
        if let A::ArchiveDraft { id, revision } = action {
            return self.archive_request_draft(id, revision);
        }
        if let A::ToIntruder(target, revision) = action {
            return self.transfer_intercept_to_intruder(target, revision);
        }
        if let A::ReviewArchiveField { id, side, revision } = action {
            let q = &self.traffic.intercept;
            if self.intercept_page()
                && q.current() == Some(id)
                && q.pending.revision() == revision
                && self.archive_input_pending(Target::Http(id, side))
            {
                return self.review_archive_input(Target::Http(id, side));
            }
            return Task::none();
        }
        if let Some(task) = self.review_snapshot_field(&action) {
            return task;
        }
        let needs_draft = match &action {
            A::LiveReviewField(id) => {
                return self.review_pending_field(*id).unwrap_or_else(Task::none);
            }
            A::LiveDecide(id, Decision::Forward | Decision::ForwardAndPauseResponse)
            | A::LiveExclude(id, _)
            | A::LiveSaveItem(id)
            | A::LiveCopyLinks(id)
            | A::CompareIntercepted(id)
            | A::LiveDraft(id)
            | A::LiveKey(id, _)
            | A::LiveRevert(id) => Some(*id),
            A::LiveInput(id, event) if event.is_edit() => Some(*id),
            _ => None,
        };
        if let Some(task) = needs_draft.and_then(|id| self.review_pending_field(id)) {
            return task;
        }
        if matches!(action, A::Toggle)
            && self.traffic.intercept.enabled
            && let Some(target) = self.pending_archive_input()
        {
            return self.review_archive_input(target);
        }
        let action = match action {
            A::HttpMode(target, mode) => {
                let Some(next) = self.switch_http_mode(target, mode) else {
                    return Task::none();
                };
                next
            }
            other => other,
        };
        if let A::Organize(target, revision) = action {
            self.organize_intercept(target, revision);
            return Task::none();
        }
        if let A::AddToSiteMap(target, revision) = action {
            return self.add_intercept_to_site_map(target, revision);
        }
        if let A::LiveSaveItem(id) = action {
            if !self.intercept_page()
                || self
                    .traffic
                    .intercept
                    .live()
                    .is_none_or(|item| item.id != id)
            {
                return Task::none();
            }
            self.popup = None;
            return self.save_live_item(id);
        }
        if let A::Issue(event) = action {
            return self.issue_event(event);
        }
        if let A::Transfer(key, destination) = action {
            return self.transfer_intercept(key, Some(destination));
        }
        if let A::CompareSide {
            target,
            revision,
            response,
        } = action
        {
            return self.send_intercept_side(target, revision, response);
        }
        if let A::CompareOriginal(key) = action {
            return self.transfer_intercept(key, None);
        }
        if let A::CompareIntercepted(id) = action {
            return self.compare_intercepted(id);
        }
        if let A::CompareRelatedRequest(id) = action {
            return self.compare_related_request(id);
        }
        if let A::CompareSaved(revision) = action {
            return self.compare_saved_intercept(revision);
        }
        if let A::Export(export, revision) = action {
            return self.export_intercept_item(export, revision);
        }
        if let A::ColumnWidths(widths) = action {
            if self.intercept_page() {
                self.traffic.intercept.column_widths = widths;
            }
            return Task::none();
        }
        if let A::Scroll(y) = action {
            if self.intercept_page() {
                self.traffic.intercept.table.scroll(y);
            }
            return Task::none();
        }
        self.traffic.intercept.pending_paste = None;
        if let A::Search(target, action) = action {
            return self.traffic.intercept.search_action(
                target,
                action,
                &self.settings.store.current,
            );
        }
        if let A::ReviewFrames(keys) = action {
            return self.review_frames(keys);
        }
        if let Some(task) = self.live_action(&action) {
            return task;
        }
        if let A::ArchiveContext(item, revision) = action {
            if !self.intercept_page() {
                return Task::none();
            }
            let q = &mut self.traffic.intercept;
            if revision != q.pending.revision() || !q.pending.select(item) {
                return Task::none();
            }
            self.traffic.active_response = false;
            self.popup = Some(Popup::Intercept(Menu::ArchiveContext(q.pending.revision())));
            return self.sync_intercept_table();
        }
        if let A::Frame(id, event) = action {
            return self.archived_action(id, event);
        }
        let q = &mut self.traffic.intercept;
        let action = match action {
            A::ReviewOtherSide(revision) => {
                if revision != q.pending.revision() {
                    return Task::none();
                }
                match q.pending.other_http_side(&self.project) {
                    Some(true) => A::ShowResponse,
                    Some(false) => A::ShowRequest,
                    None => return Task::none(),
                }
            }
            A::ArchiveDecision {
                revision,
                forward,
                all,
            } => {
                if revision != q.pending.revision() {
                    return Task::none();
                }
                match (forward, all) {
                    (true, false) => A::Forward,
                    (false, false) => A::Drop,
                    (true, true) => A::ForwardAll,
                    (false, true) => A::DropAll,
                }
            }
            other => other,
        };
        // Saving a copy consumes both sides of the exchange. Raw and hex
        // editor changes only conflict with a form on the same side.
        let current = q.current();
        let editor = current.map(|id| (id, q.pending.is_response(id)));
        let pending_editor = || {
            editor
                .map(|(id, side)| Target::Http(id, side))
                .filter(|&target| self.archive_input_pending(target))
        };
        let pending = match &action {
            A::ForwardAll => self.pending_archive_input(),
            A::Forward | A::SaveCopy => match self.traffic.intercept.pending.current() {
                Some(Item::Http(id)) => self
                    .pending_archive_side(id)
                    .map(|side| Target::Http(id, side)),
                Some(Item::Frame(id)) if self.archive_input_pending(Target::Frame(id)) => {
                    Some(Target::Frame(id))
                }
                _ => None,
            },
            A::OpenHex(id, side) | A::EditKey(id, side, _) if editor == Some((*id, *side)) => {
                pending_editor()
            }
            A::Input(id, side, event) if editor == Some((*id, *side)) && event.is_edit() => {
                pending_editor()
            }
            A::Edit | A::Preview(..) if self.traffic.intercept.http_hex().is_some() => {
                pending_editor()
            }
            A::Revert => pending_editor(),
            _ => None,
        };
        if let Some(target) = pending {
            return self.review_archive_input(target);
        }
        let q = &mut self.traffic.intercept;
        if matches!(action, A::Forward | A::Drop)
            && let Some(Item::Frame(id)) = q.pending.current()
        {
            q.pending.finish();
            self.popup = None;
            if let Some(row) = q.saved.remove(&id) {
                if matches!(action, A::Forward) {
                    self.save_socket_copy(row.message, false);
                    self.status = "Saved a WebSocket draft in Repeater.".into();
                } else {
                    self.status = "Dismissed the saved message. History unchanged.".into();
                }
            }
            return self.sync_intercept_table();
        }
        if matches!(action, A::Forward) && q.pending.advance_to_response() {
            self.popup = None;
            return Task::none();
        }
        if matches!(action, A::ForwardAll | A::DropAll)
            || (matches!(action, A::Toggle) && q.enabled)
        {
            let frames = std::mem::take(&mut q.saved);
            for row in frames.into_values() {
                if matches!(action, A::ForwardAll)
                    || (matches!(action, A::Toggle) && row.message.edited())
                {
                    self.save_socket_copy(row.message, false);
                }
            }
        }
        self.save_intercept_copies(&action);
        let mut task = Task::none();
        let selected = if matches!(action, A::LoadSelected | A::RemoveSelected) {
            self.selected_requests()
        } else {
            Vec::new()
        };
        let q = &mut self.traffic.intercept;
        match action {
            A::HttpMode(..)
            | A::Organize(..)
            | A::Issue(_)
            | A::Transfer(..)
            | A::CompareOriginal(_)
            | A::Export(..)
            | A::Scroll(_)
            | A::ColumnWidths(_)
            | A::Search(..)
            | A::ReviewFrames(_)
            | A::ArchiveDecision { .. }
            | A::Frame(..)
            | A::LiveSelect(_)
            | A::ArchiveContext(..)
            | A::ReviewOtherSide(_)
            | A::CompareSaved(_)
            | A::ArchiveDraft { .. }
            | A::ToIntruder(..)
            | A::ReviewArchiveField { .. }
            | A::ReviewCapture { .. }
            | A::CompareIntercepted(_)
            | A::CompareRelatedRequest(_)
            | A::CompareSide { .. }
            | A::LiveNavigate(_)
            | A::LiveContext(_)
            | A::LiveExclude(..)
            | A::LiveNote(..)
            | A::LiveColor(..)
            | A::LiveDraft(_)
            | A::LiveCopyLinks(_)
            | A::LiveCopyCurl(_)
            | A::LiveOpenResponseInBrowser(_)
            | A::LiveSaveItem(_)
            | A::LiveReviewField(_)
            | A::AddToSiteMap(..)
            | A::LiveEdit(_)
            | A::LivePreview(_)
            | A::LiveInput(..)
            | A::LiveKey(..)
            | A::LiveRevert(_)
            | A::LiveDecide(..)
            | A::LiveBatch(..)
            | A::LiveNotes(_)
            | A::LivePane(..) => {
                return task;
            }
            A::Toggle => {
                q.enabled = !q.enabled;
                self.settings.sync_local_intercept(q.enabled, &self.project);
                q.refresh_held(
                    &self.settings,
                    &mut self.events,
                    &mut self.status,
                    self.traffic.fields.pending_live_field(),
                );
                if !q.enabled {
                    q.pending.clear();
                }
                self.settings.remember_intercept(q.enabled);
            }
            A::DismissLoggingNotice => {
                q.logging_notice_dismissed = true;
                return task;
            }
            A::LoadHistory | A::LoadSelected => {
                // Opening a saved copy must not start holding new network operations.
                if matches!(action, A::LoadHistory) {
                    q.add(
                        (0..self.project.entries.len())
                            .filter(|&i| !self.project.entries[i].websocket_only()),
                    );
                } else {
                    q.add(
                        selected
                            .into_iter()
                            .filter(|&i| !self.project.entries[i].websocket_only()),
                    );
                }
                self.go(Tab::Proxy, 0);
            }
            A::OpenHex(id, response) => {
                if q.current() != Some(id) || q.pending.is_response(id) != response {
                    return task;
                }
                let entry = &self.project.entries[id];
                let encoding = q.http_encoding(id, entry, response);
                let draft = q.edits.entry((id, response)).or_insert_with(|| {
                    Draft::new(
                        if response {
                            entry.response.clone()
                        } else {
                            entry.request.clone()
                        },
                        encoding,
                        &self.settings.store.current.body_charset,
                    )
                });
                if draft.hex.is_none() && !draft.raw.is_empty() {
                    let mut hex = hex_view::HexView::new(
                        encoding.bytes(&draft.raw).into_owned(),
                        &mut draft.hex_history,
                    );
                    task = hex.reveal();
                    draft.hex = Some(hex);
                    draft.preview = false;
                    q.search.invalidate();
                    self.panes[usize::from(response)].sync(None, "", self.width / self.zoom);
                }
                self.popup = None;
            }
            A::HttpHex(id, response, event) => {
                if q.current() != Some(id) || q.pending.is_response(id) != response {
                    return task;
                }
                let Some(draft) = q.edits.get_mut(&(id, response)) else {
                    return task;
                };
                let Some(hex) = &mut draft.hex else {
                    return task;
                };
                let (changed, focus) = hex.update(event);
                if changed {
                    let entry = &self.project.entries[id];
                    let original = if response {
                        &entry.response
                    } else {
                        &entry.request
                    };
                    let encoding = entry.http_encoding[usize::from(response)];
                    if hex.bytes() == encoding.bytes(original).as_ref() {
                        draft.raw.clone_from(original);
                        draft.encoding = encoding;
                    } else if draft.encoding == PayloadEncoding::Latin1 {
                        draft.raw = kibo::core::bytes::latin1(hex.bytes());
                    } else {
                        let (text, encoding) = PayloadEncoding::decode(hex.bytes().to_vec());
                        draft.raw = text;
                        draft.encoding = encoding;
                    }
                    draft.decoded = None;
                    draft.history.forget_history();
                    q.pending.invalidate();
                    q.search.invalidate();
                }
                return focus;
            }
            A::Edit => {
                let Some(id) = q.current() else {
                    return task;
                };
                let response = q.pending.is_response(id);
                let draft = q.edits.entry((id, response)).or_insert_with(|| {
                    let e = &self.project.entries[id];
                    let raw = if response { &e.response } else { &e.request };
                    Draft::new(
                        raw.clone(),
                        e.http_encoding[usize::from(response)],
                        &self.settings.store.current.body_charset,
                    )
                });
                draft.leave_hex();
                draft.preview = false;
                task = operation::focus("intercept-copy");
            }
            A::Preview(id, response) => {
                if q.current() == Some(id)
                    && q.pending.is_response(id) == response
                    && let Some(draft) = q.edits.get_mut(&(id, response))
                {
                    draft.leave_hex();
                    draft.preview = true;
                }
            }
            A::Input(id, response, _) | A::EditKey(id, response, _) => {
                if q.current() == Some(id)
                    && q.pending.is_response(id) == response
                    && let Some(draft) = q.edits.get_mut(&(id, response))
                    && !draft.preview
                    && draft.hex.is_none()
                {
                    let changed = match action {
                        A::Input(_, _, event) => draft.input(editor::typed(event, q.encode_http)),
                        A::EditKey(_, _, key) => draft.command(key),
                        _ => unreachable!(),
                    };
                    if changed {
                        q.search.invalidate();
                        q.pending.invalidate();
                    }
                }
                return task;
            }
            A::Revert => {
                if let Some(id) = q.current()
                    && q.edits.remove(&(id, q.pending.is_response(id))).is_some()
                {
                    q.pending.invalidate();
                }
            }
            A::SaveCopy => {}
            A::Select(i) => {
                q.pending.select(Item::Http(i));
                self.traffic.active_response = false;
            }
            A::Navigate(item) => {
                if q.pending.select(item) {
                    q.table.navigate(q.pending.selected());
                    self.traffic.active_response = false;
                }
            }
            A::ShowRequest => {
                if let Some(id) = q.current() {
                    q.pending.show_response(id, false);
                }
            }
            A::ShowResponse => {
                if let Some(id) = q
                    .current()
                    .filter(|&i| !self.project.entries[i].response.is_empty())
                {
                    q.pending.show_response(id, true);
                }
            }
            A::Forward | A::Drop => {
                let Some(id) = q.current() else { return task };
                q.pending.finish();
                if matches!(action, A::Drop) {
                    q.edits.remove(&(id, false));
                    q.edits.remove(&(id, true));
                    q.removed.insert(id);
                }
            }
            A::ForwardAll | A::DropAll => {
                if matches!(action, A::DropAll) {
                    q.edits.clear();
                    q.removed
                        .extend(q.pending.rows().iter().filter_map(|item| match item {
                            Item::Http(id) => Some(*id),
                            Item::Frame(_) => None,
                        }));
                }
                q.pending.clear();
            }
            A::RemoveSelected => {
                q.removed.extend(selected.iter().copied());
                if self
                    .traffic
                    .selected
                    .is_some_and(|id| selected.contains(&id))
                {
                    self.traffic.selected = None;
                }
                self.reset_history_selection();
            }
            A::Restore => {
                q.removed.clear();
                self.traffic.offset = 0;
            }
            A::Clear => {
                let Some(Popup::Intercept(Menu::Clear(end))) = self.popup else {
                    return task;
                };
                q.removed.extend(
                    (0..end.min(self.project.entries.len()))
                        .filter(|i| !q.pending.rows().contains(&Item::Http(*i))),
                );
                self.traffic.selected = None;
                self.traffic.offset = 0;
                self.reset_history_selection();
            }
        }
        self.popup = None;
        if matches!(
            action,
            A::Navigate(_) | A::SaveCopy | A::Forward | A::Drop | A::LoadSelected | A::LoadHistory
        ) && self.intercept_page()
        {
            task = self.sync_intercept_table();
        }
        task
    }

    pub(crate) fn intercept_dialog(&self, kind: Menu) -> View<'_> {
        let q = &self.traffic.intercept;
        let item = |name: &'static str, message| control(label(name), message, CLEAR).width(Fill);
        match kind {
            Menu::RecordIssue => q.issue_form(),
            Menu::SaveEdits => self.intercept_save_dialog(),
            Menu::LiveContext(id) => q.live_context(
                id, &self.settings.store.current.hotkeys,
                q.pending_field(id, self.traffic.fields.pending_live_field()).is_some(),
            ),
            Menu::Exclude(id) => q.exclusion_menu(id),
            Menu::LiveOptions => self.traffic.intercept.live_options(),
            Menu::SearchOptions => self.search_options(),
            Menu::Forward => {
                let mut options = column![item("Forward all", q.command(A::ForwardAll))];
                if let Some(held) = q.live() {
                    let warning = match self.live_intercept_edit_count() {
                        0 => "Sends the original messages.".to_owned(),
                        1 => "Sends the originals and discards 1 edited draft.".to_owned(),
                        n => format!("Sends the originals and discards {n} edited drafts."),
                    };
                    options = options.push(
                        container(label(warning).size(12)).padding([3, 8]),
                    );
                    if held.is_pending() && !held.response && held.websocket_frame().is_none() {
                        options = options.push(hline())
                            .push(item("Forward and intercept response", q.command(A::ShowResponse)));
                    }
                    return options.width(260).into();
                }
                if let Some((name, command)) = self.saved_partner_action() {
                    options = options.push(item(name, command));
                }
                options.width(198).into()
            }
            Menu::Drop => {
                let all = item("Drop all", q.command(A::DropAll));
                let warning = match self.live_intercept_edit_count() {
                    0 => return all.width(152).into(),
                    1 => "Discards 1 edited draft.".to_owned(),
                    n => format!("Discards {n} edited drafts."),
                };
                column![all, container(label(warning).size(12)).padding([3, 8])]
                    .width(230)
                    .into()
            }
            Menu::Listeners => self.listener_panel(),
            Menu::Clear(_) => column![
                title("Clear history"),
                label("Clear the entire HTTP history view, including filtered rows? Project data, notes and other tools are unchanged."),
                row![space().width(Fill),btn("Cancel",M::Dismiss),primary("Clear history",send(A::Clear))].spacing(8),
            ].width(390).spacing(12).into(),
            Menu::Help => column![
                title("Intercept"),
                container(scrollable(column![
                    label("Drag a column divider to resize the queue. Right-click a divider to restore the default widths."),
                    label("Edit a pending HTTP request in Pretty or Raw. Both tabs share the same text and undo history. Right-click the row or editor and choose Capture response to forward the current request and pause its reply."),
                    label("The Direction column pairs a captured reply with its request number. Choose Show response in the event log to jump to a reply that is still held."),
                    label("A blue dot means Capture response is waiting for a reply. Orange means a message is ready for review. Hover over the tab to see request numbers and wait times. Turning Intercept off ends pending captures. Turning it back on starts a new session."),
                    label("Expand a field in Inspector and choose Edit. Apply updates the same draft as Pretty and Raw. Use Show edit to return to an unfinished field, or Undo in the editor to restore the previous value."),
                    label("In an archived Hex editor, enter a byte and press Enter or choose another cell to apply it. Esc cancels the unfinished byte. Undo and Redo step through applied edits."),
                    label("Preview shows your draft. Click Edit or press Enter to return to the editor. Revert restores the original message. Drop returns HTTP 403 or skips the WebSocket frame."),
                    label("WS rows show handshake requests or replies. Forward 101 to open the socket. WS frame rows show held messages with their payload for live review and editing."),
                    label("SSE rows show the opening of an event stream. Approve once before the first event. The stream then runs without further prompts."),
                    label("Forward uses your edits for a live HTTP message or text frame. For local service summaries and WebSocket openings, Edit copy changes only the exported copy. Forward all and switching Intercept off release the originals."),
                    label(format!("The queue holds up to {} messages or {} MiB (80% RAM budget) of message data. New messages that do not fit are rejected and counted in the event log. Forward or drop messages to free space.", Held::QUEUE_LIMIT, kibo::proxy::memory_guard::ram_budget_bytes() >> 20)),
                    label("By default there is no queue timeout. Closing a connection, stopping the listener or changing projects can end the wait."),
                    label(format!("Enable the optional {} second timeout under Proxy settings → Intercept queue. The toolbar counts down for timed messages. Unsent edits are discarded on timeout and the event log records the count.", Held::WAIT_LIMIT.as_secs())),
                    label("Press Enter to edit a saved copy. Forward saves edits to the project. Drop hides the row and discards pending edits."),
                    label(crate::platform::shortcut("In the Hex editor, press Ctrl+S to search for byte pairs such as 48 54 54 50. Enter or Ctrl+. finds the next match and Ctrl+, goes back. Click a byte to edit it.")),
                    label("For archived WebSocket messages, Forward saves an unsent Repeater draft. Drop dismisses the copy. Both keep the original history."),
                ].spacing(12).padding(Padding::ZERO.right(14))).height(iced::Length::Shrink))
                    .max_height((self.height / self.zoom - 164.).clamp(80., 570.)),
                row![space().width(Fill),primary("Close", M::Dismiss)]
            ].width(405).spacing(12).into(),
            Menu::More | Menu::ArchiveContext(_) => {
                if let Menu::ArchiveContext(revision) = kind
                    && (q.live().is_some() || revision != q.pending.revision() || q.pending.current().is_none())
                {
                    return btn("Selection changed", M::Dismiss).into();
                }
                let mut options = column![].spacing(2);
                if let Some(held) = self.traffic.intercept.live() {
                    let editing = self.traffic.intercept.live_editor(held.id).is_some();
                    options = if held.websocket_frame().is_some() {
                        let mut col = column![].spacing(2);
                        if held.is_editable() && !editing {
                            col = col.push(item("Edit message", send(A::LiveEdit(held.id))));
                        }
                        col.push(item("Send to Repeater", send(A::LiveDraft(held.id))))
                            .push(item("Copy URL", M::Copy(websocket_url(&held.entry.url))))
                            .push(item("Copy payload", M::Copy(q.frame_text(held.id).unwrap_or_default().to_owned())))
                            .push(item("Add notes", send(A::LiveNotes(held.id))))
                            .push(item("Inspector", M::Traffic(E::Inspector)))
                    } else {
                        let mut col = column![].spacing(2);
                        if held.is_editable() && !editing {
                            let edit = if held.edits_copy_only() { "Edit copy" } else { "Edit message" };
                            col = col.push(item(edit, send(A::LiveEdit(held.id))));
                        }
                        col.push(item("Send to Repeater",send(A::LiveDraft(held.id))))
                            .push(item("Send to Intruder", self.intruder_shortcut()))
                            .push(item("Copy URL", M::Copy(q.live_url(held))))
                            .push(item("Copy message", M::Copy(self.traffic.intercept.live_text(held.id).map(str::to_owned).unwrap_or_else(|| held.live_text()))))
                            .push(item("Add notes", send(A::LiveNotes(held.id))))
                            .push((!held.response).then(||item("Don't intercept requests…",menu(Menu::Exclude(held.id)))))
                            .push(item("Inspector", M::Traffic(E::Inspector)))
                    }.push(hline());
                } else if let Some(row) = q.current_frame() {
                    if row.editor.is_some() || row.hex.is_some() {
                        options = options.push(item("Preview", row.action(FrameAction::Preview)));
                    } else if row.message.frame.opcode == 1 {
                        options = options.push(item("Edit local copy", row.action(FrameAction::Edit)));
                    }
                    if row.can_edit_hex() {
                        options = options.push(item("Edit hex", row.action(FrameAction::OpenHex)));
                    }
                    if row.message.edited() {
                        options = options.push(item("Revert changes", row.action(FrameAction::Revert)));
                    }
                    options = options.push(item("Send to Repeater", self.repeater_shortcut()))
                        .push(item("Copy URL", M::Copy(row.message.url.clone())))
                        .push(item("Copy message", M::Copy(row.message.text().to_owned())))
                        .push(item("Notes", row.action(FrameAction::Notes)))
                        .push(hline());
                } else if let Some(id) = q.current() {
                    if let Some(command) = self.archive_field_command(id) {
                        options = options.push(item("Show pending edit", command));
                    }
                    if let Some((name, command)) = self.saved_partner_action() {
                        options = options.push(item(name, command)).push(hline());
                    }
                    let response = q.pending.is_response(id);
                    let editing = q.editor(id, response).is_some() || q.http_hex().is_some();
                    if editing {
                        options = options.push(item("Preview", send(A::Preview(id, response))));
                    }
                    if q.editor(id, response).is_none() {
                        options = options.push(item("Edit local copy", send(A::Edit)));
                    }
                    if q.http_hex().is_none() {
                        options = options.push(item("Edit hex", send(A::OpenHex(id, response))));
                    }
                    if q.changed_http(id, &self.project.entries[id], response) {
                        options = options.push(item("Revert changes", send(A::Revert)));
                    }
                    options=options.push(item("Send to Repeater", self.repeater_shortcut()))
                        .push(item("Send to Intruder", self.intruder_shortcut()))
                        .push(item("Copy URL",M::Traffic(E::CopyUrls)))
                        .push((!editing).then(||item("Message actions",M::Toggle(Popup::Message(self.intercept_response())))))
                        .push(hline());
                }
                if let Some(key) = q.tool_key() {
                    options = options
                        .push(item("Send to Comparer", send(A::Transfer(key, super::Destination::Comparer(None)))))
                        .push(item("Send to Decoder", send(A::Transfer(key, super::Destination::Decoder))))
                        .push(self.compare_intercept_edit().map(|command| item("Compare with original", command)))
                        .push(hline());
                }
                for (label, command) in self.intercept_item_actions() {
                    options = options.push(item(label, command));
                }
                if matches!(kind, Menu::ArchiveContext(_)) {
                    return options.into();
                }
                if self.project.entries.iter().any(|entry| !entry.websocket_only()) {
                    options=options.push(item("Review HTTP history",send(A::LoadHistory)));
                }
                let options = options
                    .push(item("Proxy listeners",menu(Menu::Listeners)))
                    .push(item("Proxy settings",settings::Page::Proxy.open())).width(225);
                container(scrollable(options).height(iced::Length::Shrink))
                    .max_height((self.height / self.zoom - 96.).max(120.))
                    .width(242)
                    .into()
            }
        }
    }

    fn show_scope_logging_notice(&self) -> bool {
        !self.traffic.intercept.logging_notice_dismissed
            && self.project.proxy_logging == ProxyLogging::InScope
            && self.project.scope.has_enabled_include()
    }

    pub(crate) fn intercept_banner_height(&self) -> f32 {
        let count = u8::from(self.settings.running_ports().next().is_none())
            + u8::from(self.show_scope_logging_notice());
        f32::from(count) * (BANNER_HEIGHT + BANNER_TOP)
    }

    fn intercept_table_height(&self, count: usize) -> f32 {
        let available = (self.workspace_height()
            - 222.
            - self.intercept_banner_height()
            - if count > PAGE { 26. } else { 0. })
        .max(180.);
        let mut preferred = available * 0.5 - 27.;
        if available < 360. {
            // Keep room for the editor footer on small windows with short queues.
            preferred = preferred.min(count.max(3) as f32 * 20.);
        }
        self.traffic
            .sizes
            .intercept_height
            .unwrap_or(preferred)
            .clamp(40., (available - 162.).max(40.))
    }

    pub(super) fn intercept_view(&self) -> View<'_> {
        let q = &self.traffic.intercept;
        let current = q.current();
        let live = q.live();
        let enabled = live.map_or_else(|| self.intercept_waiting(), Held::is_pending);

        let width = self.width / self.zoom;
        let w = button_width(width);
        let mut body = column![].width(Fill).height(Fill);
        if self.settings.running_ports().next().is_none() {
            body = body.push(
                container(
                    paper(
                        row![
                            glyph("\u{e946}", "ⓘ", 17.),
                            label("No proxy listeners are currently running"),
                            control(
                                container(bold("Enable")).center_x(86),
                                self.enable_listeners_message(),
                                HEAD
                            )
                            .padding([3, 0])
                        ]
                        .spacing(16)
                        .align_y(Center),
                        SELECTED,
                    )
                    .center_x(Fill)
                    .center_y(BANNER_HEIGHT),
                )
                .padding(Padding::ZERO.top(BANNER_TOP).left(10).right(10)),
            );
        }
        if self.show_scope_logging_notice() {
            let dismiss = control(
                container(label("×")).center_x(30),
                send(A::DismissLoggingNotice),
                CLEAR,
            )
            .padding([3, 0]);
            body = body.push(
                container(
                    paper(
                        row![
                            glyph("\u{e946}", "ⓘ", 17.),
                            label("Logging of out-of-scope Proxy traffic is disabled").width(Fill),
                            control(
                                container(bold("Re-enable")).center_x(86),
                                M::Settings(settings::Event::ProxyLogging(ProxyLogging::All)),
                                HEAD,
                            )
                            .padding([3, 0]),
                            tooltip(
                                dismiss,
                                paper(label("Hide this notice"), HEAD).padding(5),
                                tooltip::Position::Bottom,
                            ),
                        ]
                        .spacing(8)
                        .padding([0, 8])
                        .align_y(Center),
                        SELECTED,
                    )
                    .width(Fill)
                    .center_y(BANNER_HEIGHT),
                )
                .padding(Padding::ZERO.top(BANNER_TOP).left(10).right(10)),
            );
        }
        let on = q.enabled;
        let toggle = flat(
            row![
                canvas(Switch(on)).width(16).height(12),
                bold(if on { "Intercept on" } else { "Intercept off" }).style(
                    move |theme: &iced::Theme| text::Style {
                        color: Some(if on {
                            on_accent(theme.palette().primary)
                        } else {
                            theme.palette().text
                        })
                    }
                )
            ]
            .spacing(9)
            .align_y(Center),
            Some(send(A::Toggle)),
            if on { ACCENT } else { HEAD },
            w,
        );
        let address = live
            .map(|item| item.entry.as_ref())
            .or_else(|| current.map(|i| &self.project.entries[i]))
            .map(|e| {
                if let Some(frame) = live.filter(|item| item.websocket_frame().is_some()) {
                    return frame_status(
                        &websocket_url(&e.url),
                        if frame.response {
                            kibo::websocket::Direction::Incoming
                        } else {
                            kibo::websocket::Direction::Outgoing
                        },
                    );
                }
                let summary = match live {
                    Some(item) => q.live_summary(item),
                    None => HttpSummary::new(e, current.and_then(|i| q.draft(i, false)), None),
                };
                let ip = e
                    .server_ip
                    .filter(|_| summary.url.origin() == e.url.origin())
                    .map(|ip| format!("  [{ip}]"))
                    .unwrap_or_default();
                format!(
                    "{} {}://{}:{}{ip}",
                    match (
                        live.is_some_and(Held::is_websocket_upgrade),
                        self.intercept_response()
                    ) {
                        (true, false) => "WebSocket opening to",
                        (true, true) => "WebSocket reply from",
                        (false, true) if live.is_some_and(Held::is_event_stream) =>
                            "Event stream from",
                        (false, true) => "Response from",
                        (false, false) => "Request to",
                    },
                    summary.url.scheme(),
                    summary.url.host_str().unwrap_or(""),
                    summary.url.port_or_known_default().unwrap_or(80)
                )
            })
            .or_else(|| q.current_frame().map(archived::Row::status))
            .unwrap_or_default();
        let browser = M::Toggle(Popup::Browser);
        let keys = &self.settings.store.current.hotkeys;
        let hint = |view, name, caption| {
            tooltip(
                view,
                paper(label(keys.hint(name, caption)), HEAD).padding(5),
                tooltip::Position::Bottom,
            )
            .delay(iced::time::Duration::from_millis(450))
        };
        let forward_hint = if live.is_some_and(Held::edits_copy_only) {
            "Forward the original message"
        } else {
            "Forward the displayed message"
        };
        let toggle_hint = if self.awaiting_intercept_response() {
            "Turn Intercept off and stop waiting for pending responses"
        } else {
            "Toggle message interception"
        };
        let mut tools = row![
            hint(toggle, "Toggle interception on/off", toggle_hint),
            hint(
                split(true, enabled, w, q),
                "Forward intercepted message",
                forward_hint
            ),
            hint(
                split(false, enabled, w, q),
                "Drop intercepted message",
                "Drop the displayed message"
            )
        ]
        .align_y(Center)
        .spacing(10);
        tools = if let Some(held) = live {
            let now = std::time::Instant::now();
            let seconds = held.seconds_remaining(now);
            let mut caption = format!("{} live", q.held.len());
            let mut detail = if let Some(left) = seconds {
                caption.push_str(&format!(" · {left}s"));
                format!("Selected message has {left} s left. Edits are discarded on timeout.")
            } else {
                "Waiting for Forward or Drop. No queue timeout for this message.".to_owned()
            };
            let next = q
                .held
                .iter()
                .filter(|item| item.id != held.id)
                .filter_map(|item| item.seconds_remaining(now))
                .min();
            if let Some(left) = next {
                detail.push_str(&format!(" Another message expires in {left} s."));
            }
            let ram_budget = crate::resources::memory()
                .map(|(_, total)| {
                    total.saturating_mul(kibo::proxy::memory_guard::RAM_BUDGET_PERCENT) / 100
                })
                .unwrap_or_else(kibo::proxy::memory_guard::ram_budget_bytes);
            detail.push_str(&format!(
                "\nQueue usage  {} of {} messages · {:.1} of {} MiB",
                q.held.len(),
                Held::QUEUE_LIMIT,
                q.queued_bytes as f64 / 1_048_576.,
                ram_budget >> 20
            ));
            let urgent = seconds.into_iter().chain(next).any(|left| left <= 15)
                || q.held.len() >= Held::QUEUE_LIMIT
                || (q.queued_bytes as u64) >= ram_budget;
            tools.push(tooltip(
                label(caption)
                    .size(12)
                    .tone(if urgent { ORANGE } else { ACCENT }),
                paper(label(detail), HEAD).padding(6),
                tooltip::Position::Bottom,
            ))
        } else if q.current_frame().is_some() {
            tools.push(label("Saved WebSocket").size(12).tone(ACCENT))
        } else if current.is_some() {
            tools.push(label("Saved copy").size(12).tone(ACCENT))
        } else if let Some(text) = self.settings.intercept_listener_label(width < 980.) {
            tools.push(link(text, menu(Menu::Listeners)))
        } else {
            tools.push(link("Proxy listeners", menu(Menu::Listeners)))
        };
        if self.awaiting_intercept_response() && width >= 980. {
            tools = tools.push(tooltip(
                label(format!("{} awaiting response", q.captures.len()))
                    .size(12)
                    .tone(ACCENT),
                paper(label(self.intercept_wait_details()), HEAD).padding(5),
                tooltip::Position::Bottom,
            ));
        }
        if width >= 980. {
            if let Some(held) = live
                && held.is_editable()
                && q.live_editor(held.id).is_none()
            {
                tools = tools.push(control(
                    row![
                        glyph("\u{e70f}", "✎", 14.),
                        label(if held.edits_copy_only() {
                            "Edit copy"
                        } else {
                            "Edit"
                        })
                    ]
                    .spacing(5)
                    .align_y(Center),
                    send(A::LiveEdit(held.id)),
                    CLEAR,
                ));
            } else if let Some(id) = current
                && q.draft(id, self.intercept_response()).is_none()
            {
                tools = tools.push(control(
                    row![glyph("\u{e70f}", "✎", 14.), label("Edit copy")]
                        .spacing(5)
                        .align_y(Center),
                    send(A::Edit),
                    CLEAR,
                ));
            }
        }
        let address = if width < 1100. {
            String::new()
        } else {
            address
        };
        tools = tools
            .push(
                container(label(address).wrapping(text::Wrapping::None))
                    .clip(true)
                    .width(Fill)
                    .align_x(iced::Right),
            )
            .push(flat(
                row![glyph("\u{e774}", "◎", 15.), bold("Open browser")]
                    .spacing(8)
                    .align_y(Center),
                Some(browser.clone()),
                HEAD,
                144.,
            ))
            .push(control(glyph("\u{e897}", "?", 20.), menu(Menu::Help), CLEAR).padding(0))
            .push(control(label("⋮").size(20), menu(Menu::More), CLEAR).padding([0, 3]));
        body = body.push(
            paper(tools, BG)
                .padding(Padding::new(20.).top(22).bottom(19))
                .width(Fill),
        );
        if let Some(item) = live {
            return self.live_intercept_view(body, item, width);
        }
        let Some(selected) = q.pending.current() else {
            let mut idle=column![
                canvas(Lights).width(109).height(77),
                space().height(14),
                bold(if q.enabled {"Intercept is on"} else {"Intercept is off"}).size(21),
                (!q.captures.is_empty()).then(|| {
                    let text = match q.captures.as_slice() {
                        [one] => format!("Waiting for the response to request #{}", one.request_id),
                        many => format!("Waiting for {} responses", many.len()),
                    };
                    label(text).tone(ACCENT)
                }),
                label(if q.enabled {
                    "Local HTTP requests, responses, event streams and WebSocket traffic that match the rules will wait here for Forward or Drop."
                } else {
                    "Turn on Intercept to pause local HTTP requests and responses that match the rules in Proxy settings."
                }).center().width(Fill),
                row![link("Learn more",menu(Menu::Help)),primary("Open browser",browser)].align_y(Center).spacing(22)
            ].align_x(Center).spacing(15).max_width(520);
            if self
                .project
                .entries
                .iter()
                .any(|entry| !entry.websocket_only())
            {
                idle = idle.push(link("Review HTTP history", send(A::LoadHistory)));
            }
            return body
                .push(
                    paper(container(idle).padding(12).center(Fill), BG)
                        .width(Fill)
                        .height(Fill),
                )
                .into();
        };
        let columns = table::columns(width, q.column_widths);
        let items = q.pending.rows();
        let count = items.len();
        let height = self.intercept_table_height(count);
        let list = table::rows(q.table.visible(count, height), count, height, |index| {
            let item = items[index];
            let context = send(A::ArchiveContext(item, q.pending.revision()));
            let i = match item {
                Item::Frame(id) => {
                    let row = q.saved[&id].table_row(&self.project, &columns, item == selected);
                    return mouse_area(row).on_right_press(context).into();
                }
                Item::Http(i) => i,
            };
            let entry = &self.project.entries[i];
            let response = q.pending.is_response(i);
            let request = q
                .draft(i, false)
                .filter(|_| q.changed_http(i, entry, false));
            let reply = q.draft(i, true).filter(|_| q.changed_http(i, entry, true));
            let encoding = q.http_encoding(i, entry, response);
            let length = if response {
                reply.map_or_else(|| entry.response_len(), |s| encoding.byte_len(s))
            } else {
                encoding.byte_len(request.unwrap_or(&entry.request))
            };
            let row = intercept_row(
                &columns,
                QueueMessage {
                    time: &entry.time,
                    summary: HttpSummary::new(entry, request, reply),
                    response,
                    request_id: None,
                    length: length.to_string(),
                    kind: RowKind::Http,
                    edited: request.is_some()
                        || reply.is_some()
                        || self.pending_archive_side(i).is_some(),
                },
                item == selected,
                entry.highlight,
                send(A::Select(i)),
            );
            mouse_area(row).on_right_press(context).into()
        });
        // Balance the full table (header included) against the message pane.
        body = body
            .push(
                q.table
                    .navigation(count, height, |i| send(A::Navigate(items[i]))),
            )
            .push(hline())
            .push(table::column_header(columns))
            .push(list)
            .push(divider(Part::Intercept, height, false));
        let id = match selected {
            Item::Http(id) => id,
            Item::Frame(id) => return self.archived_view(body, &q.saved[&id]),
        };
        let (pane_width, inspector) = self.message_layout();
        let response = self.intercept_response();
        let preview = || {
            self.panes[usize::from(response)].view(
                response,
                pane_width,
                message_view::Layout::Columns,
                false,
                self.height / self.zoom < 680.,
            )
        };
        let request: View<'_> = if let Some(draft) = q.edits.get(&(id, response)) {
            let side = if response { "Response" } else { "Request" };
            let target = Target::Http(id, response);
            let header = row![
                title(side),
                (pane_width > 540.).then(|| label(if draft.preview {
                    "Preview · local copy"
                } else {
                    "Local copy"
                })
                .tone(ACCENT)),
                (!draft.preview && draft.hex.is_none() && pane_width > 860.)
                    .then(
                        || label(crate::platform::shortcut("Ctrl+S to search in editor")).size(12)
                    ),
                space().width(Fill),
                self.compare_intercept_edit()
                    .filter(|_| pane_width > 660.)
                    .map(|command| btn("Compare", command)),
                if draft.preview {
                    btn("Edit copy", send(A::Edit))
                } else {
                    btn("Preview", send(A::Preview(id, response)))
                },
                btn("Revert", send(A::Revert)),
                if let Some(command) = self.archive_field_command(id) {
                    primary("Review edit", command)
                } else {
                    primary("Save copy", send(A::SaveCopy))
                }
            ]
            .spacing(8)
            .align_y(Center)
            .padding([5, 9]);
            let input = if draft.preview {
                preview().map(move |message| match message {
                    M::Pane(_, message_view::Action::Mode(mode)) => send(A::HttpMode(target, mode)),
                    other => other,
                })
            } else {
                self.http_editor(draft, target, response, pane_width)
            };
            column![header, hline(), input]
                .width(Fill)
                .height(Fill)
                .into()
        } else {
            preview()
        };
        body.push(self.intercept_inspector(request, inspector.is_none()))
            .into()
    }

    fn intercept_inspector<'a>(&'a self, request: View<'a>, closed: bool) -> View<'a> {
        let request = if closed {
            row![
                request,
                control(glyph("\u{e8a1}", "ⓘ", 16.), M::Traffic(E::Inspector), BG).height(Fill)
            ]
            .into()
        } else {
            request
        };
        self.with_inspector(request)
    }
}

pub(crate) fn button_width(width: f32) -> f32 {
    ((width - 385.) / 3.).clamp(105., 174.)
}

fn flat<'a>(content: impl Into<View<'a>>, msg: Option<M>, color: Color, width: f32) -> View<'a> {
    button(container(content).center_x(Fill).center_y(24))
        .width(width)
        .padding(0)
        .on_press_maybe(msg)
        .style(move |theme, status| {
            let active = color == ACCENT || color == ORANGE;
            let bg = if status == button::Status::Hovered && !active {
                SELECTED
            } else {
                color
            };
            button::Style {
                background: Some(surface(theme, bg).into()),
                text_color: if active {
                    on_accent(surface(theme, bg))
                } else if status == button::Status::Disabled {
                    Color::from_rgb8(134, 134, 134)
                } else {
                    theme.palette().text
                },
                border: iced::Border::default().rounded(3),
                ..Default::default()
            }
        })
        .into()
}

fn split<'a>(forward: bool, active: bool, width: f32, q: &Queue) -> View<'a> {
    let (caption, action, more) = if forward {
        ("→   Forward", A::Forward, Menu::Forward)
    } else {
        ("Drop", A::Drop, Menu::Drop)
    };
    let bg = if forward && active { ORANGE } else { HEAD };
    paper(
        row![
            flat(
                bold(caption).style(move |theme: &iced::Theme| text::Style {
                    color: Some(if !active {
                        Color::from_rgb8(134, 134, 134)
                    } else if forward {
                        WHITE
                    } else {
                        theme.palette().text
                    })
                }),
                active.then(|| q.command(action)),
                bg,
                width - 31.
            ),
            bar(if forward && active { WHITE } else { LINE }, 1, 24),
            flat(
                glyph("\u{e70d}", "⌄", 13.).tone(if active && forward { WHITE } else { INK }),
                active.then(|| menu(more)),
                bg,
                30.
            ),
        ],
        bg,
    )
    .width(width)
    .into()
}

struct Switch(bool);
impl canvas::Program<M> for Switch {
    type State = ();
    fn draw(
        &self,
        _: &(),
        r: &iced::Renderer,
        theme: &iced::Theme,
        b: iced::Rectangle,
        _: iced::mouse::Cursor,
    ) -> Vec<canvas::Geometry> {
        let mut f = canvas::Frame::new(r, b.size());
        let stroke = canvas::Stroke::default()
            .with_color(if self.0 {
                on_accent(theme.palette().primary)
            } else {
                theme.palette().text
            })
            .with_width(1.3);
        f.stroke(
            &canvas::Path::rounded_rectangle(Point::new(1., 1.5), Size::new(14., 9.), 4.5.into()),
            stroke.clone(),
        );
        f.stroke(
            &canvas::Path::circle(Point::new(if self.0 { 10.7 } else { 5.5 }, 6.), 2.1),
            stroke,
        );
        vec![f.into_geometry()]
    }
}

struct Lights;
impl canvas::Program<M> for Lights {
    type State = ();
    fn draw(
        &self,
        _: &(),
        r: &iced::Renderer,
        theme: &iced::Theme,
        b: iced::Rectangle,
        _: iced::mouse::Cursor,
    ) -> Vec<canvas::Geometry> {
        let mut f = canvas::Frame::new(r, b.size());
        for (x, y, u, v) in [
            (2., 6., 24., 22.),
            (84., 6., 107., 22.),
            (2., 62., 24., 50.),
            (84., 62., 107., 50.),
        ] {
            f.stroke(
                &canvas::Path::line(Point::new(x, y), Point::new(u, v)),
                canvas::Stroke::default()
                    .with_width(3.4)
                    .with_color(surface(theme, LINE)),
            );
        }
        f.fill_rectangle(
            Point::new(52., 56.),
            Size::new(5., 20.),
            Color::from_rgb8(207, 207, 207),
        );
        f.translate(iced::Vector::new(54., 34.));
        f.rotate(-8f32.to_radians());
        f.fill(
            &canvas::Path::rounded_rectangle(Point::new(-17., -32.), Size::new(34., 60.), 6.into()),
            theme.palette().primary,
        );
        f.fill(
            &canvas::Path::rounded_rectangle(
                Point::new(-12., -28.),
                Size::new(25., 52.),
                4.5.into(),
            ),
            surface(theme, Color::from_rgb8(202, 218, 240)),
        );
        f.fill(
            &canvas::Path::circle(Point::new(0.5, -14.5), 7.5),
            Color::from_rgb8(159, 180, 204),
        );
        f.fill(
            &canvas::Path::circle(Point::new(0.5, 9.5), 7.5),
            Color::from_rgb8(63, 176, 78),
        );
        vec![f.into_geometry()]
    }
}
fn frame_status(url: &str, direction: kibo::websocket::Direction) -> String {
    use kibo::websocket::Direction;
    let prefix = match direction {
        Direction::Outgoing => "WebSockets message to",
        Direction::Incoming => "WebSockets message from",
        Direction::Other => "WebSockets message",
    };
    let short = url.split_once('?').map_or(url, |(address, _)| address);
    format!("{prefix} {short}")
}

fn frame_direction(response: bool) -> &'static str {
    if response {
        "←  To client"
    } else {
        "→  To server"
    }
}

fn url_cell(url: String, width: u16) -> View<'static> {
    use iced::advanced::text::{self, Paragraph};
    let room = f32::from(width) - 12.;
    if url.len() as f32 * 14. <= room {
        return cell(url, width, 20).into();
    }
    // Shape only a bounded prefix of long URLs, using the same font as cell().
    let prefix = &url[..url.floor_char_boundary(url.len().min(2048))];
    let paragraph = <iced::Renderer as text::Renderer>::Paragraph::with_text(text::Text {
        content: prefix,
        bounds: Size::new(f32::INFINITY, 20.),
        size: 13.5.into(),
        line_height: text::LineHeight::Absolute(20.0.into()),
        font: FACE,
        align_x: text::Alignment::Left,
        align_y: iced::alignment::Vertical::Top,
        shaping: text::Shaping::Advanced,
        wrapping: text::Wrapping::None,
    });
    if prefix.len() == url.len() && paragraph.min_width() <= room {
        return cell(url, width, 20).into();
    }
    let end = paragraph
        .hit_test(Point::new(room - 20., 10.))
        .map_or(prefix.len(), |hit| hit.cursor());
    let short = format!("{}…", &prefix[..prefix.floor_char_boundary(end)]);
    tooltip(
        cell(short, width, 20),
        paper(label(prefix.to_owned()), HEAD)
            .max_width(560)
            .max_height(160)
            .clip(true)
            .padding(6),
        tooltip::Position::Bottom,
    )
    .delay(iced::time::Duration::from_millis(450))
    .into()
}

struct QueueMessage<'a> {
    time: &'a str,
    summary: HttpSummary<'a>,
    response: bool,
    request_id: Option<u64>,
    length: String,
    kind: RowKind,
    edited: bool,
}

fn intercept_row(
    columns: &[(&'static str, u16)],
    message: QueueMessage<'_>,
    selected: bool,
    mark: Option<kibo::core::Highlight>,
    action: M,
) -> View<'static> {
    let QueueMessage {
        time,
        summary,
        response,
        request_id,
        length,
        kind,
        edited,
    } = message;
    let frame = kind == RowKind::WebSocketFrame;
    let protocol = match kind {
        RowKind::Http => "HTTP",
        RowKind::WebSocketUpgrade => "WS",
        RowKind::WebSocketFrame => "WS",
        RowKind::EventStream => "SSE",
    };
    let time = super::table::display_time(time);
    let values = [
        time,
        if edited {
            format!("{protocol} *")
        } else {
            protocol.into()
        },
        match (response, request_id) {
            _ if frame => frame_direction(response).into(),
            (true, Some(id)) => format!("←  Reply to #{id}"),
            (false, Some(id)) => format!("→  Request #{id}"),
            (true, None) => "←  Response".into(),
            (false, None) => "→  Request".into(),
        },
        if frame {
            String::new()
        } else {
            summary.method.to_owned()
        },
        if frame {
            websocket_url(&summary.url)
        } else {
            summary.url.to_string()
        },
        if response && !frame && summary.status != 0 {
            summary.status.to_string()
        } else {
            String::new()
        },
        length,
    ];
    queue_row(columns, values, selected, mark, action)
}

fn queue_row(
    columns: &[(&'static str, u16)],
    values: [String; 7],
    selected: bool,
    mark: Option<kibo::core::Highlight>,
    action: M,
) -> View<'static> {
    let mut line = row![].height(20).align_y(Center).spacing(super::split::GAP);
    for (&(name, weight), v) in columns.iter().zip(values) {
        let content = if name == "URL" {
            url_cell(v, weight)
        } else {
            cell(v, weight, 20).into()
        };
        line = line.push(content);
    }
    if mark.is_some() {
        return super::highlight::history_row(line, action, mark, selected, false).into();
    }
    control(line, action, CLEAR)
        .width(Fill)
        .padding(0)
        .style(move |theme, status| {
            let bg = if selected {
                Color::from_rgb8(202, 218, 240)
            } else if status == button::Status::Hovered {
                SELECTED
            } else {
                WHITE
            };
            button::Style {
                background: Some(surface(theme, bg).into()),
                text_color: theme.palette().text,
                border: iced::Border::default()
                    .width(if selected { 1. } else { 0. })
                    .color(surface(theme, ACCENT)),
                ..Default::default()
            }
        })
        .into()
}
