//! Review archived WebSocket payloads without changing the source capture.
use super::*;
use crate::traffic::frames::{direction, format_time, opcode};
use iced::widget::column;
use kibo::websocket::{Direction, FrameIndex, SavedMessage};

pub(super) struct Row {
    id: usize,
    pub(super) message: SavedMessage,
    pub(super) editor: Option<text_editor::Content>,
    pub(super) hex: Option<hex_view::HexView>,
    hex_history: hex_view::History,
    pub(super) history: EditorKeys,
    note: Option<text_editor::Content>,
}

#[derive(Clone, Debug)]
pub(crate) enum FrameAction {
    Select,
    Edit,
    OpenHex,
    Hex(hex_view::Action),
    Input(text_editor::Action),
    Key(Command),
    Preview,
    Revert,
    Repeater,
    Notes,
    Note(text_editor::Action),
    Color(Option<kibo::core::Highlight>),
}
use FrameAction as F;

impl Row {
    pub(super) fn new(id: usize, message: SavedMessage) -> Self {
        Self {
            id,
            message,
            editor: None,
            hex: None,
            hex_history: Default::default(),
            history: EditorKeys::default(),
            note: None,
        }
    }

    pub(super) fn set_text(&mut self, text: String) {
        self.hex_history.invalidate_bytes();
        self.message.edit(text);
    }

    pub(super) fn action(&self, action: F) -> M {
        send(A::Frame(self.id, action))
    }

    pub(super) fn can_edit_hex(&self) -> bool {
        self.hex.is_none()
            && self.editor.is_none()
            && matches!(self.message.frame.opcode, 1 | 2)
            && !self.message.text().is_empty()
    }

    pub(super) fn pending_hex(&self) -> bool {
        self.hex.as_ref().is_some_and(hex_view::HexView::pending)
    }

    pub(super) fn table_row(
        &self,
        project: &kibo::Project,
        cols: &[(&'static str, u16)],
        selected: bool,
    ) -> View<'static> {
        let msg = &self.message;
        let frame = &msg.frame;
        let length = msg.payload_len();
        let values = [
            frame.time.map_or_else(String::new, format_time),
            if msg.edited() || self.pending_hex() {
                "WS *"
            } else {
                "WS"
            }
            .into(),
            match Direction::from_capture(&frame.direction) {
                Direction::Outgoing => frame_direction(false),
                Direction::Incoming => frame_direction(true),
                Direction::Other => frame.direction.as_str(),
            }
            .into(),
            String::new(),
            msg.url.clone(),
            String::new(),
            length.to_string(),
        ];
        let mark = match msg.review_source(project) {
            Some(key) => project
                .frame_review(key)
                .and_then(|review| review.highlight()),
            None => msg.review.highlight(),
        };
        queue_row(cols, values, selected, mark, self.action(F::Select))
    }

    pub(super) fn status(&self) -> String {
        frame_status(
            &self.message.url,
            Direction::from_capture(&self.message.frame.direction),
        )
    }
}

impl Queue {
    pub(in crate::traffic) fn before_frame_removal(
        &mut self,
        project: &kibo::Project,
        keys: &BTreeSet<FrameIndex>,
    ) {
        if !self.saved.is_empty() {
            SavedMessage::before_history_removal(
                self.saved.values_mut().map(|row| &mut row.message),
                project,
                keys,
            );
        }
    }

    pub(super) fn add_saved_frame(&mut self, message: SavedMessage) {
        let id = self.pending.add_frame();
        self.saved.insert(id, Row::new(id, message));
    }

    pub(super) fn current_frame(&self) -> Option<&Row> {
        match self.pending.current()? {
            Item::Frame(id) if self.live().is_none() => self.saved.get(&id),
            _ => None,
        }
    }

    pub(in crate::traffic) fn archived_inspector(&self) -> Option<View<'_>> {
        let message = &self.current_frame()?.message;
        let frame = &message.frame;
        Some(
            column![
                bold("WebSocket message"),
                label(message.url.as_str()),
                label(direction(&frame.direction)),
                label(format!("Opcode  {}", opcode(frame.opcode))),
                label(format!("Original length  {} bytes", frame.payload_len())),
                match message.encoding() {
                    kibo::websocket::PayloadEncoding::Latin1 =>
                        Some(label("Raw uses Latin-1. Hex shows the original bytes.")),
                    kibo::websocket::PayloadEncoding::Base64 =>
                        Some(label("Raw uses Base64. Hex shows the decoded bytes.")),
                    kibo::websocket::PayloadEncoding::Utf8 => None,
                },
                message
                    .edited()
                    .then(|| label(format!("Draft length  {} bytes", message.payload_len()))),
                frame.time.map(|time| label(format_time(time))),
                frame
                    .connection_id
                    .map(|id| label(format!("WebSocket ID  {id}"))),
                frame
                    .listener_port
                    .map(|port| label(format!("Listener port  {port}"))),
                (!message.review.notes.is_empty()).then(|| {
                    column![bold("Notes"), label(message.review.notes.as_str())].spacing(4)
                }),
            ]
            .spacing(7)
            .padding(9)
            .width(Fill)
            .into(),
        )
    }

    pub(in crate::traffic) fn archived_editor(&self) -> Option<(usize, &text_editor::Content)> {
        let row = self.current_frame()?;
        Some((row.id, row.editor.as_ref()?))
    }

    pub(crate) fn repeater_command(&self) -> M {
        if let Some(item) = self.live() {
            return send(A::LiveDraft(item.id));
        }
        if let Some(frame) = self.current_frame() {
            return frame.action(F::Repeater);
        }
        match self.current() {
            Some(id) => send(A::ArchiveDraft {
                id,
                revision: self.pending.revision(),
            }),
            None => M::Ignore,
        }
    }

    pub(crate) fn archived_notes(&self) -> Option<M> {
        Some(self.current_frame()?.action(F::Notes))
    }
}

impl App {
    pub(in crate::traffic) fn archived_notes_panel(&self) -> Option<View<'_>> {
        let row = self.traffic.intercept.current_frame()?;
        let id = row.id;
        let review = &row.message.review;
        let mut body = column![
            row![
                bold("Notes"),
                space().width(Fill),
                link("Close", M::Traffic(E::Notes(false)))
            ]
            .align_y(Center),
            hline(),
        ]
        .spacing(6)
        .padding(8);
        if row.message.review_source(&self.project).is_none() {
            body = body
                .push(label("This message was removed from WebSocket history. Its last notes are read only."))
                .push(scrollable(label(review.notes.as_str())).height(Fill));
        } else {
            let editor = crate::shortcuts::editor(row.note.as_ref()?, move |a| {
                send(A::Frame(id, F::Note(a)))
            })
            .font(FACE)
            .size(14)
            .id("intercept-frame-note")
            .height(Fill)
            .placeholder("Add notes to this WebSocket message");
            body = body
                .push(crate::traffic::highlight::choices_with_width(
                    review.highlight(),
                    20.,
                    move |mark| send(A::Frame(id, F::Color(mark))),
                ))
                .push(editor)
                .push(
                    label("Notes and highlights are saved in WebSocket history with the project.")
                        .size(12),
                );
        }
        Some(paper(body, BG).width(Fill).height(Fill).into())
    }

    pub(crate) fn archived_shortcut(&self, key: &str, alt: bool) -> Option<M> {
        let row = self.traffic.intercept.current_frame()?;
        if let Some(hex) = &row.hex {
            return Some(match (key, alt) {
                ("c", false) => M::Copy(hex.selected()),
                _ => M::Ignore,
            });
        }
        if let Some(editor) = &row.editor {
            return Some(match (key, alt) {
                ("c", false) => M::Copy(
                    crate::edit_menu::editor_selection(editor).unwrap_or_else(|| editor.text()),
                ),
                ("c", true) => M::Copy(message_view::pretty(row.message.text())),
                ("s", false) => self.traffic.intercept.command(A::Forward),
                ("a", false) => row.action(F::Input(text_editor::Action::SelectAll)),
                _ => M::Ignore,
            });
        }
        Some(crate::shortcuts::pane_text_command(
            key,
            alt,
            false,
            &self.panes[0],
            row.message.text(),
        ))
    }

    pub(super) fn review_frames(&mut self, keys: Vec<FrameIndex>) -> Task<M> {
        self.popup = None;
        let q = &mut self.traffic.intercept;
        let start = q.pending.rows().len();
        let total = keys.len();
        for key in keys {
            if let Some(message) = self.project.saved_message(key) {
                q.add_saved_frame(message);
            }
        }
        let added = q.pending.rows().len() - start;
        if added == 0 {
            self.status = "No saved WebSocket payloads in this selection.".into();
            return Task::none();
        }
        self.status =
            format!("Queued {added} of {total} saved WebSocket messages for local review.");
        self.go(Tab::Proxy, 0);
        self.sync_intercept_table()
    }

    pub(super) fn archived_action(&mut self, id: usize, event: F) -> Task<M> {
        let notes_visible = self.traffic.notes.open && !self.inspector_closed();
        if !self.intercept_page() || self.traffic.intercept.live().is_some() {
            return Task::none();
        }
        let q = &mut self.traffic.intercept;
        self.popup = None;
        if matches!(event, F::Select) {
            return if q.pending.select(Item::Frame(id)) {
                self.sync_intercept_table()
            } else {
                Task::none()
            };
        }
        if q.pending.current() != Some(Item::Frame(id)) {
            return Task::none();
        }
        let Some(row) = q.saved.get_mut(&id) else {
            return Task::none();
        };
        if matches!(event, F::Preview | F::Revert | F::Repeater) && row.pending_hex() {
            return self.review_archive_input(Target::Frame(id));
        }
        match event {
            F::Notes => {
                self.traffic.inspector_open = Some(true);
                self.traffic.notes.open = true;
                return operation::focus("intercept-frame-note");
            }
            F::Note(_) | F::Color(_) if notes_visible => {
                let Some(key) = row.message.review_source(&self.project) else {
                    return Task::none();
                };
                if row.message.refresh_review(&self.project) {
                    row.note = Some(text_editor::Content::with_text(&row.message.review.notes));
                    if matches!(event, F::Note(_)) {
                        return Task::none();
                    }
                }
                let review = &mut row.message.review;
                if let F::Note(action) = event {
                    let Some(content) = &mut row.note else {
                        return Task::none();
                    };
                    let edit = action.is_edit();
                    content.perform(action);
                    if !edit {
                        return Task::none();
                    }
                    review.notes = content.text();
                } else if let F::Color(color) = event {
                    review.color = color;
                    review.highlighted = color.is_some();
                }
                let changed = self.project.set_frame_review(key, review.clone());
                self.mark_dirty_if(changed);
            }
            F::OpenHex | F::Edit
                if row.can_edit_hex()
                    && (matches!(event, F::OpenHex) || row.message.frame.opcode == 2) =>
            {
                let bytes = row.message.payload().into_owned();
                if !bytes.is_empty() {
                    let mut hex = hex_view::HexView::new(bytes, &mut row.hex_history);
                    let task = hex.reveal();
                    row.hex = Some(hex);
                    self.panes[0].sync(None, "", self.width / self.zoom);
                    return task;
                }
            }
            F::Hex(action) => {
                let Some(hex) = &mut row.hex else {
                    return Task::none();
                };
                let (changed, task) = hex.update(action);
                if changed {
                    row.message.replace_payload(hex.bytes());
                    row.history.forget_history();
                    q.pending.invalidate();
                    q.search.invalidate();
                }
                return task;
            }
            F::Edit if row.message.frame.opcode == 1 && row.hex.is_none() => {
                q.search.invalidate();
                row.editor = Some(text_editor::Content::with_text(row.message.text()));
                return operation::focus("intercept-copy");
            }
            F::Input(action) => {
                if let Some(content) = &mut row.editor
                    && let Some(text) = editor::input(
                        &mut row.history,
                        content,
                        row.message.text(),
                        editor::typed(action, q.encode_frame),
                    )
                {
                    row.set_text(text);
                    q.search.invalidate();
                    q.pending.invalidate();
                }
            }
            F::Key(key) => {
                if let Some(content) = &mut row.editor
                    && let Some(text) =
                        editor::command(&mut row.history, content, row.message.text(), key)
                {
                    row.set_text(text);
                    q.search.invalidate();
                    q.pending.invalidate();
                }
            }
            F::Preview | F::Revert => {
                if matches!(event, F::Revert) {
                    row.message.revert();
                    row.history.forget_history();
                    row.hex_history = Default::default();
                    q.pending.invalidate();
                } else if let Some(hex) = row.hex.take() {
                    row.hex_history = hex.history;
                }
                row.editor = None;
                row.hex = None;
                self.panes[0].sync(None, "", self.width / self.zoom);
            }
            F::Repeater => {
                let copy = row.message.clone();
                self.save_socket_copy(copy, true);
            }
            _ => {}
        }
        Task::none()
    }

    pub(in crate::traffic) fn sync_archived_frame(&mut self) -> Option<Task<M>> {
        self.traffic.intercept.current_frame()?;
        self.sync_inspector_fields(None);
        self.sync_notes(None);
        let (width, _) = self.message_layout();
        let id = self.traffic.intercept.current_frame()?.id;
        let row = self.traffic.intercept.saved.get_mut(&id)?;
        if row.message.refresh_review(&self.project) {
            row.note = None;
        }
        if self.traffic.notes.open
            && row.message.review_source(&self.project).is_some()
            && row.note.is_none()
        {
            row.note = Some(text_editor::Content::with_text(&row.message.review.notes));
        }
        let pane = &mut self.panes[0];
        if row.editor.is_none() && row.hex.is_none() {
            let (changed, task) = pane.sync_frame_copy_async(
                row.id,
                row.message.text(),
                row.message.encoding(),
                width,
                0,
            );
            if changed {
                return Some(Task::batch([task, pane.restore_scroll(false)]));
            }
        }
        Some(Task::none())
    }

    pub(super) fn archived_view<'a>(&'a self, body: Column<'a, M>, current: &'a Row) -> View<'a> {
        let (pane_width, inspector) = self.message_layout();
        let mut tools = row![
            title("WebSocket"),
            (pane_width > 765.).then(|| label("Forward saves a local Repeater draft").tone(ACCENT)),
            space().width(Fill),
            self.compare_intercept_edit()
                .filter(|_| pane_width > 545.)
                .map(|command| btn("Compare", command)),
        ]
        .align_y(Center)
        .spacing(8)
        .padding([5, 9]);
        let content: View = if let Some(hex) = &current.hex {
            tools = tools.push(btn("Preview", current.action(F::Preview)));
            let id = current.id;
            hex.view(move |action| send(A::Frame(id, F::Hex(action))))
        } else if let Some(editor) = &current.editor {
            tools = tools.push(btn("Preview", current.action(F::Preview)));
            let id = current.id;
            self.intercept_editor(editor, None, false, Target::Frame(id), pane_width)
        } else {
            if current.message.frame.opcode == 1 {
                tools = tools.push(btn("Edit copy", current.action(F::Edit)));
            }
            if current.can_edit_hex() {
                tools = tools.push(btn("Edit hex", current.action(F::OpenHex)));
            } else if current.message.frame.opcode != 1 {
                tools = tools.push(label("Read only"));
            }
            self.panes[0].view(
                false,
                pane_width,
                message_view::Layout::Columns,
                false,
                self.height / self.zoom < 680.,
            )
        };
        if current.message.edited() {
            tools = tools.push(btn("Revert", current.action(F::Revert)));
        }
        body.push(
            self.intercept_inspector(
                column![tools, hline(), content]
                    .width(Fill)
                    .height(Fill)
                    .into(),
                inspector.is_none(),
            ),
        )
        .into()
    }
}
