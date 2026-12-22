//! Inspector edits are scoped to the current draft. A history row is never an edit target.
use super::*;
use crate::traffic::intercept::{InterceptEditor, Target};
use iced::{Color, widget::column};
use kibo::core::message_inspector::{Change, Group, decoded_value, set_protocol};
use kibo::editor_keys::{Command, Document, EditorKeys};

const NAME: &str = "field-name";
const VALUE: &str = "field-value";

// Only the expanded field owns these editors. A value refresh creates new IDs
// so a queued click or copy cannot select text in another message.
pub(super) struct FieldPreview {
    original: PreviewText,
    pub(super) decoded: PreviewText,
}

pub(super) struct PreviewText {
    id: Id,
    pub(super) text: text_editor::Content,
}

impl PreviewText {
    fn new(value: &str) -> Self {
        Self {
            id: Id::unique(),
            text: text_editor::Content::with_text(value),
        }
    }

    fn view(&self, width: f32) -> View<'_> {
        selection::value_editor(&self.text, width, |action| {
            M::Traffic(E::FieldPreview(self.id.clone(), action))
        })
    }

    fn copy(&self) -> M {
        M::Traffic(E::CopyFieldValue(self.id.clone()))
    }
}

impl FieldPreview {
    pub(super) fn new(value: &str) -> Self {
        Self {
            original: PreviewText::new(value),
            decoded: PreviewText::new(&decoded_value(value)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Owner {
    Repeater(usize),
    Intercept(InterceptEditor, bool),
}

impl Owner {
    fn focus_editor(self) -> Task<M> {
        operation::focus(match self {
            Self::Repeater(_) => "draft-editor",
            Self::Intercept(..) => "intercept-copy",
        })
    }
}

#[derive(Clone, Debug)]
pub enum FieldAction {
    Begin(usize, Option<usize>),
    Name(String),
    Value(String),
    History(&'static str, Command),
    Cancel,
    Apply,
    Delete,
    Move(bool),
    Protocol(bool),
}
use FieldAction as A;

pub(super) struct Form {
    section: usize,
    row: Option<usize>,
    reviewing: bool,
    name: String,
    value: String,
    name_history: EditorKeys,
    value_history: EditorKeys,
}

pub(in crate::traffic) struct FieldEdit {
    form: Form,
    error: Option<String>,
}

impl FieldEdit {
    pub(in crate::traffic) fn section(&self) -> usize {
        self.form.section
    }
}

fn record_input(history: &mut EditorKeys, text: &mut String, next: String) {
    history.record_change(text, text.chars().count(), &next, next.chars().count());
    *text = next;
}

impl App {
    pub(crate) fn inspector_form_key(&self, event: &iced::keyboard::Event) -> Option<Task<M>> {
        use iced::keyboard::{Event, Key, key::Named};
        let fields = &self.traffic.fields;
        fields.edit.as_ref()?;
        if self.popup.is_some() || self.inspector_closed() {
            return None;
        }
        let Event::KeyPressed { key, modifiers, .. } = event else {
            return None;
        };
        if *key == Key::Named(Named::Escape) && modifiers.is_empty() {
            return Some(Task::done(fields.send(A::Cancel)));
        }
        let Key::Character(key) = key.as_ref() else {
            return None;
        };
        if !modifiers.command() || modifiers.alt() {
            return None;
        }
        let command = match (key, modifiers.shift()) {
            ("z" | "Z", false) => Command::Undo,
            ("y" | "Y", false) | ("z" | "Z", true) => Command::Redo,
            _ => return None,
        };
        Some(Task::batch([NAME, VALUE].map(|id| {
            let message = fields.send(A::History(id, command));
            operation::is_focused(id).then(move |focused| {
                if focused {
                    Task::done(message.clone())
                } else {
                    Task::none()
                }
            })
        })))
    }

    pub(super) fn field_owner(&self) -> Option<Owner> {
        if self.tab == Tab::Repeater && !self.drafts.original && !self.socket_tab() {
            self.project.drafts.get(self.draft)?;
            return Some(Owner::Repeater(self.draft));
        }
        if self.intercept_page() {
            let (key, response) = self.traffic.intercept.http_editor_key()?;
            return Some(Owner::Intercept(key, response));
        }
        None
    }

    pub(in crate::traffic) fn inspector_field(&mut self, owner: Owner, action: A) -> Task<M> {
        if self.field_owner() != Some(owner) {
            return Task::none();
        };
        if matches!(
            action,
            A::Begin(..) | A::Delete | A::Move(_) | A::Protocol(_)
        ) && let Some(task) = self.review_active_field()
        {
            return task;
        }
        let f = &mut self.traffic.fields;
        if Some(owner) != f.owner {
            return Task::none();
        }
        f.error = None;
        match action {
            A::Begin(section, row) => {
                let Some(group) = f.group(section) else {
                    return Task::none();
                };
                let (name, value) = match row {
                    Some(index) if f.detail == Some((section, index)) => {
                        f.rows[section][index].clone()
                    }
                    None if group.supports_rows() => {
                        f.reset_detail();
                        Default::default()
                    }
                    _ => return Task::none(),
                };
                f.edit = Some(Form {
                    section,
                    row,
                    reviewing: false,
                    name,
                    value,
                    name_history: EditorKeys::default(),
                    value_history: EditorKeys::default(),
                });
                let id = if row.is_none() { NAME } else { VALUE };
                return operation::focus(id).chain(operation::select_all(id));
            }
            A::Name(next) => {
                if let Some(form) = &mut f.edit {
                    record_input(&mut form.name_history, &mut form.name, next);
                }
            }
            A::Value(next) => {
                if let Some(form) = &mut f.edit {
                    record_input(&mut form.value_history, &mut form.value, next);
                }
            }
            A::History(id, command) => {
                let Some(form) = &mut f.edit else {
                    return Task::none();
                };
                let (text, history) = match id {
                    NAME => (&mut form.name, &mut form.name_history),
                    VALUE => (&mut form.value, &mut form.value_history),
                    _ => return Task::none(),
                };
                let mut doc = Document {
                    text: std::mem::take(text),
                    caret: 0,
                };
                let changed = history.apply(command, &mut doc);
                *text = doc.text;
                if changed {
                    return operation::move_cursor_to_end(id);
                }
            }
            A::Cancel => {
                f.edit = None;
                return owner.focus_editor();
            }
            A::Apply | A::Delete | A::Move(_) | A::Protocol(_) => {
                let raw = match owner {
                    Owner::Repeater(id) => self.project.drafts.get(id).map(String::as_str),
                    Owner::Intercept(key, _) => self
                        .traffic
                        .intercept
                        .copy_content(key)
                        .map(|(_, text)| text),
                };
                let Some(raw) = raw else { return Task::none() };
                // Live replies cache only the headers. Apply changes to the
                // complete draft so the latest body survives a header edit.
                let (cached, shown) = match owner {
                    Owner::Intercept(key, true) if matches!(key.target, Target::Local(_)) => {
                        (&f.reply, message_view::sections(raw).0)
                    }
                    Owner::Intercept(_, true) => (&f.reply, raw),
                    _ => (&f.draft, raw),
                };
                if cached.as_deref() != Some(shown) {
                    return Task::none();
                }
                let result = match action {
                    A::Protocol(h2) if f.editable(1) => set_protocol(raw, h2),
                    A::Apply => {
                        let Some(form) = &f.edit else {
                            return Task::none();
                        };
                        let Some(group) = f.group(form.section) else {
                            return Task::none();
                        };
                        let change = match form.row {
                            Some(i) => Change::Update(i, &form.name, &form.value),
                            None => Change::Add(&form.name, &form.value),
                        };
                        group.change(raw, change)
                    }
                    A::Delete | A::Move(_) => {
                        let Some((section, i)) = f.detail else {
                            return Task::none();
                        };
                        let Some(group) = f.group(section) else {
                            return Task::none();
                        };
                        let change = if let A::Move(down) = action {
                            Change::Move(i, down)
                        } else {
                            Change::Delete(i)
                        };
                        group.change(raw, change)
                    }
                    _ => return Task::none(),
                };
                let next = match result {
                    Ok(text) => text,
                    Err(error) => {
                        f.error = Some(error.into());
                        return Task::none();
                    }
                };
                let moved = match (&action, f.detail) {
                    (A::Move(down), Some((s, i))) => Some((s, if *down { i + 1 } else { i - 1 })),
                    _ => None,
                };
                match owner {
                    Owner::Intercept(key, _) => {
                        if let Err(reason) = self.traffic.intercept.set_http_copy(key, next) {
                            f.error = Some(reason);
                            return Task::none();
                        }
                        f.reset_detail();
                    }
                    Owner::Repeater(_) => {
                        f.reset_detail();
                        self.store_draft_text(next, self.editors[0].cursor());
                        self.load_draft_view();
                    }
                }
                if let Some((s, i)) = moved {
                    self.sync_inspector_fields(self.message_selection());
                    self.traffic.fields.toggle_detail(s, i);
                }
                if matches!(action, A::Apply) {
                    return owner.focus_editor();
                }
            }
        }
        Task::none()
    }
}

impl Fields {
    fn intercept_field_owner(&self) -> Option<(Target, bool)> {
        let Owner::Intercept(key, response) = self.owner? else {
            return None;
        };
        let source = match key.target {
            Target::Local(id) => Source::Live(id),
            Target::Http(id, side) if side == response => Source::History(id),
            _ => return None,
        };
        (self.entry == Some(source)).then_some((key.target, response))
    }

    pub(in crate::traffic) fn pending_live_field(&self) -> Option<(u64, usize)> {
        let (Target::Local(id), section) = self.pending_intercept_field()? else {
            return None;
        };
        Some((id, section))
    }

    pub(in crate::traffic) fn pending_intercept_field(&self) -> Option<(Target, usize)> {
        let form = self.edit.as_ref()?;
        let (target, _) = self.intercept_field_owner()?;
        let changed = match form.row {
            Some(index) => {
                let (name, value) = self.rows[form.section].get(index)?;
                name != &form.name || value != &form.value
            }
            None => !form.name.is_empty() || !form.value.is_empty(),
        };
        changed.then_some((target, form.section))
    }

    pub(in crate::traffic) fn review_field(
        &mut self,
        target: Target,
        queue: &mut intercept::Queue,
    ) -> Option<usize> {
        let form = if self
            .pending_intercept_field()
            .is_some_and(|(owner, _)| owner == target)
        {
            self.edit.as_mut()?
        } else {
            &mut queue.field_edit(target)?.as_mut()?.form
        };
        form.reviewing = true;
        Some(form.section)
    }

    pub(super) fn review_view(&self) -> Option<View<'_>> {
        let form = self.edit.as_ref().filter(|form| form.reviewing)?;
        let (target, _) = self.intercept_field_owner()?;
        let owner = match target {
            Target::Local(id) => format!("Message #{id}"),
            Target::Http(id, false) => format!("Request #{}", id + 1),
            Target::Http(id, true) => format!("Response #{}", id + 1),
            Target::Frame(_) => return None,
        };
        let title = match form.row {
            Some(row) => {
                let (name, _) = self.rows[form.section].get(row)?;
                format!("{owner} · Row {} · {name}", row + 1)
            }
            None => format!("{owner} · New field"),
        };
        Some(
            column![
                bold(INSPECTOR_WIDGETS[form.section]),
                label(title).size(12).wrapping(text::Wrapping::None),
                self.form_view(form),
            ]
            .spacing(6)
            .padding(7)
            .into(),
        )
    }

    pub(super) fn suspend_field(&mut self, queue: &mut intercept::Queue) {
        let Some((target, _)) = self.pending_intercept_field() else {
            return;
        };
        let Some((_, response)) = self.intercept_field_owner() else {
            return;
        };
        let text = match target {
            Target::Local(id) if response => {
                queue.live_text(id).map(|s| message_view::sections(s).0)
            }
            Target::Local(id) => queue.live_text(id),
            Target::Http(id, side) => queue.draft_text(id, side),
            Target::Frame(_) => None,
        };
        let original = if response {
            self.reply.as_deref()
        } else {
            self.draft.as_deref()
        };
        if text.is_some()
            && text == original
            && let Some(slot) = queue.field_edit(target)
            && let Some(form) = self.edit.take()
        {
            *slot = Some(Box::new(FieldEdit {
                form,
                error: self.error.take(),
            }));
        }
    }

    pub(super) fn resume_field(&mut self, queue: &mut intercept::Queue) {
        let Some((target, _)) = self.intercept_field_owner() else {
            return;
        };
        let Some(saved) = queue.field_edit(target).and_then(Option::take) else {
            return;
        };
        let FieldEdit { form, error } = *saved;
        let Some(group) = self.group(form.section) else {
            return;
        };
        if let Some(row) = form.row {
            if row >= self.rows[form.section].len() {
                return;
            }
            self.toggle_detail(form.section, row);
        } else if !group.supports_rows() {
            return;
        }
        self.edit = Some(form);
        self.error = error;
    }

    // Bind the event at render time. A listener tick can replace the selected
    // message before Iced delivers a button press or an asynchronous focus check.
    pub(super) fn send(&self, action: A) -> M {
        self.owner.map_or(M::Ignore, |owner| {
            M::Traffic(E::InspectorField(owner, action))
        })
    }

    pub(super) fn reset_detail(&mut self) {
        self.detail = None;
        self.preview = None;
        self.edit = None;
        self.error = None;
    }

    pub(in crate::traffic) fn toggle_detail(&mut self, section: usize, row: usize) {
        let close = self.detail == Some((section, row));
        self.reset_detail();
        if !close && let Some((_, value)) = self.rows.get(section).and_then(|rows| rows.get(row)) {
            self.detail = Some((section, row));
            self.preview = Some(FieldPreview::new(value));
        }
    }

    pub(in crate::traffic) fn preview_text(
        &mut self,
        id: &Id,
    ) -> Option<&mut text_editor::Content> {
        let preview = self.preview.as_mut()?;
        [&mut preview.original, &mut preview.decoded]
            .into_iter()
            .find(|field| field.id == *id)
            .map(|field| &mut field.text)
    }

    pub(super) fn editable(&self, section: usize) -> bool {
        match self.owner {
            Some(Owner::Intercept(_, true)) => {
                section == 6 && self.reply.as_ref().is_some_and(|r| !r.is_empty())
            }
            Some(_) => {
                (1..=5).contains(&section) && self.draft.as_ref().is_some_and(|r| !r.is_empty())
            }
            None => false,
        }
    }

    fn group(&self, section: usize) -> Option<Group> {
        if !self.editable(section) {
            return None;
        }
        Some(match section {
            1 => Group::Attributes,
            2 => Group::Query,
            3 if self.form_body => Group::Form,
            3 if !self.rows[3].is_empty() => Group::Structured,
            4 => Group::Cookies,
            5 | 6 => Group::Headers,
            _ => return None,
        })
    }

    pub(super) fn protocol_row(&self) -> View<'_> {
        let mut bar = row![label("Protocol"), space().width(Fill)]
            .spacing(4)
            .align_y(Center);
        if self.editable(1) {
            for (h2, name) in [(false, "HTTP/1"), (true, "HTTP/2")] {
                let on = self.protocol.starts_with("HTTP/2") == h2;
                bar = bar.push(
                    control(
                        label(name),
                        self.send(A::Protocol(h2)),
                        if on { SELECTED } else { HEAD },
                    )
                    .padding([3, 6])
                    .on_press_maybe(
                        (!on && self.pending_intercept_field().is_none())
                            .then(|| self.send(A::Protocol(h2))),
                    ),
                );
            }
        } else {
            bar = bar.push(bold(&self.protocol));
        }
        bar.padding(6).into()
    }

    pub(super) fn field_detail(&self, section: usize, index: usize, width: f32) -> View<'_> {
        let Some(preview) = &self.preview else {
            return space().into();
        };
        let (name, _) = &self.rows[section][index];
        let mut body = column![
            bold(name),
            preview.original.view(width),
            row![
                link("Copy name", M::Copy(name.clone())),
                link("Copy value", preview.original.copy())
            ]
            .spacing(10),
            row![
                bold("URL-decoded"),
                space().width(Fill),
                link("Copy", preview.decoded.copy())
            ]
            .align_y(Center),
            preview.decoded.view(width)
        ]
        .spacing(5);
        if let Some(group) = self.group(section)
            && self.edit.is_none()
        {
            let mut controls =
                row![btn("Edit", self.send(A::Begin(section, Some(index))))].spacing(4);
            if group.supports_rows() {
                controls = controls.push(btn("Delete", self.send(A::Delete)));
                for (down, icon, hint, enabled) in [
                    (false, "↑", "Move up", index > 0),
                    (true, "↓", "Move down", index + 1 < self.rows[section].len()),
                ] {
                    controls = controls.push(tooltip(
                        btn(icon, M::Ignore)
                            .on_press_maybe(enabled.then(|| self.send(A::Move(down)))),
                        label(hint),
                        tooltip::Position::Top,
                    ));
                }
            }
            body = body.push(controls);
        }
        if let Some(form) = &self.edit
            && form.row == Some(index)
            && form.section == section
        {
            body = body.push(self.form_view(form));
        }
        body.padding(7).into()
    }

    fn form_view<'a>(&'a self, form: &'a Form) -> View<'a> {
        let mut body = column![].spacing(5);
        if self.group(form.section).is_some_and(Group::supports_rows) {
            body = body.push(
                field("Name", &form.name, |s| self.send(A::Name(s)))
                    .id(NAME)
                    .on_submit(self.send(A::Apply)),
            );
        }
        body.push(
            field("Value", &form.value, |s| self.send(A::Value(s)))
                .id(VALUE)
                .on_submit(self.send(A::Apply)),
        )
        .push(
            self.error
                .as_deref()
                .map(|e| label(e).tone(Color::from_rgb8(195, 55, 40))),
        )
        .push(
            row![
                space().width(Fill),
                btn("Cancel", self.send(A::Cancel)),
                primary("Apply", self.send(A::Apply))
            ]
            .spacing(5),
        )
        .into()
    }

    pub(super) fn footer(&self, section: usize) -> Option<View<'_>> {
        if let Some(form) = &self.edit {
            return (form.section == section && form.row.is_none())
                .then(|| container(self.form_view(form)).padding(7).into());
        }
        if let Some(error) = self.error.as_deref()
            && section == self.detail.map_or(1, |d| d.0)
        {
            return Some(container(label(error)).padding(7).into());
        }
        if !self.group(section).is_some_and(Group::supports_rows) {
            return None;
        }
        Some(
            row![
                space().width(Fill),
                btn("+  Add", self.send(A::Begin(section, None)))
            ]
            .padding(5)
            .into(),
        )
    }
}
