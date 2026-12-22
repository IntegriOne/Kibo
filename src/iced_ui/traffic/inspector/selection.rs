//! The Inspector previews a decoding chain. Only Apply writes to a local draft.
use super::*;
use crate::traffic::intercept::InterceptEditor;
use iced::widget::column;
use kibo::core::message_inspector::{Codec, encode_selection, selection_chain, selection_display};

#[cfg(test)]
mod tests;

#[derive(Debug, Clone)]
pub enum Action {
    Change(usize, Codec),
    Insert(usize),
    Remove(usize),
    Edit(usize, text_editor::Action),
    Cancel,
    Apply,
}
use Action as A;
fn send(a: Action) -> M {
    M::Traffic(E::Selection(a))
}

pub(super) fn value_editor<'a>(
    value: &'a text_editor::Content,
    width: f32,
    action: impl Fn(text_editor::Action) -> M + Copy + 'a,
) -> View<'a> {
    // Iced's line count excludes soft wraps. Estimate visible rows using the
    // monospace cell width and stop measuring once the editor needs a scrollbar.
    let columns = ((width - 42.) / 8.).floor().max(1.) as usize;
    let mut rows = 0;
    for i in 0..value.line_count().min(6) {
        let Some(line) = value.line(i) else { break };
        let chars = line.text.chars().take(6 * columns).count();
        rows += chars.div_ceil(columns).max(1);
        if rows >= 6 {
            break;
        }
    }
    crate::shortcuts::editor(value, action)
        .font(iced::Font::MONOSPACE)
        .size(13)
        .height((rows.clamp(2, 6) * 17 + 14) as f32)
        .wrapping(text::Wrapping::WordOrGlyph)
        .into()
}

#[derive(PartialEq)]
enum Source {
    Preview(u64),
    Copy(InterceptEditor, text_editor::Cursor),
    Draft(usize, text_editor::Cursor),
    Saved(Tab, usize, bool),
}

pub(crate) struct Selection {
    source: Source,
    original: String,
    length: usize,
    codecs: Vec<Codec>,
    // The first editor previews the encoded value. Each subsequent editor shows the next layer.
    values: Vec<text_editor::Content>,
    baseline: String,
    replacement: Option<String>,
}

impl Selection {
    fn new(source: Source, original: String) -> Self {
        let mut s = Self {
            source,
            length: original.encode_utf16().count(),
            codecs: selection_chain(&original),
            original,
            values: vec![],
            baseline: String::new(),
            replacement: None,
        };
        s.reset();
        s
    }

    fn reset(&mut self) {
        self.replacement = None;
        let mut value = self.original.clone();
        self.values = vec![text_editor::Content::with_text(&value)];
        for &codec in &self.codecs {
            if let Some(next) = codec.decode(&value) {
                value = next
            }
            self.values.push(text_editor::Content::with_text(&value));
        }
        self.baseline = value;
    }

    pub(super) fn editable(&self) -> bool {
        matches!(self.source, Source::Draft(..) | Source::Copy(..))
    }

    pub(super) fn badge(&self) -> String {
        let n = self.length;
        format!("{n} (0x{n:x})")
    }

    fn update(&mut self, a: Action) {
        match a {
            A::Edit(i, action) => {
                let editing = action.is_edit();
                if i >= self.values.len() || editing && (!self.editable() || i != self.codecs.len())
                {
                    return;
                }
                self.values[i].perform(action);
                if editing {
                    let typed = self.values[i].text();
                    self.replacement =
                        (typed != self.baseline).then(|| encode_selection(&self.codecs, typed));
                    self.values[0] = text_editor::Content::with_text(
                        self.replacement.as_ref().unwrap_or(&self.original),
                    );
                }
                return;
            }
            A::Insert(i) if i < self.codecs.len() => self
                .codecs
                .insert(i + 1, Codec::detect(&self.values[i + 1].text())),
            A::Remove(i) if i > 0 && i < self.codecs.len() => {
                self.codecs.remove(i);
            }
            A::Change(i, c) if i < self.codecs.len() => self.codecs[i] = c,
            A::Cancel => {}
            _ => return,
        }
        self.reset();
    }

    pub(super) fn view(&self, width: f32) -> View<'_> {
        let editor = |i: usize| value_editor(&self.values[i], width, move |a| send(A::Edit(i, a)));
        let mut body = column![bold("Selected text"), editor(0)].spacing(6);
        if self.length == 1
            && let Some(ch) = self.original.chars().next()
        {
            let n = ch as u32;
            let value = selection_display(&self.original);
            body = body.push(label(format!("Code point  {n} (0x{n:x})  {value}")).size(12));
        }
        for (i, codec) in self.codecs.iter().enumerate() {
            let choose = pick_list(
                [Codec::Url, Codec::Html, Codec::Base64, Codec::Base64Url],
                Some(*codec),
                move |c| send(A::Change(i, c)),
            )
            .text_size(13)
            .padding(4)
            .width(Fill);
            let mut band = row![].align_y(Center).spacing(3);
            if width < 310. {
                body = body.push(bold("Decoded from"))
            } else {
                band = band.push(bold("Decoded from"))
            }
            band = band.push(choose);
            if i != 0 {
                band = band.push(tooltip(
                    btn("−", send(A::Remove(i))).padding([3, 6]),
                    label("Remove step"),
                    tooltip::Position::Top,
                ))
            }
            body = body
                .push(band.push(tooltip(
                    btn("+", send(A::Insert(i))).padding([3, 6]),
                    label("Add step"),
                    tooltip::Position::Top,
                )))
                .push(editor(i + 1));
        }
        if self.editable() {
            let enabled = self.replacement.is_some();
            body = body.push(
                row![
                    space().width(Fill),
                    btn("Cancel", M::Ignore).on_press_maybe(enabled.then(|| send(A::Cancel))),
                    primary("Apply changes", M::Ignore)
                        .on_press_maybe(enabled.then(|| send(A::Apply)))
                ]
                .spacing(5),
            );
        }
        paper(body.padding(7), BG).width(Fill).into()
    }
}

impl App {
    pub(crate) fn sync_inspector_selection(&mut self) {
        if !self.messages_visible() || self.inspector_closed() {
            self.traffic.selection = None;
            return;
        }
        let source_less =
            self.tab == Tab::Repeater && (self.socket_tab() || self.draft_source().is_none());
        let response = !source_less && self.active_message_side();
        let draft = self.tab == Tab::Repeater && !response && !self.drafts.original;
        let intercept = self.intercept_page();
        let queue = &self.traffic.intercept;
        let current = &mut self.traffic.selection;
        let (source, value) = if intercept
            && let Some(key) = queue.editor_key()
            && let Some((editor, _)) = queue.copy_content(key)
        {
            let Some(text) = crate::edit_menu::editor_selection(editor) else {
                *current = None;
                return;
            };
            (
                Source::Copy(key, editor.cursor()),
                std::borrow::Cow::Owned(text),
            )
        } else if intercept && queue.live().is_some() {
            let Some((id, text)) = queue.live_selection() else {
                *current = None;
                return;
            };
            (Source::Preview(id), std::borrow::Cow::Borrowed(text))
        } else if draft {
            let editor = &self.editors[0];
            let cursor = editor.cursor();
            if cursor.selection.is_none() {
                *current = None;
                return;
            }
            let Some(text) = crate::edit_menu::editor_selection(editor) else {
                *current = None;
                return;
            };
            (
                Source::Draft(self.draft, cursor),
                std::borrow::Cow::Owned(text),
            )
        } else if let Some((id, text)) = self.panes[response as usize]
            .inspector_selection()
            .filter(|(_, s)| !s.is_empty())
        {
            (
                Source::Saved(self.tab, id, response),
                std::borrow::Cow::Borrowed(text),
            )
        } else {
            *current = None;
            return;
        };
        if current
            .as_ref()
            .is_some_and(|s| s.source == source && s.original == value)
        {
            return;
        }
        if current.is_none() {
            self.traffic.sections[0] = true;
        }
        *current = Some(Selection::new(source, value.into_owned()));
    }

    pub(crate) fn inspector_action(&mut self, action: Action) -> Task<M> {
        let intercept = self.intercept_page();
        if intercept
            && matches!(action, A::Apply)
            && let Some(task) = self.review_active_field()
        {
            return task;
        }
        let Some(s) = &mut self.traffic.selection else {
            return Task::none();
        };
        if matches!(action, A::Apply) {
            if let Source::Copy(key, cursor) = s.source
                && intercept
                // Keep the proposed value available if the body codec rejects it.
                && let Some(text) = s.replacement.clone()
                && self
                    .traffic
                    .intercept
                    .replace_editor_selection(key, cursor, &s.original, text)
            {
                self.traffic.selection = None;
                return operation::focus("intercept-copy");
            }
            if let Source::Draft(id, cursor) = s.source
                && self.tab == Tab::Repeater
                && self.draft == id
                && !self.drafts.original
                && self.editors[0].cursor() == cursor
                && crate::edit_menu::editor_selection(&self.editors[0]).as_deref()
                    == Some(&s.original)
                && let Some(text) = s.replacement.take()
            {
                self.replace_draft_selection(text);
                self.traffic.selection = None;
                return operation::focus("draft-editor");
            }
        } else {
            s.update(action)
        }
        Task::none()
    }
}
