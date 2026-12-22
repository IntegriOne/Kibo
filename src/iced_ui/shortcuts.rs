//! Context shortcuts for messages and local editors. Focused Iced widgets
//! get the first chance to handle native clipboard and selection bindings.
mod bindings;
mod layer;
use crate::{
    App, FileAction, Message as M, Popup, Tab,
    message_view::{self, Action, Layout, Pane},
    palette, traffic,
};
pub(crate) use bindings::{Bindings, combo};
use iced::{
    keyboard::{self, Key, key::Named},
    widget::text_editor::{self, Binding as B, Motion},
};
pub(crate) use layer::wrap;

pub(super) fn side(layout: Layout, active: bool) -> bool {
    if let Layout::Single(response) = layout {
        response
    } else {
        active
    }
}

pub(super) fn viewer(
    key: &str,
    alt: bool,
    response: bool,
    panes: &[Pane; 2],
    entry: &kibo::Entry,
) -> M {
    pane_command(key, alt, response, &panes[usize::from(response)], entry)
}

pub(crate) fn pane_command(
    key: &str,
    alt: bool,
    response: bool,
    pane: &Pane,
    entry: &kibo::Entry,
) -> M {
    let raw = if response {
        &entry.response
    } else {
        &entry.request
    };
    pane_text_command(key, alt, response, pane, raw)
}

pub(crate) fn pane_text_command(key: &str, alt: bool, response: bool, pane: &Pane, raw: &str) -> M {
    match (key, alt) {
        ("c", _) => M::Copy(pane.clipboard_text(raw, alt)),
        ("a", false) => M::Pane(response, Action::SelectAll),
        ("s", false) => M::Pane(response, Action::FocusSearch),
        ("." | ",", false) => M::Pane(response, Action::Next(key == ".")),
        _ => M::Ignore,
    }
}

impl App {
    pub(crate) fn active_message_side(&self) -> bool {
        if self.intercept_page() {
            self.intercept_response()
        } else {
            side(self.traffic.layout, self.traffic.active_response)
        }
    }

    pub(super) fn repeater_shortcut(&self) -> M {
        use traffic::Event as E;
        if self.intercept_page() {
            return self.traffic.intercept.repeater_command();
        }
        if self.tab == Tab::Proxy && self.page() == 2 {
            return self.frame_shortcut(E::DraftFrame);
        }
        if self.tab == Tab::Intruder && !self.tools.workspace.results {
            return M::IntruderToRepeater;
        }
        if self.tab == Tab::Repeater || !self.messages_visible() {
            return M::Ignore;
        }
        if self.multiple_requests() {
            return M::Traffic(E::SelectedRequests);
        }
        self.message_selection()
            .map_or(M::Ignore, |i| M::Traffic(E::ToRepeater(i)))
    }

    pub(super) fn intruder_shortcut(&self) -> M {
        use traffic::Event as E;
        if self.intercept_page() {
            return self.traffic.intercept.intruder_command();
        }
        if self.tab == Tab::Repeater && !self.draft_hidden() && !self.socket_tab() {
            return M::Traffic(E::DraftToIntruder);
        }
        if self.tab == Tab::Intruder || !self.messages_visible() {
            return M::Ignore;
        }
        self.message_selection()
            .map_or(M::Ignore, |i| M::Traffic(E::ToIntruder(i)))
    }

    pub(super) fn named_shortcut(&self, name: &str) -> M {
        use crate::{dock, drafts};
        if self.tab == Tab::Intruder
            && !self.tools.workspace.results
            && let Some(action) = self.tools.workspace.tab_action(name)
        {
            return action;
        }
        use traffic::Event as E;
        if self.tab == Tab::Repeater
            && let Some(action) = self.tab_shortcut(name)
        {
            return action;
        }
        use traffic::intercept::Action as I;
        if name == "Add notes" && self.intercept_page() {
            if let Some(item) = self.traffic.intercept.live() {
                return M::Traffic(E::Intercept(I::LiveNotes(item.id)));
            }
            if let Some(action) = self.traffic.intercept.archived_notes() {
                return action;
            }
        }
        match name {
            "Copy links in response" if self.intercept_page() => self
                .intercept_export_action(traffic::intercept::Export::Links)
                .unwrap_or(M::Ignore),
            "Copy URL" if self.intercept_page() => {
                self.intercept_copy_url().map_or(M::Ignore, M::Copy)
            }
            "Toggle interception on/off" => M::Traffic(E::Intercept(I::Toggle)),
            "Forward" | "Forward intercepted message" if self.intercept_waiting() => {
                self.traffic.intercept.command(I::Forward)
            }
            "Forward intercepted request and intercept the response"
                if self.intercept_waiting() =>
            {
                self.traffic.intercept.command(I::ShowResponse)
            }
            "Forward all intercepted messages" if self.intercept_waiting() => {
                self.traffic.intercept.command(I::ForwardAll)
            }
            "Drop" | "Drop intercepted message" if self.intercept_waiting() => {
                self.traffic.intercept.command(I::Drop)
            }
            "Drop all intercepted messages" if self.intercept_waiting() => {
                self.traffic.intercept.command(I::DropAll)
            }
            "Send to Repeater" => self.repeater_shortcut(),
            "Send to Organizer" if self.intercept_page() => self
                .traffic
                .intercept
                .organizer_command()
                .unwrap_or(M::Ignore),
            "Add to site map" if self.intercept_page() => self
                .traffic
                .intercept
                .site_map_command()
                .unwrap_or(M::Ignore),
            "Send to Intruder" => self.intruder_shortcut(),
            "Send to Decoder"
            | "Send to Comparer"
            | "Send request to Comparer"
            | "Send response to Comparer" => {
                use crate::{edit_menu::Menu, traffic::Destination};
                let destination = if name == "Send to Decoder" {
                    Destination::Decoder
                } else {
                    Destination::Comparer(None)
                };
                if self.tab == Tab::Proxy && self.page() == 2 {
                    return self.frame_shortcut(|key| E::Send(Menu::Frame(key), destination));
                }
                if self.tab == Tab::Intruder
                    && !self.tools.workspace.results
                    && name != "Send response to Comparer"
                    && !self.tools.workspace.editor.text().is_empty()
                {
                    return M::Traffic(E::Send(Menu::Review, destination));
                }
                if !self.messages_visible() {
                    return M::Ignore;
                }
                if self.intercept_page() {
                    let queue = &self.traffic.intercept;
                    return match name {
                        "Send request to Comparer" => queue.compare_side_command(false),
                        "Send response to Comparer" => queue.compare_side_command(true),
                        _ => queue
                            .tool_key()
                            .map(|key| M::Traffic(E::Intercept(I::Transfer(key, destination)))),
                    }
                    .unwrap_or(M::Ignore);
                }
                let response = match name {
                    "Send request to Comparer" => false,
                    "Send response to Comparer" => true,
                    _ if self.tab == Tab::Repeater
                        && self.draft_source().is_none()
                        && self.active_live_response().is_none() =>
                    {
                        false
                    }
                    _ => self.active_message_side(),
                };
                let menu = if self.tab == Tab::Repeater && !response && !self.drafts.original {
                    Menu::Draft
                } else if (response && self.active_live_response().is_some())
                    || self.message_selection().is_some()
                {
                    Menu::Saved(response)
                } else {
                    return M::Ignore;
                };
                M::Traffic(E::Send(menu, destination))
            }
            "Increase text size" => M::Scale(self.settings.store.current.zoom.saturating_add(25)),
            "Decrease text size" => M::Scale(self.settings.store.current.zoom.saturating_sub(25)),
            "Open search window" => M::OpenSearch,
            "Open settings window" => crate::settings::Page::Proxy.open(),
            "Open All issues panel" | "Open Event log" => {
                let panel = if name == "Open Event log" {
                    dock::Panel::Log
                } else {
                    dock::Panel::Issues
                };
                if self.dock.panel == Some(panel) {
                    M::Ignore
                } else {
                    M::Dock(dock::Event::Toggle(panel))
                }
            }
            "Go to Sequencer" => M::Select(Tab::Sequencer),
            "Go to Proxy > Intercept" => M::Go(Tab::Proxy, 0),
            "Go to Proxy > HTTP history" => M::Go(Tab::Proxy, 1),
            "Go to Proxy > WebSockets history" => M::Go(Tab::Proxy, 2),
            "Go to Proxy > Match and replace" => M::Go(Tab::Proxy, 3),
            "Compare site maps" => M::CompareMaps,
            "Copy URL" if self.tab == Tab::Proxy && self.page() == 2 => {
                let urls = self.frame_urls();
                if urls.is_empty() {
                    M::Ignore
                } else {
                    M::Copy(urls)
                }
            }
            "Add notes" if self.tab == Tab::Proxy && self.page() == 2 => {
                self.frame_shortcut(|key| {
                    E::Frames(traffic::frames::Action::Open(traffic::FrameDialog::Note(
                        key,
                    )))
                })
            }
            "Export CSV" => M::File(FileAction::Csv),
            "New HTTP tab" => M::NewDraft(String::new()),
            "New WebSocket tab" => M::DraftAction(drafts::Event::Strip(drafts::Command::NewSocket)),
            "Send Repeater request" | "Send"
                if self.tab == Tab::Repeater && !self.draft_hidden() =>
            {
                M::DraftAction(drafts::Event::Send)
            }
            "Go back in tab history" if self.tab == Tab::Repeater && !self.draft_hidden() => {
                M::DraftAction(drafts::Event::HistoryStep(false))
            }
            "Go forward in tab history" if self.tab == Tab::Repeater && !self.draft_hidden() => {
                M::DraftAction(drafts::Event::HistoryStep(true))
            }
            "Save Repeater tab history" if self.tab == Tab::Repeater && !self.draft_hidden() => {
                M::DraftAction(drafts::Event::ExportHistory)
            }
            "Duplicate tab" if self.tab == Tab::Repeater && !self.draft_hidden() => {
                M::DraftAction(drafts::Event::Duplicate)
            }
            "Close tab"
                if self.tab == Tab::Repeater
                    && self.project.drafts.len() > 1
                    && !self.draft_hidden() =>
            {
                M::DraftAction(drafts::Event::Close)
            }
            "Create collection" | "Rename collection" if self.tab == Tab::Organizer => {
                traffic::collection_shortcut(name == "Create collection")
            }
            _ if self.messages_visible() => {
                let Some(i) = self.message_selection() else {
                    return M::Ignore;
                };
                match name {
                    "Copy URL" if self.multiple_requests() => M::Traffic(E::CopyUrls),
                    "Copy URL" => M::Copy(self.project.entries[i].url.to_string()),
                    "Find references" => M::Traffic(E::Inspect(i, true)),
                    "Select response view" => M::Traffic(E::Layout(Layout::Single(true))),
                    "Add notes" if matches!(self.tab, Tab::Proxy | Tab::Target) => {
                        M::Traffic(E::AddNotes)
                    }
                    "Add notes" if self.tab != Tab::Repeater => M::Traffic(E::Notes(true)),
                    _ => M::Ignore,
                }
            }
            _ => M::Ignore,
        }
    }

    pub(super) fn shortcut(&self, event: keyboard::Event) -> M {
        if self.intercept_page()
            && self.popup.is_none()
            && let Some(msg) = self.intercept_key(&event)
        {
            return msg;
        }
        if self.tab == Tab::Intruder
            && self.tools.workspace.results
            && self.popup.is_none()
            && let Some(msg) = self.tools.archive.key(&event)
        {
            return msg;
        }
        if self.tab == Tab::Target
            && self.page() == 2
            && self.popup.is_none()
            && let Some(msg) = self.definition_key(&event)
        {
            return msg;
        }
        let keyboard::Event::KeyPressed {
            key,
            modifiers,
            repeat: false,
            ..
        } = event
        else {
            return M::Ignore;
        };
        if key == Key::Named(Named::Escape) {
            if self.popup.is_none() && self.traffic.findings.search_open {
                return M::Traffic(traffic::Event::Finding(
                    traffic::issues::Action::ToggleSearch(false),
                ));
            }
            return M::Dismiss;
        }
        let Key::Character(k) = key.as_ref() else {
            return M::Ignore;
        };
        if !modifiers.command() {
            return M::Ignore;
        }
        if k == "k" && !modifiers.shift() && !modifiers.alt() {
            return M::Toggle(Popup::Palette);
        }
        if self.popup.is_none()
            && !modifiers.alt()
            && !modifiers.shift()
            && k.eq_ignore_ascii_case("f")
            && self.issues_message_detail_visible()
        {
            return M::Traffic(traffic::Event::Finding(
                traffic::issues::Action::ToggleSearch(true),
            ));
        }
        if !modifiers.alt()
            && !modifiers.shift()
            && k.eq_ignore_ascii_case("r")
            && matches!(self.popup, None | Some(Popup::Message(_)))
        {
            return self.repeater_shortcut();
        }
        if !modifiers.alt()
            && !modifiers.shift()
            && k.eq_ignore_ascii_case("i")
            && matches!(self.popup, None | Some(Popup::Message(_)))
        {
            return self.intruder_shortcut();
        }
        if self.popup.is_some() {
            return M::Ignore;
        }
        if self.tab == Tab::Repeater
            && !modifiers.alt()
            && !modifiers.shift()
            && k.eq_ignore_ascii_case("d")
        {
            let side = self.active_message_side();
            if self.selected_saved_text(side).is_some() {
                return M::DraftAction(crate::drafts::Event::PreviewDecode(side));
            }
        }
        if self.intercept_page()
            && !modifiers.alt()
            && !modifiers.shift()
            && k.eq_ignore_ascii_case("o")
        {
            return self.named_shortcut("Send to Organizer");
        }
        if self.tab == Tab::Intruder
            && !self.tools.workspace.results
            && modifiers.alt()
            && !modifiers.shift()
            && k.eq_ignore_ascii_case("c")
        {
            let raw = self.tools.workspace.editor.text();
            return M::Copy(message_view::pretty(&raw));
        }
        if modifiers.shift() {
            if modifiers.alt() {
                return M::Ignore;
            }
            return match k {
                "s" | "S" => M::File(FileAction::Save),
                _ => palette::shortcut(k),
            };
        }
        if !modifiers.alt() {
            if self.tab == Tab::Intruder
                && let Some(msg) = self.tools.workspace.shortcut(k)
            {
                return msg;
            }
            match k {
                "t" | "T" => return self.named_shortcut("Toggle interception on/off"),
                "f" | "F" if self.intercept_waiting() => {
                    return self.named_shortcut("Forward intercepted message");
                }
                "0" => return M::Scale(100),
                "c" | "v" if self.tab == Tab::Comparer => {
                    return self
                        .comparer
                        .clipboard_action(&self.project.comparer_items, k == "v");
                }
                "c" if self.tab == Tab::Proxy && self.page() == 2 => {
                    return self.frame_shortcut(traffic::Event::CopyFrame);
                }
                "a" | "s" | "." | "," if self.tab == Tab::Proxy && self.page() == 2 => {
                    if !matches!(self.frame_shortcut(traffic::Event::CopyFrame), M::Ignore) {
                        return M::Pane(
                            false,
                            match k {
                                "a" => Action::SelectAll,
                                "s" => Action::FocusSearch,
                                _ => Action::Next(k == "."),
                            },
                        );
                    }
                }
                "=" | "-" => {
                    let next = |index: usize, count: usize| {
                        if k == "=" {
                            (index + 1) % count
                        } else {
                            (index + count - 1) % count
                        }
                    };
                    if self.tab == Tab::Repeater && self.project.drafts.len() > 1 {
                        return self.draft_step(k == "=");
                    }
                    return M::Select(Tab::ALL[next(self.tab as usize, Tab::ALL.len())]);
                }
                _ => {}
            }
        }
        if self.tab == Tab::Repeater
            && !self.draft_hidden()
            && self.active_message_side()
            && matches!(k, "s" | "c" | "a" | "." | ",")
            && let Some((_, raw)) = self.active_live_response()
        {
            return pane_text_command(k, modifiers.alt(), true, &self.panes[1], raw);
        }
        if self.tab == Tab::Repeater
            && !self.draft_hidden()
            && !self.drafts.original
            && (self.draft_source().is_none() || !self.active_message_side())
        {
            match (k, modifiers.alt()) {
                ("s", false) => return M::FindDraft,
                ("." | ",", false) => return M::DraftAction(crate::drafts::Event::Next(k == ".")),
                ("c", true) => return M::Copy(message_view::pretty(&self.editors[0].text())),
                _ => {}
            }
        }
        if self.intercept_page()
            && self.traffic.intercept.live().is_some()
            && matches!(k, "s" | "c" | "a" | "." | ",")
        {
            return self.traffic.intercept.live_shortcut(k, modifiers.alt());
        }
        if self.intercept_page()
            && matches!(k, "s" | "c" | "a" | "." | ",")
            && let Some(action) = self.archived_shortcut(k, modifiers.alt())
        {
            return action;
        }
        if matches!(k, "o" | "s" | "c" | "a" | "." | ",")
            && self.messages_visible()
            && let Some(i) = self.message_selection()
            && let Some(entry) = self.project.entries.get(i)
        {
            if k == "o" && !modifiers.alt() {
                return M::Traffic(traffic::Event::Bookmark(i));
            }
            let response = self.active_message_side();
            if self.intercept_page()
                && let Some(editor) = self.traffic.intercept.editor(i, response)
            {
                use traffic::intercept::Action as I;
                return match (k, modifiers.alt()) {
                    ("s", false) => M::Traffic(traffic::Event::Intercept(I::SaveCopy)),
                    ("a", false) => M::Traffic(traffic::Event::Intercept(I::Input(
                        i,
                        response,
                        text_editor::Action::SelectAll,
                    ))),
                    ("c", true) => M::Copy(message_view::pretty(&editor.text())),
                    ("c", false) => M::Copy(
                        crate::edit_menu::editor_selection(editor).unwrap_or_else(|| editor.text()),
                    ),
                    _ => M::Ignore,
                };
            }
            if response || self.tab != Tab::Repeater || self.drafts.original {
                if self.intercept_page()
                    && let Some(raw) = self.traffic.intercept.draft(i, response)
                {
                    return pane_text_command(
                        k,
                        modifiers.alt(),
                        response,
                        &self.panes[usize::from(response)],
                        raw,
                    );
                }
                return viewer(k, modifiers.alt(), response, &self.panes, entry);
            }
        }
        match (k, modifiers.alt()) {
            ("o", false) => M::File(FileAction::Open),
            ("s", false) => M::File(FileAction::Save),
            _ => M::Ignore,
        }
    }
}

// Add the Swing editor commands missing from Iced's default bindings.
pub(super) fn editor<'a>(
    content: &'a text_editor::Content,
    send: impl Fn(text_editor::Action) -> M + Copy + 'a,
) -> iced::widget::TextEditor<'a, iced::advanced::text::highlighter::PlainText, M> {
    iced::widget::text_editor(content)
        .on_action(send)
        .key_binding(move |press| editor_binding(content, send, press))
}

pub(super) fn history_editor<'a>(
    content: &'a text_editor::Content,
    send: impl Fn(text_editor::Action) -> M + Copy + 'a,
    command: impl Fn(kibo::editor_keys::Command) -> M + 'a,
    search: impl Fn(Action) -> M + 'a,
) -> iced::widget::TextEditor<'a, iced::advanced::text::highlighter::PlainText, M> {
    use kibo::editor_keys::Command;
    iced::widget::text_editor(content)
        .on_action(send)
        .key_binding(move |press| {
            let mods = press.modifiers;
            if matches!(press.status, text_editor::Status::Focused { .. })
                && mods.command()
                && !mods.alt()
                && let Key::Character(key) = press.key.as_ref()
            {
                let key = match (key, mods.shift()) {
                    ("c" | "C", false) => {
                        let text = crate::edit_menu::editor_selection(content)
                            .unwrap_or_else(|| content.text());
                        return Some(B::Custom(M::Copy(text)));
                    }
                    ("x" | "X", false) => {
                        let text = crate::edit_menu::editor_selection(content)?;
                        return Some(B::Sequence(vec![B::Custom(M::Copy(text)), B::Delete]));
                    }
                    ("s" | "S", false) => return Some(B::Custom(search(Action::FocusSearch))),
                    ("." | ",", false) => return Some(B::Custom(search(Action::Next(key == ".")))),
                    ("z" | "Z", false) => Some(Command::Undo),
                    ("y" | "Y", false) | ("z" | "Z", true) => Some(Command::Redo),
                    ("d" | "D", false) => Some(Command::DeleteLine),
                    _ => None,
                };
                if let Some(key) = key {
                    return Some(B::Custom(command(key)));
                }
            }
            editor_binding(content, send, press)
        })
}

pub(super) fn editor_binding(
    content: &text_editor::Content,
    send: impl Fn(text_editor::Action) -> M,
    press: text_editor::KeyPress,
) -> Option<B<M>> {
    use kibo::convert;
    let mods = press.modifiers;
    if !matches!(press.status, text_editor::Status::Focused { .. }) || !mods.command() || mods.alt()
    {
        return B::from_key_press(press);
    }
    let shift = mods.shift();
    match press.key.as_ref() {
        Key::Named(Named::Backspace | Named::Delete)
            if !shift && content.cursor().selection.is_none() =>
        {
            let backwards = press.key == Key::Named(Named::Backspace);
            Some(B::Sequence(vec![
                B::Select(if backwards {
                    Motion::WordLeft
                } else {
                    Motion::WordRight
                }),
                if backwards { B::Backspace } else { B::Delete },
            ]))
        }
        Key::Named(Named::ArrowUp | Named::ArrowDown) => {
            let motion = if press.key == Key::Named(Named::ArrowUp) {
                Motion::Home
            } else {
                Motion::End
            };
            Some(if shift {
                B::Select(motion)
            } else {
                B::Move(motion)
            })
        }
        Key::Character("d") if !shift => Some(B::Sequence(vec![B::SelectLine, B::Delete])),
        Key::Character("b" | "B" | "u" | "U") => {
            // Match the context menu, including the original CRLFs when
            // converting a selection that spans multiple HTTP lines.
            let selected = crate::edit_menu::editor_selection(content)?;
            let value = match (press.key.as_ref(), shift) {
                (Key::Character("b" | "B"), false) => convert::base64_encode(&selected),
                (Key::Character("b" | "B"), true) => convert::base64_decode(&selected)?,
                (_, false) => convert::url_encode_key(&selected),
                (_, true) => convert::url_decode(&selected),
            };
            Some(B::Custom(send(text_editor::Action::Edit(
                text_editor::Edit::Paste(value.into()),
            ))))
        }
        _ => B::from_key_press(press),
    }
}

#[cfg(test)]
pub(crate) mod tests;
