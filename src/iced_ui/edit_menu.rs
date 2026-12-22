//! Clipboard and selection commands for the local message panes.
use crate::traffic::intercept::{InterceptEditor, Menu as InterceptMenu, Target};
use crate::{
    App, Message as M, Popup, Tab, View, hotkey_actions::ACTIONS, message_view, widgets::*,
};
use iced::{
    Center, Fill, Task,
    widget::{
        column,
        text_editor::{Action, Edit},
        *,
    },
};
use kibo::convert;
use kibo::core::body_encoding::{Kind, RequestChange};
mod archive;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Page {
    Main,
    Body,
    Convert,
    Formats(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Menu {
    Archive(InterceptEditor, Page),
    Draft,
    Body,
    Saved(bool),
    Review,
    Frame(kibo::websocket::FrameIndex),
    Highlight,
    Decoder(usize),
    DecoderConvert(usize, Option<kibo::decoder::transforms::Kind>),
    Convert,
    Formats(usize),
}

#[derive(Debug, Clone)]
pub enum ShortcutAction {
    Convert(Conversion),
    Request(RequestChange),
    EncodeTyping,
}

#[derive(Debug, Clone)]
pub enum Command {
    Request(RequestChange),
    InterceptPaste {
        key: InterceptEditor,
        id: Id,
        cursor: text_editor::Cursor,
        as_request: bool,
        result: Option<Result<String, String>>,
    },
    History(kibo::editor_keys::Command),
    Cut,
    Copy,
    Pretty,
    Save,
    SaveItem,
    AddRepeaterItemToSiteMap,
    CopyRepeaterUrl,
    CopyRepeaterLinks,
    CopyCurl,
    CopyHistoryLinks,
    OpenResponseInBrowser,
    RequestInBrowser {
        proxied: bool,
    },
    AddHistoryItemToSiteMap,
    RecordHistoryIssue,
    Paste,
    Pasted(iced::widget::Id, text_editor::Cursor, Option<String>),
    PasteAddress,
    AddressPasted(iced::widget::Id, Option<String>),
    InsertFile,
    FilePasted(
        iced::widget::Id,
        text_editor::Cursor,
        Option<Result<String, String>>,
    ),
    EncodeTyping,
    Shortcut(EditorTarget, ShortcutAction),
    Convert(Conversion),
    SelectAll,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EditorTarget {
    Intercept(InterceptEditor),
    Draft(usize),
}

impl EditorTarget {
    pub(crate) fn widget(self) -> &'static str {
        match self {
            Self::Intercept(_) => "intercept-copy",
            Self::Draft(_) => "draft-editor",
        }
    }

    pub(crate) fn shortcut(self, name: &str) -> Option<Command> {
        let action = match name {
            "Change request method" | "Change method" => {
                ShortcutAction::Request(RequestChange::Method)
            }
            "Form URL-encoded" => ShortcutAction::Request(RequestChange::Body(Kind::Form)),
            "Multipart" => ShortcutAction::Request(RequestChange::Body(Kind::Multipart)),
            "Toggle live URL-encoding" => ShortcutAction::EncodeTyping,
            _ => ShortcutAction::Convert(find_conversion(name)?),
        };
        Some(Command::Shortcut(self, action))
    }
}

type Conversion = (&'static str, fn(&str) -> Option<String>);
const FORMATS: &[(&str, &[Conversion])] = &[
    (
        "URL",
        &[
            ("URL-decode", |s| Some(convert::url_decode(s))),
            ("URL-encode key characters", |s| {
                Some(convert::url_encode_key(s))
            }),
            ("URL-encode key characters (Unicode)", |s| {
                Some(convert::url_encode_key_u(s))
            }),
            ("URL-encode all characters", |s| {
                Some(convert::url_encode_all(s))
            }),
            ("URL-encode all characters (Unicode)", |s| {
                Some(convert::url_encode_all_u(s))
            }),
        ],
    ),
    (
        "HTML",
        &[
            ("HTML-decode", |s| Some(convert::html_decode(s))),
            ("HTML-encode key characters", |s| {
                Some(convert::html_encode_key(s))
            }),
            ("HTML-encode all characters (numeric entities)", |s| {
                Some(convert::html_encode_all(s))
            }),
            ("HTML-encode all characters (hex entities)", |s| {
                Some(convert::html_encode_hex(s))
            }),
        ],
    ),
    (
        "Base64",
        &[
            ("Base64-decode", convert::base64_decode),
            ("Base64-encode", |s| Some(convert::base64_encode(s))),
        ],
    ),
    (
        "Base64 URL",
        &[
            ("Base64 URL-decode", convert::base64_url_decode),
            ("Base64 URL-encode", |s| Some(convert::base64_url_encode(s))),
        ],
    ),
    (
        "Construct string",
        &[
            ("Create string in JavaScript", |s| {
                Some(convert::construct_js(s))
            }),
            ("Create string in Microsoft SQL Server", |s| {
                Some(convert::construct_mssql(s))
            }),
            ("Create string in Oracle", |s| {
                Some(convert::construct_oracle(s))
            }),
            ("Create string in MySQL", |s| {
                Some(convert::construct_mysql(s))
            }),
        ],
    ),
];

fn write_clipboard_result(result: Result<String, &'static str>) -> Task<M> {
    result.map_or_else(|_| Task::none(), iced::clipboard::write)
}

fn find_conversion(name: &str) -> Option<Conversion> {
    FORMATS
        .iter()
        .flat_map(|(_, group)| group.iter())
        .find(|(label, _)| *label == name)
        .copied()
}

fn conversion(name: &str) -> Option<Command> {
    find_conversion(name).map(Command::Convert)
}

pub(crate) fn intercept_conversions(
    key: InterceptEditor,
    encode: bool,
    selected: bool,
) -> View<'static> {
    let convert = M::Toggle(Popup::Editor(Menu::Archive(key, Page::Convert)));
    column![
        container(
            checkbox(encode)
                .label("URL-encode as you type")
                .size(16)
                .text_size(13)
                .on_toggle(|_| M::EditMenu(Command::EncodeTyping))
        )
        .padding([5, 9]),
        control(
            row![label("Convert selection"), space().width(Fill), label("›")],
            M::Ignore,
            CLEAR
        )
        .padding([5, 9])
        .width(Fill)
        .on_press_maybe(selected.then_some(convert)),
    ]
    .into()
}

fn declared_charset(raw: &str) -> Option<String> {
    let headers = message_view::sections(raw).0;
    let label =
        kibo::core::http_message::HttpMessage::new(headers.as_bytes().to_vec()).charset_name();
    (!label.is_empty()).then_some(label)
}

pub(crate) fn http_editor_charset(
    raw: &str,
    encoding: kibo::core::bytes::PayloadEncoding,
) -> Option<String> {
    use kibo::core::bytes::PayloadEncoding;
    match encoding {
        PayloadEncoding::Latin1 => Some("ISO-8859-1".into()),
        PayloadEncoding::Utf8 => declared_charset(raw),
        PayloadEncoding::Base64 => None,
    }
}

async fn read_editor_file(
    pick: impl std::future::Future<Output = Option<std::path::PathBuf>>,
    charset: Option<String>,
) -> Option<Result<String, String>> {
    let path = pick.await?;
    let loaded = kibo::core::resource_pool::spawn_blocking_managed(
        kibo::core::resource_pool::ThreadClass::Io,
        "ui-edit-menu-load",
        move || {
        kibo::read_local(&path)
            .and_then(|data| match charset {
                Some(label) => Ok(kibo::script::api::messages::decode_text(&data, &label)),
                None => Ok(String::from_utf8(data)?),
            })
            .map_err(|error| error.to_string())
    })
    .await;
    Some(
        loaded
            .map_err(|error| error.to_string())
            .and_then(|result| result),
    )
}

pub(crate) fn editor_selection(editor: &text_editor::Content) -> Option<String> {
    let text = editor.selection().filter(|text| !text.is_empty())?;
    let cursor = editor.cursor();
    let Some(anchor) = cursor.selection.filter(|_| text.contains('\n')) else {
        return Some(text);
    };
    let first_line = cursor.position.line.min(anchor.line);
    // Iced expands word and line selections, but joins their lines with LF.
    let mut exact = String::with_capacity(text.len());
    for (offset, part) in text.split_inclusive('\n').enumerate() {
        if let Some(line) = part.strip_suffix('\n') {
            exact.push_str(line);
            let Some(source) = editor.line(first_line + offset) else {
                return Some(text);
            };
            // Match Content::text for an interior row created without an
            // explicit ending. It still separates two lines in the buffer.
            exact.push_str(match source.ending.as_str() {
                "" => "\n",
                ending => ending,
            });
        } else {
            exact.push_str(part);
        }
    }
    Some(exact)
}

impl App {
    pub(crate) fn shortcut_editor(&self) -> Option<EditorTarget> {
        if self.popup.is_some()
            || self.projects.welcome
            || self.scope_modal(self.main_window)
            || self.settings.project_settings_open(self.main_window)
        {
            return None;
        }
        if self.intercept_page() {
            return self
                .traffic
                .intercept
                .editor_key()
                .map(EditorTarget::Intercept);
        }
        (self.tab == Tab::Repeater && !self.drafts.original && !self.draft_hidden())
            .then_some(EditorTarget::Draft(self.draft))
    }

    fn convert_draft_selection(&mut self, (name, transform): Conversion) {
        if let Some(text) = editor_selection(&self.editors[0]) {
            match transform(&text) {
                Some(value) if value.is_empty() => {
                    self.edit_draft(Action::Edit(Edit::Delete));
                }
                Some(value) => self.paste_text(value),
                None => self.status = format!("{name} failed. Check the selected text."),
            }
        }
    }

    // Keep the live message ID while navigating the shared conversion pages.
    fn live_edit_menu_id(&self) -> Option<u64> {
        match self.popup {
            Some(Popup::Intercept(InterceptMenu::LiveContext(id))) => Some(id),
            Some(Popup::Editor(Menu::Archive(key, _))) => match key.target {
                Target::Local(id) => Some(id),
                _ => None,
            },
            _ => None,
        }
    }

    pub(super) fn edit_key(&self, event: &iced::keyboard::Event) -> M {
        use Command::*;
        let Some(combo) = crate::shortcuts::combo(event) else {
            return self.shortcut(event.clone());
        };
        let Some(action) = self.settings.store.current.hotkeys.bound(&combo) else {
            return M::Ignore;
        };
        if let Some(id) = self.live_edit_menu_id() {
            use kibo::editor_keys::Command as Key;
            let queue = &self.traffic.intercept;
            if queue.live().is_none_or(|held| held.id != id) {
                return M::Dismiss;
            }
            if action.category == "Intercept" {
                return self.named_shortcut(action.name);
            }
            return M::EditMenu(match action.name {
                "Send to Repeater" => return self.repeater_shortcut(),
                "Add to site map"
                | "Send to Organizer"
                | "Copy URL"
                | "Copy links in response"
                | "Send to Decoder"
                | "Send to Comparer"
                | "Send request to Comparer"
                | "Send response to Comparer" => {
                    return self.named_shortcut(action.name);
                }
                "Copy" => Copy,
                "Copy prettified" => Pretty,
                "Select all" => SelectAll,
                "Save selected text to file" => Save,
                _ if queue.live_editor(id).is_none() => return M::Ignore,
                "Cut" => Cut,
                "Paste" => Paste,
                "Undo" => History(Key::Undo),
                "Redo" => History(Key::Redo),
                "Delete line" => History(Key::DeleteLine),
                name => return conversion(name).map_or(M::Ignore, M::EditMenu),
            });
        }
        if let Some(Popup::Editor(Menu::Archive(key, _))) = self.popup {
            use kibo::editor_keys::Command as Key;
            if self.traffic.intercept.archive_editor() != Some(key) {
                return M::Dismiss;
            }
            match action.name {
                "Undo" => return M::EditMenu(History(Key::Undo)),
                "Redo" => return M::EditMenu(History(Key::Redo)),
                "Delete line" => return M::EditMenu(History(Key::DeleteLine)),
                "Save selected text to file" => return M::EditMenu(Save),
                "Copy URL" => return self.intercept_copy_url().map_or(M::Ignore, M::Copy),
                "Send to Intruder" => return self.intruder_shortcut(),
                "Add notes" => return M::Ignore,
                _ => {}
            }
        }
        if self.popup == Some(Popup::Decoded) {
            return match action.name {
                "Copy" => M::DraftAction(crate::drafts::Event::CopyDecoded),
                "Delete line" => M::DraftAction(crate::drafts::Event::PreviewDecode(false)),
                _ => M::Ignore,
            };
        }
        if self.popup == Some(Popup::Editor(Menu::Decoder(0)))
            && matches!(action.name, "Undo" | "Redo")
        {
            return M::Decoder(crate::decoder::Event::History(action.name == "Redo"));
        }
        if let Some(Popup::Editor(Menu::Frame(key))) = self.popup {
            use crate::traffic::{self, Event as E};
            return match action.name {
                "Copy" => M::Traffic(E::CopyFrame(key)),
                "Send to Repeater" => M::Traffic(E::DraftFrame(key)),
                "Add notes" => traffic::frame_note(key),
                "Copy URL" => M::Copy(self.frame_urls()),
                "Save selected text to file" => M::EditMenu(Save),
                "Send to Comparer" | "Send to Decoder" => self.named_shortcut(action.name),
                _ => M::Ignore,
            };
        }
        if let Some(Popup::Editor(Menu::Decoder(i))) = self.popup
            && action.name == "Send to Comparer"
        {
            return M::Decoder(crate::decoder::Event::Compare(i));
        }
        if matches!(
            action.name,
            "Send to Decoder"
                | "Send to Comparer"
                | "Send request to Comparer"
                | "Send response to Comparer"
        ) {
            return self.named_shortcut(action.name);
        }
        M::EditMenu(match action.name {
            "Delete line" if self.tab == Tab::Repeater => {
                return match self.popup {
                    Some(Popup::Editor(Menu::Draft)) => {
                        M::DraftAction(crate::drafts::Event::DecodeOrDeleteLine)
                    }
                    Some(Popup::Editor(Menu::Saved(side))) => {
                        M::DraftAction(crate::drafts::Event::PreviewDecode(side))
                    }
                    _ => M::Ignore,
                };
            }
            "Send to Repeater" => return self.repeater_shortcut(),
            "Add to site map" | "Send to Organizer" if self.intercept_page() => {
                return self.named_shortcut(action.name);
            }
            "Add to site map" if self.tab == Tab::Repeater => AddRepeaterItemToSiteMap,
            "Send to Intruder" => return self.intruder_shortcut(),
            "Add notes" if matches!(self.tab, Tab::Target | Tab::Proxy) => {
                return M::Traffic(crate::traffic::Event::AddNotes);
            }
            "Copy URL" if matches!(self.tab, Tab::Target | Tab::Proxy) => {
                return M::Traffic(crate::traffic::Event::CopyUrls);
            }
            "Copy URL" if self.tab == Tab::Repeater => CopyRepeaterUrl,
            "Copy links in response" if self.intercept_page() => {
                return self
                    .intercept_export_action(crate::traffic::intercept::Export::Links)
                    .unwrap_or(M::Ignore);
            }
            "Copy links in response" if self.tab == Tab::Repeater => CopyRepeaterLinks,
            "Cut" => Cut,
            "Copy" => Copy,
            "Copy prettified" => Pretty,
            "Paste" => Paste,
            "Select all" => SelectAll,
            name => return conversion(name).map_or(M::Ignore, M::EditMenu),
        })
    }

    pub(super) fn encode_typing(&self) -> bool {
        self.project
            .draft_info
            .get(self.draft)
            .is_some_and(|d| d.encode_typing)
    }

    fn toggle_encode_typing(&mut self) {
        if self.project.drafts.is_empty() {
            self.create_draft(String::new(), None);
        }
        self.project
            .draft_info
            .resize_with(self.project.drafts.len(), Default::default);
        let draft = &mut self.project.draft_info[self.draft];
        draft.encode_typing = !draft.encode_typing;
        self.mark_dirty();
    }

    pub(super) fn displayed_http(
        &self,
        response: bool,
    ) -> Option<(&str, kibo::core::bytes::PayloadEncoding)> {
        if response && let Some(snap) = self.active_http_snapshot() {
            return Some((&snap.response, snap.response_encoding));
        }
        let entry = self.project.entries.get(self.message_selection()?)?;
        let raw = if response {
            &entry.response
        } else {
            &entry.request
        };
        Some((raw, entry.http_encoding[usize::from(response)]))
    }

    pub(super) fn menu_text(&self, menu: Menu, whole: bool) -> Option<String> {
        if let Menu::Archive(key, _) = menu {
            let (editor, raw) = self.traffic.intercept.copy_content(key)?;
            if !whole && let Some(selected) = editor_selection(editor) {
                return Some(selected);
            }
            return Some(raw.to_owned());
        }
        if menu == Menu::Review {
            let text = if whole {
                Some(self.tools.workspace.editor.text())
            } else {
                self.tools
                    .workspace
                    .editor
                    .selection()
                    .filter(|s| !s.is_empty())
                    .or_else(|| Some(self.tools.workspace.editor.text()))
            };
            return text;
        }
        if let Menu::Frame(key) = menu {
            let data = &self.project.frame(key).filter(|f| f.has_payload())?.data;
            return Some(if whole {
                data.clone()
            } else {
                self.panes[0].socket_text(key, data).to_owned()
            });
        }
        if let Menu::Saved(response) = menu {
            if self.intercept_page()
                && let Some(id) = self.message_selection()
                && let Some(raw) = self.traffic.intercept.draft(id, response)
            {
                if whole {
                    return Some(raw.to_owned());
                }
                if let Some(editor) = self.traffic.intercept.editor(id, response) {
                    return Some(editor_selection(editor).unwrap_or_else(|| raw.to_owned()));
                }
                return Some(self.panes[usize::from(response)].clipboard_text(raw, false));
            }
            let (raw, _) = self.displayed_http(response)?;
            let pane = &self.panes[usize::from(response)];
            return Some(if whole {
                raw.to_owned()
            } else {
                pane.clipboard_text(raw, false)
            });
        }
        if !matches!(
            menu,
            Menu::Draft | Menu::Body | Menu::Convert | Menu::Formats(_)
        ) || self.tab != Tab::Repeater
            || self.draft_hidden()
        {
            return None;
        }
        if whole && menu == Menu::Draft && !self.socket_tab() {
            return self.project.drafts.get(self.draft).cloned();
        }
        let editor = &self.editors[0];
        Some(if whole {
            editor.text()
        } else {
            editor_selection(editor).unwrap_or_else(|| editor.text())
        })
    }

    pub(super) fn draft_clipboard(&mut self, cut: bool) -> Task<M> {
        if self.tab != Tab::Repeater || self.draft_hidden() || (cut && self.drafts.original) {
            return Task::none();
        }
        let selection = editor_selection(&self.editors[0]);
        if cut {
            let Some(text) = selection else {
                return operation::focus("draft-editor");
            };
            self.edit_draft(Action::Edit(Edit::Delete));
            return iced::clipboard::write(text).chain(operation::focus("draft-editor"));
        }
        iced::clipboard::write(selection.unwrap_or_else(|| self.editors[0].text()))
            .chain(operation::focus("draft-editor"))
    }

    fn paste_text(&mut self, value: String) {
        if !value.is_empty() {
            self.edit_draft(Action::Edit(Edit::Paste(value.into())));
        }
    }

    pub(super) async fn pick_editor_selection() -> Option<std::path::PathBuf> {
        crate::outputs::EXPORTS
            .async_dialog()
            .set_title("Save selected text to file")
            .set_file_name("selection.txt")
            .save_file()
            .await
            .map(|file| file.path().to_owned())
    }

    pub(super) fn save_editor_text_with(
        &self,
        menu: Menu,
        pick: impl std::future::Future<Output = Option<std::path::PathBuf>> + Send + 'static,
    ) -> Task<M> {
        let target = match menu {
            Menu::Archive(key, _) => {
                if self.traffic.intercept.archive_editor() != Some(key) {
                    return Task::none();
                }
                Some(key.target)
            }
            Menu::Saved(side) if self.intercept_page() => {
                self.message_selection().map(|id| Target::Http(id, side))
            }
            _ => None,
        };
        if let Some(target) = target {
            return self.save_intercept_text_with(target, pick);
        }
        let (text, charset) = match (menu, self.editor_item_parts(menu)) {
            (Menu::Frame(key), _) => {
                let Some(frame) = self.project.frame(key).filter(|f| f.has_payload()) else {
                    return Task::none();
                };
                let encoding = frame.encoding;
                let selected = self.panes[0].frame_file_selection(key);
                let bytes = match selected {
                    Some(text) if encoding == kibo::core::bytes::PayloadEncoding::Base64 => {
                        text.as_bytes().to_vec()
                    }
                    _ => encoding.bytes(selected.unwrap_or(&frame.data)).into_owned(),
                };
                return Self::write_editor_export_with("text", pick, move |path| {
                    kibo::save_local(path, &bytes)
                });
            }
            (Menu::Draft, Some((request, _))) => {
                let encoding = self.request_encoding(self.draft);
                match editor_selection(&self.editors[0]) {
                    Some(selection) => (Some(selection), http_editor_charset(request, encoding)),
                    None => {
                        let request = request.to_owned();
                        return Self::write_editor_export_with("text", pick, move |path| {
                            kibo::save_local(path, &encoding.bytes(&request))
                        });
                    }
                }
            }
            (Menu::Saved(side), _) => {
                let Some((raw, encoding)) = self.displayed_http(side) else {
                    return Task::none();
                };
                let pane = &self.panes[usize::from(side)];
                match pane.saved_file_selection(raw) {
                    Some(selection) => {
                        let charset = pane
                            .decoded_charset()
                            .map(str::to_owned)
                            .or_else(|| http_editor_charset(raw, encoding));
                        (Some(selection.to_owned()), charset)
                    }
                    None => {
                        let raw = raw.to_owned();
                        return Self::write_editor_export_with("text", pick, move |path| {
                            kibo::save_local(path, &encoding.bytes(&raw))
                        });
                    }
                }
            }
            _ => (self.menu_text(menu, false), None),
        };
        let Some(text) = text else {
            return Task::none();
        };
        Self::write_editor_export_with("text", pick, move |path| {
            let data = match charset {
                Some(label) => kibo::script::api::messages::encode_text(&text, &label),
                None => text.into_bytes(),
            };
            kibo::save_local(path, &data)
        })
    }

    fn repeater_item_url(&self, menu: Menu) -> Option<String> {
        use kibo::repeater::copy_request_url;
        if self.tab != Tab::Repeater || self.socket_tab() || self.draft_hidden() {
            return None;
        }
        let recorded = self
            .draft_source()
            .and_then(|i| self.project.entries.get(i));
        match menu {
            Menu::Draft if !self.drafts.original => {
                let info = self.project.draft_info.get(self.draft);
                let origin = info
                    .and_then(|info| info.target_origin.clone())
                    .or_else(|| recorded.map(|entry| entry.origin()))?;
                copy_request_url(&origin, self.project.drafts.get(self.draft)?)
            }
            Menu::Saved(response) => {
                if response && let Some(snap) = self.active_http_snapshot() {
                    return copy_request_url(&snap.service_url, &snap.request);
                }
                let entry = recorded?;
                copy_request_url(&entry.origin(), &entry.request)
            }
            _ => None,
        }
    }

    fn repeater_link_source(&self, menu: Menu) -> Option<(String, &str)> {
        let (_, response) = self.editor_item_parts(menu)?;
        if response.is_empty() {
            return None;
        }
        Some((self.repeater_item_url(menu)?, response))
    }

    fn menu_curl_command(&self, menu: Menu) -> Option<String> {
        use kibo::core::http_message::HttpMessage;
        match menu {
            Menu::Draft
                if self.tab == Tab::Repeater && !self.socket_tab() && !self.draft_hidden() =>
            {
                let raw = self.project.drafts.get(self.draft)?;
                let url = self.repeater_item_url(menu)?;
                let enc = self.request_encoding(self.draft);
                let msg = HttpMessage::new(enc.bytes(raw).into_owned());
                Some(msg.to_curl(&url))
            }
            Menu::Saved(_) if self.tab == Tab::Repeater => {
                let (request, _) = self.editor_item_parts(menu)?;
                let url = self.repeater_item_url(menu)?;
                let enc = self.editor_item_encodings(menu)[0];
                let msg = HttpMessage::new(enc.bytes(request).into_owned());
                Some(msg.to_curl(&url))
            }
            Menu::Saved(_) => {
                let entry = self.project.entries.get(self.message_selection()?)?;
                let raw = entry.http_encoding[0].bytes(&entry.request).into_owned();
                Some(HttpMessage::new(raw).to_curl(entry.url.as_str()))
            }
            _ => None,
        }
    }

    fn menu_response_source(&self, menu: Menu) -> Option<(Option<String>, Vec<u8>)> {
        match menu {
            Menu::Saved(_) if self.tab == Tab::Repeater => {
                let (_, response) = self.editor_item_parts(menu)?;
                if response.is_empty() {
                    return None;
                }
                let enc = self.editor_item_encodings(menu)[1];
                Some((
                    self.repeater_item_url(menu),
                    enc.bytes(response).into_owned(),
                ))
            }
            Menu::Saved(_) => {
                let entry = self.project.entries.get(self.message_selection()?)?;
                if entry.response.is_empty() {
                    return None;
                }
                Some((
                    Some(entry.url.to_string()),
                    entry.http_encoding[1].bytes(&entry.response).into_owned(),
                ))
            }
            _ => None,
        }
    }

    fn menu_request_browser_target(&self, menu: Menu) -> Option<(String, String)> {
        use kibo::core::http_message::HttpMessage;
        match menu {
            Menu::Draft
                if self.tab == Tab::Repeater && !self.socket_tab() && !self.draft_hidden() =>
            {
                let raw = self.project.drafts.get(self.draft)?;
                let url = self.repeater_item_url(menu)?;
                let enc = self.request_encoding(self.draft);
                let method = HttpMessage::new(enc.bytes(raw).into_owned()).method();
                Some((method, url))
            }
            Menu::Saved(_) if self.tab == Tab::Repeater => {
                let (req, _) = self.editor_item_parts(menu)?;
                let url = self.repeater_item_url(menu)?;
                let enc = self.editor_item_encodings(menu)[0];
                let method = HttpMessage::new(enc.bytes(req).into_owned()).method();
                Some((method, url))
            }
            Menu::Saved(_) => {
                let entry = self.project.entries.get(self.message_selection()?)?;
                Some((entry.method.clone(), entry.url.to_string()))
            }
            _ => None,
        }
    }

    fn history_link_source(&self) -> Option<(String, String)> {
        let entry = self.project.entries.get(self.message_selection()?)?;
        if entry.response.is_empty() {
            return None;
        }
        Some((entry.url.to_string(), entry.response.clone()))
    }

    pub(super) fn copy_response_links(base: String, response: &str) -> Task<M> {
        use kibo::target::link_finder;
        let body = message_view::sections(response).1;
        let end = body.floor_char_boundary(body.len().min(link_finder::MAX_CHARS));
        let body = body[..end].to_owned();
        Task::future(crate::workers::run(move || {
            link_finder::links(&base, &body).join("\n")
        }))
        .then(write_clipboard_result)
    }

    fn add_repeater_item_to_site_map(&mut self, menu: Menu) -> Task<M> {
        use kibo::core::http_message::HttpMessage;

        let Some((request, response)) = self.editor_item_parts(menu) else {
            return Task::none();
        };
        let Some(url) = self
            .repeater_item_url(menu)
            .and_then(|url| url::Url::parse(&url).ok())
        else {
            return Task::none();
        };
        let http_encoding = self.editor_item_encodings(menu);
        let entry = kibo::Entry {
            transaction_id: None,
            tool: Some("Repeater".into()),
            method: HttpMessage::new(http_encoding[0].bytes(request).into_owned()).method(),
            status: HttpMessage::new(http_encoding[1].bytes(response).into_owned()).status_code(),
            url,
            request: request.to_owned(),
            response: response.to_owned(),
            original_request: None,
            original_response: None,
            original_http_encoding: None,
            http_encoding,
            time: chrono::Local::now().to_rfc3339(),
            response_bytes: None,
            server_ip: None,
            listener_port: None,
            edited: None,
            duration_ms: None,
            annotation: None,
            highlight: None,
            frames: Vec::new(),
        };
        self.record_site_map_item(entry)
    }

    pub(crate) fn record_site_map_item(&mut self, entry: kibo::Entry) -> Task<M> {
        let had_audit = self.project.header_audit.is_some();
        let Some(index) = self.project.add_site_map_item(entry) else {
            self.status = "Select an HTTP request to add to the site map.".into();
            return Task::none();
        };
        if had_audit {
            self.reset_issue_selection();
        }
        // An append leaves the indexed prefix and its capture IDs intact.
        crate::record_dirty(&mut self.dirty, &mut self.project_revision);
        self.status = "Added to site map.".into();
        let selected = self.traffic.selected;
        self.archive_added(index..self.project.entries.len());
        self.traffic.selected = selected;
        self.refresh_searches()
    }

    pub(super) fn paste_file_with(
        &mut self,
        pick: impl std::future::Future<Output = Option<std::path::PathBuf>> + Send + 'static,
    ) -> Task<M> {
        let id = self.start_draft_paste();
        let cursor = self.editors[0].cursor();
        let charset = self
            .project
            .drafts
            .get(self.draft)
            .filter(|_| !self.socket_tab())
            .and_then(|draft| http_editor_charset(draft, self.request_encoding(self.draft)));
        Task::perform(read_editor_file(pick, charset), move |result| {
            M::EditMenu(Command::FilePasted(id.clone(), cursor, result))
        })
    }

    pub(super) fn edit_command(&mut self, cmd: Command) -> Task<M> {
        use Command::*;
        let editable = self.tab == Tab::Repeater && !self.drafts.original && !self.draft_hidden();
        if let Shortcut(target, action) = cmd {
            // A listener tick can advance the queue before this key is delivered.
            if self.shortcut_editor() != Some(target) {
                return Task::none();
            }
            if let EditorTarget::Intercept(key) = target {
                let inner = match action {
                    ShortcutAction::Convert(transform) => Convert(transform),
                    ShortcutAction::Request(change) => Request(change),
                    ShortcutAction::EncodeTyping => EncodeTyping,
                };
                return self.intercept_edit_command(key, inner);
            }
            match action {
                ShortcutAction::Convert(transform) => self.convert_draft_selection(transform),
                ShortcutAction::Request(change) if !self.socket_tab() => {
                    self.change_draft_request(change);
                }
                ShortcutAction::Request(_) => {}
                ShortcutAction::EncodeTyping => self.toggle_encode_typing(),
            }
            return operation::focus("draft-editor");
        }
        if let InterceptPaste {
            key,
            id,
            cursor,
            as_request,
            result,
        } = cmd
        {
            return self.finish_intercept_paste(key, id, cursor, as_request, result);
        }
        if let AddressPasted(id, value) = cmd {
            self.finish_address_paste(id, value);
            if self.tab == Tab::Repeater
                && !self.drafts.original
                && !self.draft_hidden()
                && !self.socket_tab()
            {
                return operation::focus("draft-editor");
            }
            return Task::none();
        }
        if let FilePasted(id, cursor, result) = cmd {
            if self.take_draft_paste(&id)
                && editable
                && self.popup.is_none()
                && cursor == self.editors[0].cursor()
            {
                match result {
                    Some(Ok(text)) => self.paste_text(text),
                    Some(Err(error)) => self.status = format!("Could not read the file: {error}"),
                    None => {}
                }
                return operation::focus("draft-editor");
            }
            return Task::none();
        }
        if let Pasted(id, cursor, value) = cmd {
            if self.take_draft_paste(&id)
                && editable
                && self.popup.is_none()
                && cursor == self.editors[0].cursor()
                && let Some(text) = value
            {
                self.paste_text(text);
                return operation::focus("draft-editor");
            }
            return Task::none();
        }
        if let Some(id) = self.live_edit_menu_id() {
            self.popup = None;
            return self.live_edit_command(id, cmd);
        }
        let Some(Popup::Editor(menu)) = self.popup else {
            return Task::none();
        };
        self.popup = None;
        if let Menu::Decoder(i) = menu {
            return self.decoder_command(i, cmd);
        }
        if let Menu::Archive(key, _) = menu
            && !matches!(cmd, Save | Copy | Pretty)
        {
            return self.intercept_edit_command(key, cmd);
        }
        match cmd {
            Request(change) => {
                if editable && !self.socket_tab() && matches!(menu, Menu::Draft | Menu::Body) {
                    self.change_draft_request(change);
                    return operation::focus("draft-editor");
                }
            }
            History(_) | InterceptPaste { .. } => return Task::none(),
            AddRepeaterItemToSiteMap => return self.add_repeater_item_to_site_map(menu),
            SaveItem => {
                return self.export_editor_item_with(menu, Self::pick_editor_item("item.txt"));
            }
            CopyRepeaterUrl => {
                if let Some(url) = self.repeater_item_url(menu) {
                    return iced::clipboard::write(url);
                }
            }
            CopyRepeaterLinks => {
                let Some((base, response)) = self.repeater_link_source(menu) else {
                    return Task::none();
                };
                return Self::copy_response_links(base, response);
            }
            CopyCurl => {
                if let Some(cmd) = self.menu_curl_command(menu) {
                    self.status = "Copied curl command.".into();
                    return iced::clipboard::write(cmd);
                }
            }
            CopyHistoryLinks => {
                if let Some((base, response)) = self.history_link_source() {
                    return Self::copy_response_links(base, &response);
                }
            }
            OpenResponseInBrowser => {
                if let Some((real_url, bytes)) = self.menu_response_source(menu) {
                    self.stage_show_response(real_url, bytes);
                }
            }
            RequestInBrowser { proxied } => {
                if let Some((method, url)) = self.menu_request_browser_target(menu) {
                    if !method.eq_ignore_ascii_case("GET") && !method.eq_ignore_ascii_case("HEAD") {
                        self.status = format!(
                            "Only GET requests can be opened directly in a browser (this is {method})."
                        );
                        return Task::none();
                    }
                    if proxied {
                        let running_port = self.settings.running_ports().next();
                        if let Some(port) = running_port {
                            self.launch_proxied_browser(port, Some(url));
                        } else {
                            self.status =
                                "No proxy listener is running. Start one in Proxy settings first."
                                    .into();
                        }
                    } else {
                        self.status = match open::that(&url) {
                            Ok(()) => format!("Opened {url}"),
                            Err(e) => format!("Could not open {url}. {e}"),
                        };
                    }
                }
            }
            AddHistoryItemToSiteMap => {
                if let Some(entry) = self
                    .message_selection()
                    .and_then(|i| self.project.entries.get(i))
                    .cloned()
                {
                    return self.record_site_map_item(entry);
                }
            }
            RecordHistoryIssue => {
                if let Some(index) = self.message_selection() {
                    let selected_evidence = if let Menu::Saved(side) = menu
                        && let Some((raw, _)) = self.displayed_http(side)
                    {
                        self.panes[usize::from(side)]
                            .saved_file_selection(raw)
                            .map(str::to_owned)
                    } else {
                        None
                    };
                    let cmd = match selected_evidence {
                        Some(evidence) if !evidence.trim().is_empty() => {
                            crate::traffic::intercept::open_history_issue_with_evidence_command(
                                index, evidence,
                            )
                        }
                        _ => crate::traffic::intercept::open_history_issue_command(index),
                    };
                    return self.update(cmd);
                }
            }
            Save => return self.save_editor_text_with(menu, Self::pick_editor_selection()),
            Copy if menu == Menu::Draft => return self.draft_clipboard(false),
            Copy | Pretty => {
                let Some(text) = self.menu_text(menu, matches!(cmd, Pretty)) else {
                    return Task::none();
                };
                const LARGE_CLIPBOARD_BYTES: usize = 64 * 1024;
                let task = if matches!(cmd, Pretty) {
                    if let Menu::Saved(side) = menu {
                        iced::clipboard::write(
                            self.panes[usize::from(side)].clipboard_text(&text, true),
                        )
                    } else if text.len() >= LARGE_CLIPBOARD_BYTES {
                        Task::future(crate::workers::run(move || message_view::pretty(&text)))
                            .then(write_clipboard_result)
                    } else {
                        iced::clipboard::write(message_view::pretty(&text))
                    }
                } else {
                    iced::clipboard::write(text)
                };
                if matches!(
                    menu,
                    Menu::Draft | Menu::Body | Menu::Convert | Menu::Formats(_)
                ) {
                    return task.chain(operation::focus("draft-editor"));
                }
                return task;
            }
            SelectAll => {
                if menu == Menu::Review {
                    self.tools.workspace.editor.perform(Action::SelectAll);
                    return Task::none();
                }
                if let Menu::Saved(side) = menu {
                    return self.update(M::Pane(side, message_view::Action::SelectAll));
                }
                self.edit_draft(Action::SelectAll);
                return operation::focus("draft-editor");
            }
            _ if !editable || matches!(menu, Menu::Saved(_) | Menu::Review) => {}
            Cut => {
                return self.draft_clipboard(true);
            }
            Paste => {
                let id = self.start_draft_paste();
                let cursor = self.editors[0].cursor();
                return iced::clipboard::read()
                    .map(move |s| M::EditMenu(Pasted(id.clone(), cursor, s)));
            }
            PasteAddress if menu == Menu::Draft && !self.socket_tab() => {
                return self.begin_address_paste();
            }
            PasteAddress => {}
            InsertFile => {
                return self.paste_file_with(async {
                    rfd::AsyncFileDialog::new()
                        .set_title("Paste text from file")
                        .pick_file()
                        .await
                        .map(|file| file.path().to_path_buf())
                });
            }
            EncodeTyping => {
                self.toggle_encode_typing();
                return operation::focus("draft-editor");
            }
            Convert(transform) => {
                self.convert_draft_selection(transform);
                return operation::focus("draft-editor");
            }
            Shortcut(..) | Pasted(..) | AddressPasted(..) | FilePasted(..) => unreachable!(),
        }
        Task::none()
    }

    pub(super) fn edit_menu(&self, menu: Menu) -> View<'_> {
        self.edit_menu_with_frames(menu, None)
    }

    pub(crate) fn edit_menu_with_frames(
        &self,
        menu: Menu,
        selected: Option<Vec<kibo::websocket::FrameIndex>>,
    ) -> View<'_> {
        use Command::*;
        if menu == Menu::Highlight {
            return self.highlight_menu();
        }
        if let Menu::Archive(key, _) = menu
            && self.traffic.intercept.editor_key() != Some(key)
        {
            return btn("Selection changed", M::Dismiss).into();
        }
        let item = |name: &'static str, msg: M, enabled: bool| -> View<'_> {
            let binding = match name {
                "Copy selected URLs" => "Copy URL",
                _ => name,
            };
            let shortcut = ACTIONS
                .iter()
                .find(|a| a.name == binding)
                .map_or("", |a| self.settings.store.current.hotkeys.get(a));
            let content = row![label(name), space().width(Fill), label(shortcut).size(12)]
                .align_y(Center)
                .spacing(6);
            if enabled {
                control(content, msg, CLEAR)
                    .padding([5, 9])
                    .width(Fill)
                    .into()
            } else {
                container(label(name).color(iced::Color::from_rgb8(145, 145, 145)))
                    .padding([5, 9])
                    .into()
            }
        };
        let content_available = match menu {
            Menu::Frame(key) => self.project.frame(key).is_some_and(|f| f.has_payload()),
            Menu::Saved(_) | Menu::Draft | Menu::Review => self.tool_bytes(menu).is_some(),
            _ => true,
        };
        let action = |name, cmd| item(name, M::EditMenu(cmd), content_available);
        use crate::traffic::{self, Destination, Event as E};
        let send = |dest| self.tool_command(menu, dest);
        let comparer = || {
            item(
                "Send to Comparer",
                send(Destination::Comparer(None)),
                content_available,
            )
        };
        let decoder = || {
            item(
                "Send to Decoder",
                send(Destination::Decoder),
                content_available,
            )
        };
        if menu == Menu::Review {
            return column![
                item("Send to Repeater", M::IntruderToRepeater, true),
                hline(),
                action("Copy", Copy),
                action("Copy prettified", Pretty),
                action("Save selected text to file", Save),
                hline(),
                action("Select all", SelectAll),
                hline(),
                comparer(),
                decoder(),
            ]
            .width(314)
            .into();
        }
        if let Menu::Frame(key) = menu {
            use traffic::frames::{Action as F, Dialog};
            let open = |dialog| M::Traffic(E::Frames(F::Open(dialog)));
            let selected = selected.unwrap_or_else(|| self.selected_frames());
            let multiple = selected.len() > 1;
            let include = selected
                .iter()
                .any(|&(i, _)| !self.project.scope.contains(&self.project.entries[i].url));
            let scope = if include {
                "Add to scope"
            } else {
                "Remove from scope"
            };
            let change = M::Traffic(E::ScopeSelection(include));
            let color = self.project.frame_review(key).and_then(|r| r.highlight());
            let url = self.project.entries[key.0].url.to_string();
            return column![
                container(bold(url).wrapping(text::Wrapping::None))
                    .width(Fill)
                    .clip(true)
                    .padding([4, 9]),
                hline(),
                item(scope, change, true),
                item("Open exchange", M::Traffic(E::Open(key.0)), true),
                item(
                    "Review in Intercept",
                    M::Traffic(E::Intercept(traffic::intercept::Action::ReviewFrames(
                        selected.clone()
                    ))),
                    selected
                        .iter()
                        .any(|&k| self.project.frame(k).is_some_and(|f| f.has_payload())),
                ),
                hline(),
                item(
                    "Send to Repeater",
                    M::Traffic(E::DraftFrame(key)),
                    content_available
                ),
                comparer(),
                decoder(),
                hline(),
                item("Add notes", traffic::frame_note(key), true),
                container(traffic::highlight::choices(color, |v| M::Traffic(
                    E::Frames(F::Mark(v))
                )))
                .padding([4, 9]),
                hline(),
                item("Copy", M::Traffic(E::CopyFrame(key)), content_available),
                action("Save selected text to file", Save),
                item(
                    if multiple {
                        "Delete selected items"
                    } else {
                        "Delete item"
                    },
                    open(Dialog::Remove { all: false }),
                    true
                ),
                item("Clear history", open(Dialog::Remove { all: true }), true),
                item("Show new history window", M::OpenFrameWindow, true),
                hline(),
                item(
                    if multiple {
                        "Copy selected URLs"
                    } else {
                        "Copy URL"
                    },
                    M::Copy(
                        selected
                            .iter()
                            .map(|&(i, _)| self.project.entries[i].url.as_str())
                            .collect::<Vec<_>>()
                            .join("\n")
                    ),
                    true
                ),
                item("Proxy history documentation", open(Dialog::Help), true),
            ]
            .width(338)
            .into();
        }
        let mut items = column![];
        let navigate = |page| {
            if page == Page::Main
                && let Menu::Archive(key, _) = menu
                && let Target::Local(id) = key.target
            {
                return M::Toggle(Popup::Intercept(InterceptMenu::LiveContext(id)));
            }
            M::Toggle(Popup::Editor(match menu {
                Menu::Archive(key, _) => Menu::Archive(key, page),
                _ => match page {
                    Page::Main => Menu::Draft,
                    Page::Body => Menu::Body,
                    Page::Convert => Menu::Convert,
                    Page::Formats(i) => Menu::Formats(i),
                },
            }))
        };
        let request_tools = |raw: &str| {
            column![
                action("Paste host / URL as request", PasteAddress),
                action("Change request method", Request(RequestChange::Method)),
                item(
                    "Change body encoding    ›",
                    navigate(Page::Body),
                    !message_view::sections(raw).1.is_empty()
                ),
            ]
        };
        if let Menu::Archive(key, Page::Main) = menu {
            use kibo::editor_keys::Command as Key;
            let q = &self.traffic.intercept;
            let Some((editor, raw)) = q.copy_content(key) else {
                return btn("Close", M::Dismiss).into();
            };
            let cursor = editor.cursor();
            let selection = cursor
                .selection
                .is_some_and(|anchor| anchor != cursor.position);
            if matches!(key.target, Target::Http(..))
                && let Some((name, command)) = self.saved_partner_action()
            {
                items = items.push(item(name, command, true));
            }
            if matches!(key.target, Target::Http(_, false)) {
                items = items.push(request_tools(raw)).push(hline());
            }
            if let Some(command) = self.compare_intercept_edit() {
                items = items.push(item("Compare with original", command, true));
            }
            if let Some(url) = self.intercept_copy_url() {
                items = items.push(item("Copy URL", M::Copy(url), true));
            }
            for (name, command) in self.intercept_item_actions() {
                items = items.push(item(name, command, true));
            }
            items = items
                .push(item("Send to Repeater", self.repeater_shortcut(), true))
                .push(comparer())
                .push(decoder())
                .push(hline())
                .push(action("Undo", History(Key::Undo)))
                .push(action("Redo", History(Key::Redo)))
                .push(item("Cut", M::EditMenu(Cut), selection))
                .push(action("Copy", Copy))
                .push(action("Copy prettified", Pretty))
                .push(action("Save selected text to file", Save))
                .push(action("Paste", Paste))
                .push(action("Paste text from file", InsertFile))
                .push(action("Select all", SelectAll))
                .push(action("Delete line", History(Key::DeleteLine)))
                .push(hline())
                .push(intercept_conversions(
                    key,
                    q.encode_copy_typing(key),
                    selection,
                ));
        } else if let Menu::DecoderConvert(i, kind) = menu {
            use kibo::decoder::transforms::Kind as CodecKind;
            let back = if kind.is_some() {
                Menu::DecoderConvert(i, None)
            } else {
                Menu::Decoder(i)
            };
            items = items
                .push(item("Back", M::Toggle(Popup::Editor(back)), true))
                .push(hline());
            if let Some(kind) = kind {
                let enabled = self.decoder.can_convert(i);
                let cols = if kind == CodecKind::Hash { 2 } else { 3 };
                let mut grid = column![].spacing(2).width(Fill);
                for chunk in kind.panel_items().chunks(cols) {
                    let mut row_items = row![].spacing(4).width(Fill);
                    for &name in chunk {
                        let event = crate::decoder::Event::Convert(i, kind, name);
                        row_items = row_items.push(
                            container(item(name, M::Decoder(event), enabled))
                                .width(iced::Length::FillPortion(1)),
                        );
                    }
                    for _ in chunk.len()..cols {
                        row_items =
                            row_items.push(space().width(iced::Length::FillPortion(1)));
                    }
                    grid = grid.push(row_items);
                }
                items = items.push(grid);
            } else {
                for kind in [CodecKind::Decode, CodecKind::Encode, CodecKind::Hash] {
                    let next = Menu::DecoderConvert(i, Some(kind));
                    items = items.push(item(kind.prompt(), M::Toggle(Popup::Editor(next)), true));
                }
            }
        } else if let Menu::Decoder(i) = menu {
            use crate::decoder::Event as D;
            if self.decoder.writable(i) {
                items = items.push(item(
                    "Cut",
                    M::EditMenu(Cut),
                    self.decoder.has_selection_at(i),
                ));
            }
            items = items.push(action("Copy", Copy));
            if self.decoder.writable(i) {
                items = items.push(action("Paste", Paste));
            }
            items = items
                .push(action("Select all", SelectAll))
                .push(item(
                    "Convert selection",
                    M::Toggle(Popup::Editor(Menu::DecoderConvert(i, None))),
                    self.decoder.can_convert(i),
                ))
                .push(hline())
                .push(item("Send to Comparer", M::Decoder(D::Compare(i)), true));
            if i == 0 {
                items = items
                    .push(item(
                        "Undo last operation",
                        M::Decoder(D::Undo),
                        self.decoder.has_results(),
                    ))
                    .push(item("Clear", M::Decoder(D::Clear), true))
                    .push(hline())
                    .push(item(
                        "Undo",
                        M::Decoder(D::History(false)),
                        self.decoder.can_restore(false),
                    ))
                    .push(item(
                        "Redo",
                        M::Decoder(D::History(true)),
                        self.decoder.can_restore(true),
                    ));
            }
        } else if matches!(menu, Menu::Body | Menu::Archive(_, Page::Body)) {
            items = items
                .push(item("‹  Change body encoding", navigate(Page::Main), true))
                .push(hline());
            for (label, kind) in [
                ("Form URL-encoded", Kind::Form),
                ("Multipart", Kind::Multipart),
                ("JSON", Kind::Json),
            ] {
                items = items.push(action(label, Request(RequestChange::Body(kind))));
            }
        } else if matches!(menu, Menu::Convert | Menu::Archive(_, Page::Convert)) {
            items = items.push(item("‹  Convert selection", navigate(Page::Main), true));
            items = items.push(hline());
            for (i, (name, _)) in FORMATS.iter().enumerate() {
                items = items.push(
                    control(
                        row![label(*name), space().width(Fill), label("›")],
                        navigate(Page::Formats(i)),
                        CLEAR,
                    )
                    .padding([5, 9])
                    .width(Fill),
                );
            }
        } else if let Menu::Formats(i) | Menu::Archive(_, Page::Formats(i)) = menu {
            items = items
                .push(item("‹  Convert selection", navigate(Page::Convert), true))
                .push(hline());
            for &transform in FORMATS[i].1 {
                items = items.push(action(transform.0, Convert(transform)));
            }
        } else {
            let draft = menu == Menu::Draft;
            if matches!(menu, Menu::Saved(_)) && self.tab != Tab::Repeater {
                if self.intercept_page() && self.traffic.intercept.live().is_none() {
                    if let Some((name, command)) = self.saved_partner_action() {
                        items = items.push(item(name, command, true));
                    }
                    for (name, command) in self.intercept_item_actions() {
                        items = items.push(item(name, command, true));
                    }
                }
                let send = self.repeater_shortcut();
                let multi = matches!(send, M::Traffic(crate::traffic::Event::SelectedRequests));
                items = items.push(item("Send to Repeater", send, true));
                if !multi && let Some(i) = self.message_selection() {
                    items = items
                        .push(item("Send to Intruder", M::Traffic(E::ToIntruder(i)), true))
                        .push(item(
                            "Send to Sequencer",
                            M::Traffic(E::ToSequencer(i)),
                            true,
                        ));
                    for (name, command) in self.history_comparisons(i) {
                        items = items.push(item(name, command, true));
                    }
                }
                if matches!(self.tab, Tab::Proxy | Tab::Target) {
                    let name = if multi {
                        "Copy selected URLs"
                    } else {
                        "Copy URL"
                    };
                    items = items.push(item(
                        name,
                        M::Traffic(crate::traffic::Event::CopyUrls),
                        true,
                    ));
                    if !multi {
                        let has_response = self.menu_response_source(menu).is_some();
                        items = items
                            .push(item(
                                "Copy as curl command (bash)",
                                M::EditMenu(CopyCurl),
                                true,
                            ))
                            .push(item(
                                "Copy links in response",
                                M::EditMenu(CopyHistoryLinks),
                                has_response,
                            ))
                            .push(item(
                                "Open response in browser",
                                M::EditMenu(OpenResponseInBrowser),
                                has_response,
                            ))
                            .push(item(
                                "Request in browser (proxied)",
                                M::EditMenu(RequestInBrowser { proxied: true }),
                                true,
                            ))
                            .push(item(
                                "Request in browser (system)",
                                M::EditMenu(RequestInBrowser { proxied: false }),
                                true,
                            ));
                    }
                    items = items
                        .push(item(
                            "Add notes",
                            M::Traffic(crate::traffic::Event::AddNotes),
                            true,
                        ))
                        .push(item(
                            "Highlight    ›",
                            M::Toggle(Popup::Editor(Menu::Highlight)),
                            true,
                        ));
                    let (caption, action) = self.scope_menu_item();
                    items = items.push(item(caption, action, true));
                    if self.tab == Tab::Proxy && self.page() == 1 {
                        use crate::traffic::intercept::{Action as IA, Menu as IM};
                        items = items
                            .push(item(
                                "Review in Intercept",
                                M::Traffic(E::Intercept(IA::LoadSelected)),
                                true,
                            ))
                            .push(item(
                                "Add to site map",
                                M::EditMenu(AddHistoryItemToSiteMap),
                                !multi && self.message_selection().is_some(),
                            ))
                            .push(item(
                                "Record an issue",
                                M::EditMenu(RecordHistoryIssue),
                                !multi && self.message_selection().is_some(),
                            ))
                            .push(item(
                                if multi {
                                    "Save selected items"
                                } else {
                                    "Save item"
                                },
                                if multi {
                                    M::Traffic(E::SaveXml { selected: true })
                                } else {
                                    self.message_selection().map_or(M::Ignore, |i| {
                                        M::File(crate::FileAction::HistoryItem(i))
                                    })
                                },
                                multi || self.message_selection().is_some(),
                            ))
                            .push(hline())
                            .push(item(
                                if multi {
                                    "Delete selected items"
                                } else {
                                    "Delete item"
                                },
                                M::Traffic(E::Intercept(IA::RemoveSelected)),
                                true,
                            ))
                            .push(item(
                                "Clear history",
                                M::Toggle(Popup::Intercept(IM::Clear(self.project.entries.len()))),
                                true,
                            ));
                    }
                    if multi {
                        return items.width(286).into();
                    }
                }
                items = items.push(hline());
            }
            let selected = draft && editor_selection(&self.editors[0]).is_some();
            if draft {
                items = items.push(item("Cut", M::EditMenu(Cut), selected));
            }
            items = items
                .push(action("Copy", Copy))
                .push(action("Copy prettified", Pretty))
                .push(action("Save selected text to file", Save));
            if draft {
                items = items.push(action("Paste", Paste));
                if !self.socket_tab()
                    && let Some(raw) = self.project.drafts.get(self.draft)
                {
                    items = items.push(request_tools(raw));
                }
                items = items
                    .push(action("Paste text from file", InsertFile))
                    .push(hline())
                    .push(
                        container(
                            checkbox(self.encode_typing())
                                .label("URL-encode as you type")
                                .on_toggle(|_| M::EditMenu(EncodeTyping)),
                        )
                        .padding([5, 9]),
                    )
                    .push(item(
                        "Smart decode selection",
                        M::DraftAction(crate::drafts::Event::SmartDecode),
                        selected,
                    ))
                    .push(item(
                        "Convert selection    ›",
                        M::Toggle(Popup::Editor(Menu::Convert)),
                        selected,
                    ));
            }
            if let Menu::Saved(side) = menu
                && self.tab == Tab::Repeater
            {
                items = items.push(item(
                    "Smart decode selection",
                    M::DraftAction(crate::drafts::Event::PreviewDecode(side)),
                    self.selected_saved_text(side).is_some(),
                ));
            }
            items = items
                .push(hline())
                .push(action("Select all", SelectAll))
                .push(comparer())
                .push(decoder());
            if draft && !self.socket_tab() {
                items = items
                    .push(item(
                        "Send to Intruder",
                        M::Traffic(E::DraftToIntruder),
                        true,
                    ))
                    .push(item(
                        "Send to Sequencer",
                        M::Traffic(E::DraftToSequencer),
                        true,
                    ));
            }
            let has_url = self.repeater_item_url(menu).is_some();
            if has_url {
                items = items
                    .push(action("Copy URL", CopyRepeaterUrl))
                    .push(action("Copy as curl command (bash)", CopyCurl))
                    .push(action(
                        "Request in browser (proxied)",
                        RequestInBrowser { proxied: true },
                    ));
            }
            if self.repeater_link_source(menu).is_some() {
                items = items
                    .push(action("Copy links in response", CopyRepeaterLinks))
                    .push(action("Open response in browser", OpenResponseInBrowser));
            }
            if self.editor_item_parts(menu).is_some() {
                items = items.push(action("Save item", SaveItem));
                if has_url {
                    items = items.push(action("Add to site map", AddRepeaterItemToSiteMap));
                }
            }
            if let Menu::Saved(side) = menu {
                if let Some(command) = self.compare_intercept_edit() {
                    items = items.push(item("Compare with original", command, true));
                }
                items = items.push(item(
                    "Message actions    ›",
                    M::Toggle(Popup::Message(side)),
                    true,
                ));
            }
        }
        let max_height = match menu {
            Menu::Archive(_, Page::Main) => 520.,
            Menu::Draft if !self.socket_tab() => 472.,
            Menu::DecoderConvert(_, Some(_)) => 460.,
            _ => 390.,
        };
        let max_width = match menu {
            Menu::DecoderConvert(_, Some(_)) => 456.,
            _ => 314.,
        };
        let height = (self.height / self.zoom - 32.).clamp(80., max_height);
        let width = (self.width / self.zoom - 32.).clamp(100., max_width);
        container(scrollable(items.padding(iced::Padding::ZERO.right(12))).width(width))
            .max_height(height)
            .into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn command(app: &mut App, cmd: Command) {
        app.popup = Some(Popup::Editor(Menu::Draft));
        let _ = app.update(M::EditMenu(cmd));
    }

    #[test]
    fn menu_copy_cut_and_paste_share_selection_and_undo() {
        let mut app = App::default();
        app.create_draft("café ☕".into(), None);
        assert_eq!(
            app.menu_text(Menu::Draft, false).as_deref(),
            Some("café ☕")
        );
        command(&mut app, Command::Cut);
        assert_eq!(app.project.drafts[0], "café ☕");
        command(&mut app, Command::SelectAll);
        command(&mut app, Command::Cut);
        assert_eq!(app.project.drafts[0], "");
        let id = app.start_draft_paste();
        let cursor = app.editors[0].cursor();
        let pasted = M::EditMenu(Command::Pasted(id, cursor, Some("東京".into())));
        let _ = app.update(pasted.clone());
        assert_eq!(app.project.drafts[0], "東京");
        let _ = app.update(M::DraftAction(crate::drafts::Event::Undo(false)));
        assert_eq!(app.project.drafts[0], "");
        app.create_draft("other".into(), None);
        let _ = app.update(pasted);
        assert_eq!(app.project.drafts, ["", "other"]);
    }

    #[test]
    fn selection_conversion_and_typing_are_scoped_to_the_active_editor() {
        let mut app = App::default();
        app.create_draft("a b".into(), None);
        command(&mut app, Command::SelectAll);
        command(&mut app, Command::Convert(FORMATS[0].1[1]));
        assert_eq!(app.project.drafts[0], "a%20b");
        command(&mut app, Command::EncodeTyping);
        app.edit_draft(Action::Edit(Edit::Insert('&')));
        app.paste_text(" &".into());
        assert_eq!(app.project.drafts[0], "a%20b%26 &");
        app.create_draft("".into(), None);
        assert!(!app.encode_typing());
        app.edit_draft(Action::Edit(Edit::Insert('&')));
        assert_eq!(app.project.drafts[1], "&");
        app.open_draft(0);
        assert!(app.encode_typing());
    }

    #[test]
    fn construct_string_submenu_matches_rust_and_menu_actions_refocus_draft_editor() {
        let mut app = App::default();
        app.create_draft("ab".into(), None);
        let construct = FORMATS
            .iter()
            .find(|(group, _)| *group == "Construct string")
            .expect("Construct string conversion group");
        assert_eq!(construct.1.len(), 4);
        for (label, expected) in [
            ("Create string in JavaScript", "String.fromCharCode(97,98)"),
            ("Create string in Microsoft SQL Server", "CHAR(97)+CHAR(98)"),
            ("Create string in Oracle", "CHR(97)||CHR(98)"),
            ("Create string in MySQL", "CHAR(97,98)"),
        ] {
            app.popup = Some(Popup::Editor(Menu::Draft));
            let _ = app.update(M::EditMenu(Command::SelectAll));
            let transform = find_conversion(label).expect("conversion present");
            app.popup = Some(Popup::Editor(Menu::Draft));
            let task = app.update(M::EditMenu(Command::Convert(transform)));
            assert!(
                iced_runtime::task::into_stream(task).is_some(),
                "{label} focus task"
            );
            assert_eq!(app.project.drafts[0], expected, "{label}");
            let _ = app.update(M::DraftAction(crate::drafts::Event::Undo(false)));
            assert_eq!(app.project.drafts[0], "ab");
        }
    }
}
