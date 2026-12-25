//! Extensions workspace. Manages both plain extension folders and live out-of-process IPC extensions.
//! Folder choices and their order belong to the current UI session.
mod installed;
mod pages;
mod reference;
mod renderer;
#[cfg(test)]
mod tests;

use super::{App, Message as M, Popup, Tab, Task, View, settings, widgets::*};
use iced::{Center, Color, Fill, Length, Subscription, widget::*};
use kibo::extensions::ipc::{
    ExtensionHost, ExtensionManifest, HostAction, HttpExchangeEvent, UiEventKind, UiEventParams,
};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub(super) const PAGES: &[&str] = &[
    "Installed",
    "Store",
    "APIs",
    "Custom scan checks",
    "Script library",
    "Extensions settings",
];
pub(super) const SETTINGS: usize = PAGES.len() - 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Dialog {
    Add,
    Help(usize),
    SearchOptions,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Detail {
    #[default]
    Details,
    Ui,
    Output,
    Errors,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Picker {
    Extension,
    DefaultDirectory,
}

#[derive(Clone, Debug)]
pub(super) enum Event {
    Add,
    Browse(Picker),
    Picked(Picker, u64, Option<PathBuf>),
    ClearDirectory,
    Confirm,
    Select(usize),
    Search(String),
    Remove,
    Move(bool),
    Detail(Detail),
    ToggleLoaded(usize),
    Restart(usize),
    ScanHistory(usize),
    ClearOutput(usize),
    ClearErrors(usize),
    Poll,
    UiAction {
        ext_id: String,
        surface_id: String,
        action_id: String,
        kind: UiEventKind,
        value: Option<String>,
        checked: Option<bool>,
        row_id: Option<String>,
    },
    Reference(reference::Action),
}

#[derive(Default)]
pub(super) struct State {
    folders: Vec<PathBuf>,
    selected: Option<usize>,
    query: String,
    detail: Detail,
    draft: Option<PathBuf>,
    directory: Option<PathBuf>,
    picker_id: u64,
    reference: reference::Reference,
    pub(super) host: ExtensionHost,
    load_errors: HashMap<PathBuf, String>,
    dispatched_entries: HashSet<usize>,
}

fn send(event: Event) -> M {
    M::Extension(event)
}

fn folder_name(path: &Path) -> std::borrow::Cow<'_, str> {
    path.file_name()
        .unwrap_or(path.as_os_str())
        .to_string_lossy()
}

impl App {
    pub(super) fn extension_event(&mut self, event: Event) -> Task<M> {
        use Event as E;
        let adding = self.popup == Some(Popup::Extension(Dialog::Add));
        match event {
            E::Add => {
                self.extensions.draft = None;
                self.extensions.picker_id += 1;
                self.go(Tab::Extensions, 0);
                self.popup = Some(Popup::Extension(Dialog::Add));
            }
            E::Browse(picker) => {
                if picker == Picker::Extension && !adding {
                    return Task::none();
                }
                self.extensions.picker_id += 1;
                let ticket = self.extensions.picker_id;
                let start = self.extensions.directory.clone();
                return Task::perform(
                    async move {
                        let mut dialog = rfd::AsyncFileDialog::new().set_title(match picker {
                            Picker::Extension => "Select extension folder",
                            Picker::DefaultDirectory => "Choose the starting folder",
                        });
                        if let Some(start) = start {
                            dialog = dialog.set_directory(start);
                        }
                        dialog
                            .pick_folder()
                            .await
                            .map(|handle| handle.path().to_owned())
                    },
                    move |path| send(E::Picked(picker, ticket, path)),
                );
            }
            E::Picked(picker, ticket, path) => {
                if ticket == self.extensions.picker_id {
                    self.extensions.picker_id += 1;
                    match picker {
                        Picker::Extension if adding && path.is_some() => {
                            self.extensions.draft = path;
                        }
                        Picker::DefaultDirectory
                            if self.settings.id.is_some() && path.is_some() =>
                        {
                            self.extensions.directory = path;
                        }
                        _ => {}
                    }
                }
            }
            E::ClearDirectory => {
                self.extensions.picker_id += 1;
                self.extensions.directory = None;
            }
            E::Confirm if adding => {
                let Some(path) = self.extensions.draft.take() else {
                    return Task::none();
                };
                let i = self
                    .extensions
                    .folders
                    .iter()
                    .position(|p| p == &path)
                    .unwrap_or_else(|| {
                        self.extensions.folders.push(path.clone());
                        self.extensions.folders.len() - 1
                    });
                self.extensions.selected = Some(i);
                self.extensions.query.clear();
                self.extensions.detail = Detail::Details;
                self.popup = None;

                // Automatically launch folders containing a valid IPC extension manifest.
                if ExtensionManifest::discover(&path).is_some() {
                    self.load_ipc_extension(&path);
                    if self.extensions.host.get_by_folder(&path).is_some() {
                        self.extensions.detail = Detail::Ui;
                    }
                }
                self.sync_extension_tabs();
                return self.extensions.reveal_selection();
            }
            E::Search(query) => {
                self.extensions.query = query;
                if !self
                    .extensions
                    .selected
                    .is_some_and(|i| self.extensions.visible(i))
                {
                    self.extensions.selected = None;
                }
                return operation::snap_to("extension-list", operation::RelativeOffset::START);
            }
            E::Select(i) if self.extensions.visible(i) => self.extensions.selected = Some(i),
            E::Remove => {
                if let Some(i) = self.extensions.selected.take() {
                    let removed = self.extensions.folders.remove(i);
                    self.extensions.host.unload_folder(&removed);
                    self.extensions.load_errors.remove(&removed);
                    self.sync_extension_tabs();
                    self.extensions.selected = (i..self.extensions.folders.len())
                        .chain((0..i).rev())
                        .find(|&j| self.extensions.visible(j));
                    return self.extensions.reveal_selection();
                }
            }
            E::Move(up) => {
                if let Some((i, j)) = self.extensions.neighbour(up) {
                    self.extensions.folders.swap(i, j);
                    self.extensions.selected = Some(j);
                    return self.extensions.reveal_selection();
                }
            }
            E::Detail(detail) => self.extensions.detail = detail,
            E::ToggleLoaded(i) => {
                if let Some(path) = self.extensions.folders.get(i).cloned() {
                    let running = self
                        .extensions
                        .host
                        .get_by_folder(&path)
                        .is_some_and(|inst| inst.status().is_running());
                    if running {
                        self.extensions.host.unload_folder(&path);
                        self.status = format!("Unloaded extension '{}'.", folder_name(&path));
                    } else {
                        self.load_ipc_extension(&path);
                    }
                    self.sync_extension_tabs();
                }
            }
            E::Restart(i) => {
                if let Some(path) = self.extensions.folders.get(i).cloned() {
                    self.extensions.host.unload_folder(&path);
                    self.load_ipc_extension(&path);
                    self.sync_extension_tabs();
                }
            }
            E::ScanHistory(i) => {
                self.replay_history_to_extension(i);
            }
            E::ClearOutput(i) => {
                if let Some(path) = self.extensions.folders.get(i)
                    && let Some(inst) = self.extensions.host.get_by_folder(path)
                {
                    inst.clear_output();
                }
            }
            E::ClearErrors(i) => {
                if let Some(path) = self.extensions.folders.get(i).cloned() {
                    if let Some(inst) = self.extensions.host.get_by_folder(&path) {
                        inst.clear_errors();
                    }
                    self.extensions.load_errors.remove(&path);
                }
            }
            E::Poll => {
                self.poll_extensions();
                self.sync_extension_tabs();
            }
            E::UiAction {
                ext_id,
                surface_id,
                action_id,
                kind,
                value,
                checked,
                row_id,
            } => {
                self.extensions.host.dispatch_ui_event(
                    &ext_id,
                    UiEventParams {
                        surface_id,
                        action_id,
                        kind,
                        value,
                        checked,
                        row_id,
                    },
                );
            }
            E::Reference(action) => self.extensions.reference.update(action),
            _ => {}
        }
        Task::none()
    }

    pub(super) fn load_ipc_extension(&mut self, folder: &Path) {
        let saved_state = ExtensionManifest::load_from_dir(folder)
            .ok()
            .and_then(|(m, _)| self.project.extension_state.get(&m.id).cloned())
            .unwrap_or(serde_json::Value::Null);
        let profile = self.project.profile.label();
        match self
            .extensions
            .host
            .load_folder(folder, &self.name, profile, saved_state)
        {
            Ok(id) => {
                self.extensions.load_errors.remove(folder);
                // Seed dispatched_entries so existing history isn't flooded unexpectedly on load.
                for idx in 0..self.project.entries.len() {
                    if !self.project.entries[idx].is_waiting() {
                        self.extensions.dispatched_entries.insert(idx);
                    }
                }
                self.status = format!("Loaded IPC extension '{id}'.");
            }
            Err(err) => {
                self.extensions.load_errors.insert(folder.to_path_buf(), err.clone());
                self.status = format!("Extension load failed: {err}");
            }
        }
    }

    pub(super) fn notify_extensions_project_switched(&mut self) {
        self.extensions.dispatched_entries.clear();
        for idx in 0..self.project.entries.len() {
            if !self.project.entries[idx].is_waiting() {
                self.extensions.dispatched_entries.insert(idx);
            }
        }
        self.extensions.host.dispatch_project_switched(
            &self.name,
            self.project.profile.label(),
            &self.project.extension_state,
        );
    }

    pub(super) fn replay_history_to_extension(&mut self, folder_index: usize) {
        let Some(path) = self.extensions.folders.get(folder_index).cloned() else {
            return;
        };
        let Some((ext_id, ext_name, can_read)) = self.extensions.host.get_by_folder(&path).map(|i| {
            (
                i.manifest.id.clone(),
                i.manifest.name.clone(),
                i.manifest.has_permission(kibo::extensions::ipc::Permission::HttpRead),
            )
        }) else {
            self.status = "Start the extension before scanning existing history.".to_owned();
            return;
        };
        if !can_read {
            self.status = format!("Extension '{ext_name}' does not declare 'http_read' permission.");
            return;
        }
        let mut sent = 0usize;
        for (idx, entry) in self.project.entries.iter().enumerate() {
            if entry.is_waiting() {
                continue;
            }
            let in_scope = self.project.scope.contains(&entry.url);
            let event = HttpExchangeEvent::from_entry(idx, entry, in_scope);
            if self.extensions.host.dispatch_http_to(&ext_id, &event) {
                sent += 1;
            }
            self.extensions.dispatched_entries.insert(idx);
        }
        if sent == 0 {
            self.status = format!(
                "No matching completed HTTP entries in project history for '{ext_name}'."
            );
        } else {
            self.status = format!("Replayed {sent} HTTP exchange(s) from project history to '{ext_name}'.");
        }
    }

    pub(super) fn poll_extensions(&mut self) {
        // 1. Dispatch any newly completed HTTP exchanges to subscribed running extensions.
        if self.extensions.host.has_running() {
            for (idx, entry) in self.project.entries.iter().enumerate() {
                if entry.is_waiting() || self.extensions.dispatched_entries.contains(&idx) {
                    continue;
                }
                self.extensions.dispatched_entries.insert(idx);
                let in_scope = self.project.scope.contains(&entry.url);
                let event = HttpExchangeEvent::from_entry(idx, entry, in_scope);
                self.extensions.host.dispatch_http_completed(&event);
            }
        }

        // 2. Drain coalesced UI updates & host actions from all extensions.
        let actions = self.extensions.host.poll_all();
        for (ext_id, action) in actions {
            match action {
                HostAction::UiUpdated { .. } => {}
                HostAction::UiToast { level, message } => {
                    self.status = format!("[{ext_id}:{level}] {message}");
                }
                HostAction::AddIssue(ext_issue) => {
                    self.apply_extension_issue(&ext_id, ext_issue);
                }
                HostAction::SendToRepeater(req) => {
                    self.apply_extension_repeater(&ext_id, req);
                }
                HostAction::AddOrganizerItem(item) => {
                    self.apply_extension_organizer(&ext_id, item);
                }
                HostAction::SetProjectState { value } => {
                    self.project.extension_state.insert(ext_id, value);
                    self.dirty = true;
                }
                HostAction::GetProjectState { rpc_id } => {
                    let val = self
                        .project
                        .extension_state
                        .get(&ext_id)
                        .cloned()
                        .unwrap_or(serde_json::Value::Null);
                    self.extensions.host.reply_rpc(&ext_id, rpc_id, Ok(val));
                }
                HostAction::GetExchangeBody {
                    rpc_id,
                    index,
                    side,
                } => {
                    let reply = match self.project.entries.get(index) {
                        Some(entry) => {
                            let text = if side.eq_ignore_ascii_case("request") {
                                &entry.request
                            } else {
                                &entry.response
                            };
                            Ok(serde_json::json!({
                                "index": index,
                                "side": side,
                                "body": text,
                            }))
                        }
                        None => Err((-32004, format!("Exchange index {index} not found"))),
                    };
                    self.extensions.host.reply_rpc(&ext_id, rpc_id, reply);
                }
                HostAction::PermissionDenied { method, required } => {
                    self.status = format!(
                        "Extension '{ext_id}' blocked from '{method}' (missing '{}' permission).",
                        required.label()
                    );
                }
            }
        }
    }

    fn apply_extension_issue(&mut self, ext_id: &str, ext_issue: kibo::extensions::ipc::ExtIssue) {
        let severity = match ext_issue.severity.to_ascii_lowercase().as_str() {
            "high" => "High",
            "medium" => "Medium",
            "low" => "Low",
            _ => "Information",
        };
        let confidence = match ext_issue.confidence.to_ascii_lowercase().as_str() {
            "certain" => "Certain",
            "tentative" => "Tentative",
            _ => "Firm",
        };
        let parsed_url = ext_issue
            .url
            .as_deref()
            .and_then(|u| url::Url::parse(u).ok());
        let host = parsed_url
            .as_ref()
            .and_then(|u| u.host_str())
            .unwrap_or("")
            .to_owned();
        let path = ext_issue
            .path
            .or_else(|| parsed_url.as_ref().map(|u| u.path().to_owned()))
            .unwrap_or_else(|| "/".to_owned());
        let detail = if ext_issue.evidence.trim().is_empty() {
            ext_issue.detail
        } else if ext_issue.detail.trim().is_empty() {
            format!("Evidence: {}", ext_issue.evidence)
        } else {
            format!("{}

Evidence: {}", ext_issue.detail, ext_issue.evidence)
        };

        let issue = kibo::Issue {
            title: ext_issue.title,
            severity: severity.to_owned(),
            confidence: confidence.to_owned(),
            host,
            path,
            detail,
            remediation: ext_issue.remediation,
            source: format!("ext:{ext_id}"),
            ..Default::default()
        };

        // Deduplicate identical extension issues by title + host + path.
        let duplicate = self.project.issues.iter().any(|existing| {
            existing.title == issue.title
                && existing.host == issue.host
                && existing.path == issue.path
        });
        if !duplicate {
            self.project.issues.push(issue);
            self.dirty = true;
        }
    }

    fn apply_extension_repeater(
        &mut self,
        ext_id: &str,
        req: kibo::extensions::ipc::ExtRepeaterRequest,
    ) {
        if req.raw_request.trim().is_empty() {
            self.status = format!("Extension '{ext_id}' tried to send an empty Repeater request.");
            return;
        }
        let target_origin = req.target_origin.filter(|s| !s.trim().is_empty()).or_else(|| {
            kibo::extensions::ipc::protocol::parse_headers(&req.raw_request)
                .into_iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                .map(|(_, host)| format!("https://{host}"))
        });
        self.project.draft_counter = self.project.draft_counter.saturating_add(1);
        let number = self.project.draft_counter;
        let name = req
            .name
            .filter(|n| !n.trim().is_empty())
            .unwrap_or_else(|| format!("{ext_id} #{number}"));
        self.project.drafts.push(req.raw_request);
        self.project.draft_info.push(kibo::core::DraftInfo {
            number,
            name: name.clone(),
            target_origin,
            ..Default::default()
        });
        self.dirty = true;
        self.status = format!("Extension '{ext_id}' sent '{name}' to Repeater.");
    }

    fn apply_extension_organizer(
        &mut self,
        ext_id: &str,
        item: kibo::extensions::ipc::ExtOrganizerItem,
    ) {
        let collection = item
            .collection
            .filter(|c| !c.trim().is_empty())
            .unwrap_or_else(|| "Extensions".to_owned());
        if !self
            .project
            .organizer_collections
            .iter()
            .any(|c| c.eq_ignore_ascii_case(&collection))
        {
            self.project.organizer_collections.push(collection.clone());
        }
        let Some(idx) = item.entry_index else {
            self.status = format!(
                "Extension '{ext_id}' created Organizer folder '{collection}' (no entry index linked)."
            );
            self.dirty = true;
            return;
        };
        let Some(entry) = self.project.entries.get(idx).cloned() else {
            self.status = format!(
                "Extension '{ext_id}' referenced missing history entry #{idx} for Organizer."
            );
            return;
        };
        let duplicate = self.project.organizer_copies.iter().any(|existing| {
            existing.url == entry.url
                && existing.method == entry.method
                && existing
                    .annotation
                    .as_ref()
                    .is_some_and(|a| a.collection == collection && a.notes == item.notes)
        });
        if duplicate {
            self.status = format!("Item already saved in Organizer ({collection}).");
            return;
        }
        let mut copy = entry;
        let mut ann = copy.annotation.unwrap_or_default();
        ann.collection = collection.clone();
        ann.notes = item.notes;
        ann.source_tool = format!("ext:{ext_id}");
        copy.annotation = Some(ann);
        self.project.organizer_copies.push(copy);
        self.dirty = true;
        self.status = format!("Extension '{ext_id}' saved item to Organizer ({collection}).");
    }
}

impl State {
    pub(super) fn subscription(&self) -> Subscription<M> {
        if self.host.has_running() {
            iced::time::every(Duration::from_millis(120)).map(|_| send(Event::Poll))
        } else {
            Subscription::none()
        }
    }

    fn visible(&self, i: usize) -> bool {
        self.folders.get(i).is_some_and(|path| {
            let q = self.query.trim().to_lowercase();
            if q.is_empty() {
                return true;
            }
            if let Some(inst) = self.host.get_by_folder(path) {
                return "ipc".contains(&q)
                    || inst.manifest.name.to_lowercase().contains(&q)
                    || inst.manifest.id.to_lowercase().contains(&q)
                    || folder_name(path).to_lowercase().contains(&q);
            }
            "folder".contains(&q) || folder_name(path).to_lowercase().contains(&q)
        })
    }

    // Up and Down swap adjacent *visible* rows. Hidden folders keep their place.
    fn neighbour(&self, up: bool) -> Option<(usize, usize)> {
        let i = self.selected?;
        let j = if up {
            (0..i).rev().find(|&j| self.visible(j))
        } else {
            (i + 1..self.folders.len()).find(|&j| self.visible(j))
        }?;
        Some((i, j))
    }

    fn reveal_selection(&self) -> Task<M> {
        let Some(i) = self.selected else {
            return Task::none();
        };
        let n = (0..i).filter(|&j| self.visible(j)).count();
        let total = (0..self.folders.len()).filter(|&j| self.visible(j)).count();
        operation::snap_to(
            "extension-list",
            operation::RelativeOffset {
                x: 0.,
                y: n as f32 / total.saturating_sub(1).max(1) as f32,
            },
        )
    }

    pub(super) fn view(&self, page: usize) -> View<'_> {
        match page {
            1..=4 => responsive(move |size| {
                let width = size.width.max(800.);
                let content = match page {
                    1 => self.store(width),
                    2 => self.reference.view(width),
                    _ => self.library(page, width),
                };
                if size.width < width || size.height < 325. {
                    scrollable(
                        container(content)
                            .height(size.height.max(325.))
                            .width(width),
                    )
                    .direction(scrollable::Direction::Both {
                        vertical: Default::default(),
                        horizontal: Default::default(),
                    })
                    .height(Fill)
                    .width(Fill)
                    .into()
                } else {
                    content
                }
            })
            .into(),
            SETTINGS => container(btn(
                "Extensions settings",
                settings::Page::Extensions.open(),
            ))
            .center(Fill)
            .into(),
            _ => self.installed(),
        }
    }
}

const MUTED: Color = Color::from_rgb8(107, 107, 107);

fn help(page: usize) -> View<'static> {
    let icon = container(bold("?").size(13))
        .center(19)
        .style(|theme: &iced::Theme| container::Style {
            border: iced::Border::default()
                .width(1.5)
                .color(theme.palette().text)
                .rounded(10),
            ..Default::default()
        });
    tooltip(
        control(icon, M::Toggle(Popup::Extension(Dialog::Help(page))), CLEAR).padding(2),
        paper(
            label(format!(
                "About {}",
                PAGES.get(page).copied().unwrap_or("Extensions")
            )),
            HEAD,
        )
        .padding(6),
        tooltip::Position::Bottom,
    )
    .into()
}

fn action(caption: &'static str, message: Option<M>) -> Button<'static, M> {
    let fg = if message.is_some() { INK } else { MUTED };
    button(bold(caption).size(13).tone(fg).center().width(Fill))
        .on_press_maybe(message)
        .padding([3, 6])
        .style(|theme: &iced::Theme, status| {
            let bg = match status {
                button::Status::Disabled => WHITE,
                button::Status::Active => HEAD,
                _ => SELECTED,
            };
            button::Style {
                background: Some(surface(theme, bg).into()),
                border: iced::Border::default()
                    .width(1)
                    .rounded(4)
                    .color(surface(theme, LINE)),
                ..Default::default()
            }
        })
}

fn unavailable(caption: &'static str) -> View<'static> {
    row![checkbox(false).size(15), muted(caption)]
        .spacing(7)
        .align_y(Center)
        .into()
}

fn framed<'a>(content: impl Into<View<'a>>) -> View<'a> {
    paper(paper(content, WHITE).width(Fill).height(Fill), LINE)
        .padding(1)
        .width(Fill)
        .height(Fill)
        .into()
}

fn muted<'a>(caption: impl text::IntoFragment<'a>) -> Text<'a> {
    label(caption).tone(MUTED)
}
