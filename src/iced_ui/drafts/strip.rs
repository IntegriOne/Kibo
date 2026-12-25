//! Repeater tab commands operate on the same order as the saved draft strings.
use super::*;
use iced::advanced::widget::{Operation, operate, operation::Outcome};
use std::collections::BTreeMap;

pub(super) const HISTORY: usize = 20;
pub(super) const HISTORY_BUTTON: &str = "repeater-history-button";

// Measure the toolbar button on activation, independently of tab-strip mouse events.
#[derive(Default)]
struct HistoryButton(Option<iced::Rectangle>);

impl Operation<iced::Rectangle> for HistoryButton {
    fn traverse(&mut self, visit: &mut dyn FnMut(&mut dyn Operation<iced::Rectangle>)) {
        visit(self);
    }

    fn container(&mut self, id: Option<&Id>, bounds: iced::Rectangle) {
        if id == Some(&Id::new(HISTORY_BUTTON)) {
            self.0 = Some(bounds);
        }
    }

    fn finish(&self) -> Outcome<iced::Rectangle> {
        self.0.map_or(Outcome::None, Outcome::Some)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Close {
    Current,
    Others,
    Left,
    Right,
    All,
    Group,
    OthersInGroup,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dialog {
    Plus,
    Menu(usize),
    Rename,
    Target,
    SocketTarget,
    SelectSocket,
    TabSettings,
    HttpVersion,
    SendMenu,
    HistoryMenu,
    Search,
    Join,
    GroupMenu(usize),
    Form,
    Confirm(Close, usize),
}

#[derive(Debug, Clone)]
pub enum Command {
    Show(Dialog),
    HistoryAt(usize, iced::Rectangle),
    NewSocket,
    SetText(String),
    CommitName,
    TargetPort(String),
    TargetHttps(bool),
    TargetOverrideSni(bool),
    SaveTarget,
    SaveSocketTarget,
    Search,
    Close(Close, usize),
    Confirm,
    Bottom,
    Wrap(bool),
    NewGroup(bool),
    EditGroup(usize),
    Check(usize, bool),
    CheckAll,
    Color(usize),
    SaveGroup,
    Toggle(usize),
    Ungroup(usize),
    Join(Option<usize>),
}

#[derive(Default)]
pub(super) struct State {
    pub history_anchor: iced::Rectangle,
    pub bottom: bool,
    pub wrap: bool,
    pub text: String,
    pub search_index: usize,
    pub members: Vec<bool>,
    pub editing: Option<String>,
    pub color: usize,
    pub error: String,
    pub target_port: String,
    pub target_https: bool,
    pub target_override_sni: bool,
    pub ws_headers: String,
    pub ws_subprotocols: String,
    pub ws_selected_proxy: Option<u64>,
    pub tab_stream_draft: String,
}

pub(super) fn send(cmd: Command) -> M {
    M::DraftAction(Event::Strip(cmd))
}

impl App {
    pub(crate) fn socket_tab(&self) -> bool {
        self.socket_tab_at(self.draft)
    }

    pub(super) fn socket_tab_at(&self, index: usize) -> bool {
        self.project
            .draft_info
            .get(index)
            .is_some_and(|v| v.websocket)
    }

    fn tab_number(&self, i: usize) -> usize {
        self.project
            .draft_info
            .get(i)
            .map(|info| info.number)
            .filter(|&n| n != 0)
            .unwrap_or(i + 1)
    }

    pub(super) fn tab_name(&self, i: usize) -> String {
        match self.project.draft_info.get(i) {
            Some(info) if !info.name.trim().is_empty() => info.name.clone(),
            Some(info) if info.websocket => format!("WS {}", self.tab_number(i)),
            _ => self.tab_number(i).to_string(),
        }
    }

    pub(super) fn group(&self, i: usize) -> Option<&DraftGroup> {
        self.project.draft_info.get(i)?.group.as_ref()
    }

    pub(super) fn group_heads(&self) -> impl Iterator<Item = (usize, &DraftGroup)> {
        self.project
            .draft_info
            .iter()
            .enumerate()
            .filter_map(|(i, info)| {
                let group = info.group.as_ref()?;
                (i == 0 || self.group(i - 1) != Some(group)).then_some((i, group))
            })
    }

    pub(super) fn reveal_tab(&mut self, index: usize) {
        if self.group(index).is_some_and(|g| g.collapsed) {
            self.toggle_group(index);
        }
    }

    pub(crate) fn nearest_draft(&self, at: usize) -> usize {
        (at..self.project.drafts.len())
            .chain((0..at).rev())
            .find(|&i| !self.group(i).is_some_and(|g| g.collapsed))
            .unwrap_or(at)
    }

    pub(crate) fn draft_hidden(&self) -> bool {
        self.group(self.draft).is_some_and(|g| g.collapsed)
    }

    fn toggle_group(&mut self, index: usize) {
        let Some(group) = self.group(index).cloned() else {
            return;
        };
        for g in self
            .project
            .draft_info
            .iter_mut()
            .filter_map(|v| v.group.as_mut())
        {
            if g.name == group.name {
                g.collapsed = !group.collapsed;
            }
        }
        if self.draft_hidden() {
            let next = self.nearest_draft(self.draft);
            if next != self.draft {
                self.open_draft(next);
            }
        }
        self.mark_dirty();
    }

    pub(crate) fn draft_step(&self, forward: bool) -> M {
        let n = self.project.drafts.len();
        for step in 1..=n {
            let i = if forward {
                (self.draft + step) % n
            } else {
                (self.draft + n - step) % n
            };
            if !self.group(i).is_some_and(|g| g.collapsed) {
                return M::Draft(i);
            }
        }
        M::Ignore
    }

    pub(crate) fn tab_shortcut(&self, name: &str) -> Option<M> {
        use Command::*;
        let i = self.draft;
        let can_close = |kind| !self.draft_hidden() && self.closing(kind, i).next().is_some();
        let action = match name {
            "New WebSocket tab" => NewSocket,
            "Search tab names" => Show(Dialog::Search),
            "New tab group" | "New group" if !self.project.drafts.is_empty() => NewGroup(true),
            "Wrapped view" => Wrap(true),
            "Scrolling view" => Wrap(false),
            "Toggle tab view" => Wrap(!self.drafts.strip.wrap),
            "Close all tabs" => Close(self::Close::All, i),
            "Close other tabs" if can_close(self::Close::Others) => Close(self::Close::Others, i),
            "Close tabs to the left" if can_close(self::Close::Left) => Close(self::Close::Left, i),
            "Close tabs to the right" if can_close(self::Close::Right) => {
                Close(self::Close::Right, i)
            }
            "Close all tabs in group" => Close(self::Close::Group, i),
            "Close other tabs in group" => Close(self::Close::OthersInGroup, i),
            "Edit group" if self.group(i).is_some() => EditGroup(i),
            "Ungroup tabs" => Ungroup(i),
            _ => return None,
        };
        Some(send(action))
    }

    pub(super) fn find_tabs(&self) -> Vec<usize> {
        let query = self.drafts.strip.text.trim().to_lowercase();
        (0..self.project.drafts.len())
            .filter(|&i| {
                query.is_empty()
                    || self.tab_name(i).to_lowercase().contains(&query)
                    || self.tab_number(i).to_string() == query
            })
            .collect()
    }

    pub(crate) fn move_tab_search(&mut self, down: bool) -> Task<M> {
        let count = self.find_tabs().len();
        let state = &mut self.drafts.strip;
        state.search_index = state
            .search_index
            .saturating_add_signed(if down { 1 } else { -1 })
            .min(count.saturating_sub(1));
        let y = (state.search_index as f32 * 30. - 86.).max(0.);
        operation::scroll_to("tab-results", operation::AbsoluteOffset { x: 0., y })
    }

    pub(super) fn strip_event(&mut self, cmd: Command) -> Task<M> {
        use Command::*;
        let index = self.draft;
        match cmd {
            Show(Dialog::HistoryMenu) => {
                let tab = self.active_tab_id();
                return operate(HistoryButton::default())
                    .map(move |bounds| send(HistoryAt(tab, bounds)));
            }
            HistoryAt(tab, bounds) => {
                if self.tab == Tab::Repeater && self.active_tab_id() == tab && self.popup.is_none()
                {
                    self.drafts.strip.history_anchor = bounds;
                    self.popup = Some(Popup::Draft(Dialog::HistoryMenu));
                    return self.scroll_to_history_selection();
                }
                return Task::none();
            }
            Show(Dialog::Target) => return self.open_target_dialog(),
            Show(Dialog::SocketTarget) => {
                let seed = self.socket_target_seed();
                return self.open_socket_target_dialog(seed);
            }
            Show(Dialog::SelectSocket) => {
                return self.ws_action(super::websocket::WsAction::OpenSelectDialog);
            }
            Show(Dialog::TabSettings) => {
                let eff = self.effective_tab_settings(index);
                self.drafts.strip.tab_stream_draft = eff.stream_timeout_secs.to_string();
                self.drafts.strip.error.clear();
                self.popup = Some(Popup::Draft(Dialog::TabSettings));
                return Task::none();
            }
            Show(dialog) => {
                if let Dialog::Menu(i) = dialog
                    && i != index
                {
                    self.open_draft(i);
                }
                if dialog == Dialog::Rename
                    && (self.popup == Some(Popup::Draft(Dialog::Rename))
                        || self.draft_hidden()
                        || index >= self.project.drafts.len())
                {
                    return Task::none();
                }
                self.popup = Some(Popup::Draft(dialog));
                if matches!(dialog, Dialog::Rename | Dialog::Search) {
                    self.drafts.strip.search_index = 0;
                    self.drafts.strip.text = if dialog == Dialog::Rename {
                        self.tab_name(index)
                    } else {
                        String::new()
                    };
                    let field = if dialog == Dialog::Rename {
                        crate::widgets::TAB_NAME
                    } else {
                        "draft-name"
                    };
                    return operation::focus(field).chain(operation::select_all(field));
                }
                return Task::none();
            }
            NewSocket => {
                let seed = self.socket_target_seed();
                self.create_socket_draft(String::new());
                return self.open_socket_target_dialog(seed);
            }
            SetText(text) => {
                self.drafts.strip.text = text;
                self.drafts.strip.error.clear();
                if self.popup == Some(Popup::Draft(Dialog::Search)) {
                    self.drafts.strip.search_index = 0;
                    return operation::snap_to("tab-results", operation::RelativeOffset::START);
                }
                return Task::none();
            }
            CommitName => {
                if self.popup != Some(Popup::Draft(Dialog::Rename)) {
                    return Task::none();
                }
                let name = self.drafts.strip.text.trim().to_owned();
                if !name.is_empty() && name != self.tab_name(index) {
                    let _ = self.draft_event(Event::Rename(name));
                }
            }
            TargetPort(port) if self.popup == Some(Popup::Draft(Dialog::Target)) => {
                self.drafts.strip.target_port = port;
                self.drafts.strip.error.clear();
                return Task::none();
            }
            TargetHttps(https) if self.popup == Some(Popup::Draft(Dialog::Target)) => {
                let state = &mut self.drafts.strip;
                match (state.target_port.trim(), https) {
                    ("80", true) => state.target_port = "443".into(),
                    ("443", false) => state.target_port = "80".into(),
                    _ => {}
                }
                state.target_https = https;
                state.error.clear();
                return Task::none();
            }
            TargetOverrideSni(on) if self.popup == Some(Popup::Draft(Dialog::Target)) => {
                self.drafts.strip.target_override_sni = on;
                return Task::none();
            }
            SaveTarget => return self.save_target_dialog(),
            SaveSocketTarget => return self.save_socket_target_dialog(),
            TargetPort(_) | TargetHttps(_) | TargetOverrideSni(_) => return Task::none(),
            Search => {
                if let Some(&i) = self.find_tabs().get(self.drafts.strip.search_index) {
                    self.open_draft(i);
                } else {
                    return Task::none();
                }
            }
            Close(kind, i) => {
                if self.request_close_drafts(kind, i) {
                    return Task::none();
                }
            }
            Confirm => {
                if let Some(Popup::Draft(Dialog::Confirm(kind, i))) = self.popup {
                    self.close_drafts(kind, i);
                }
            }
            Bottom => self.drafts.strip.bottom = !self.drafts.strip.bottom,
            Wrap(on) => self.drafts.strip.wrap = on,
            NewGroup(_) | EditGroup(_) => {
                let existing = if let EditGroup(i) = cmd {
                    self.group(i).cloned()
                } else {
                    None
                };
                let n = self.group_heads().count();
                let state = &mut self.drafts.strip;
                state.text = existing
                    .as_ref()
                    .map_or_else(|| format!("Group {}", n + 1), |g| g.name.clone());
                state.color = existing
                    .as_ref()
                    .map_or(n % super::view::COLORS.len(), |g| g.color);
                state.members = self
                    .project
                    .draft_info
                    .iter()
                    .enumerate()
                    .map(|(i, v)| {
                        existing
                            .as_ref()
                            .map_or(matches!(cmd, NewGroup(true)) && i == index, |g| {
                                v.group.as_ref() == Some(g)
                            })
                    })
                    .collect();
                state.editing = existing.map(|g| g.name);
                state.error.clear();
                self.popup = Some(Popup::Draft(Dialog::Form));
                return operation::focus("draft-name").chain(operation::select_all("draft-name"));
            }
            Check(i, on) => {
                if let Some(item) = self.drafts.strip.members.get_mut(i) {
                    *item = on;
                }
                self.drafts.strip.error.clear();
                return Task::none();
            }
            CheckAll => {
                self.drafts.strip.members.fill(true);
                self.drafts.strip.error.clear();
                return Task::none();
            }
            Color(i) => {
                self.drafts.strip.color = i;
                return Task::none();
            }
            SaveGroup => {
                if !self.save_group() {
                    return Task::none();
                }
            }
            Toggle(i) => self.toggle_group(i),
            Ungroup(i) => {
                if let Some(group) = self.group(i).cloned() {
                    for info in &mut self.project.draft_info {
                        if info.group.as_ref() == Some(&group) {
                            info.group = None;
                        }
                    }
                    self.mark_dirty();
                }
            }
            Join(target) => self.join_group(target),
        }
        self.popup = None;
        Task::none()
    }

    // Joining appends to the destination. Leaving places the tab just after
    // its former group. Keep the editor, its selection and undo history alive.
    fn join_group(&mut self, target: Option<usize>) {
        let from = self.draft;
        let Some(info) = self.project.draft_info.get(from) else {
            return;
        };
        let destination = match target {
            Some(i) => {
                let Some(group) = self.group(i) else {
                    return;
                };
                Some(group.clone())
            }
            None => None,
        };
        if info.group == destination {
            return;
        }
        let anchor = destination.as_ref().or(info.group.as_ref());
        let last = self
            .project
            .draft_info
            .iter()
            .rposition(|v| v.group.as_ref() == anchor)
            .unwrap_or(from);
        let to = if last < from { last + 1 } else { last };
        let p = &mut self.project;
        if from >= p.drafts.len() || from >= p.draft_info.len() {
            return;
        }
        self.drafts
            .inactive
            .resize_with(p.drafts.len(), Default::default);
        let mut info = p.draft_info.remove(from);
        info.group = destination;
        let to = to.min(p.draft_info.len());
        p.draft_info.insert(to, info);
        let text = p.drafts.remove(from);
        p.drafts.insert(to, text);
        let saved = self.drafts.inactive.remove(from);
        self.drafts.inactive.insert(to, saved);
        self.draft = to;
        if self.draft_hidden() {
            let next = self.nearest_draft(to);
            if next != to {
                self.open_draft(next);
            }
        }
        self.mark_dirty();
    }

    fn save_group(&mut self) -> bool {
        let state = &mut self.drafts.strip;
        let name = state.text.trim();
        if name.is_empty() {
            state.error = "A tab group needs a name.".into();
            return false;
        }
        if self
            .project
            .draft_info
            .iter()
            .filter_map(|v| v.group.as_ref())
            .any(|g| {
                state.editing.as_ref() != Some(&g.name)
                    && g.name.to_lowercase() == name.to_lowercase()
            })
        {
            state.error = format!("There is already a tab group called “{name}”.");
            return false;
        }
        if !state.members.iter().any(|v| *v) {
            state.error = "Tick at least one tab to put in the group.".into();
            return false;
        }
        let (existing_id, existing_collapsed, existing_send_mode) = state
            .editing
            .as_ref()
            .and_then(|old_name| {
                self.project
                    .draft_info
                    .iter()
                    .filter_map(|v| v.group.as_ref())
                    .find(|g| &g.name == old_name)
                    .map(|g| (g.id, g.collapsed, g.send_mode))
            })
            .unwrap_or_default();
        let id = if existing_id != 0 {
            existing_id
        } else {
            self.project
                .draft_info
                .iter()
                .filter_map(|v| v.group.as_ref())
                .map(|g| g.id)
                .max()
                .unwrap_or(0)
                .saturating_add(1)
        };
        let group = DraftGroup {
            id,
            name: name.into(),
            color: state.color,
            collapsed: existing_collapsed,
            send_mode: existing_send_mode,
        };
        for (info, &member) in self.project.draft_info.iter_mut().zip(&state.members) {
            if member {
                info.group = Some(group.clone());
            } else if let Some(g) = &info.group
                && Some(&g.name) == state.editing.as_ref()
            {
                info.group = None;
            }
        }
        self.arrange_groups();
        if self.draft_hidden() {
            let next = self.nearest_draft(self.draft);
            if next != self.draft {
                self.open_draft(next);
            }
        }
        true
    }

    // Keep a group's members contiguous in their original relative order.
    // Move the saved strings and source links together, without copying text.
    pub(crate) fn arrange_groups(&mut self) {
        let p = &mut self.project;
        let mut first = BTreeMap::new();
        let mut tabs: Vec<_> = p
            .drafts
            .drain(..)
            .zip(p.draft_info.drain(..))
            .enumerate()
            .collect();
        for (i, (_, info)) in &tabs {
            if let Some(g) = &info.group {
                first.entry(g.name.clone()).or_insert(*i);
            }
        }
        tabs.sort_by_key(|(i, (_, info))| {
            info.group
                .as_ref()
                .and_then(|g| first.get(&g.name).copied())
                .unwrap_or(*i)
        });
        let active = self.draft;
        let mut inactive = std::mem::take(&mut self.drafts.inactive);
        for (old, (text, info)) in tabs {
            self.drafts
                .inactive
                .push(inactive.get_mut(old).and_then(Option::take));
            if old == active {
                self.draft = p.drafts.len();
            }
            p.drafts.push(text);
            p.draft_info.push(info);
        }
        self.mark_dirty();
    }

    fn socket_target_seed(&self) -> String {
        if self.tab == Tab::Repeater && !self.draft_hidden() {
            if self.socket_tab() {
                if let Some(url) = self.project.draft_info[self.draft].socket_url.as_ref() {
                    return url.clone();
                }
            } else if let Some(mut target) = self.current_target() {
                let scheme = match target.scheme() {
                    "https" => "wss",
                    "http" => "ws",
                    _ => return "wss://".into(),
                };
                if target.set_scheme(scheme).is_ok() {
                    return target.to_string();
                }
            }
        }
        "wss://".into()
    }

    fn open_socket_target_dialog(&mut self, seed: String) -> Task<M> {
        if self.tab != Tab::Repeater || !self.socket_tab() || self.draft_hidden() {
            return Task::none();
        }
        let info = self.project.draft_info.get(self.draft);
        self.drafts.strip.text = seed;
        self.drafts.strip.ws_headers = info.map(|i| i.socket_headers.clone()).unwrap_or_default();
        self.drafts.strip.ws_subprotocols = info
            .map(|i| i.socket_subprotocols.clone())
            .unwrap_or_default();
        self.drafts.strip.error.clear();
        self.drafts.pending_paste = None;
        self.popup = Some(Popup::Draft(Dialog::SocketTarget));
        operation::focus("repeater-socket-url").chain(operation::select_all("repeater-socket-url"))
    }

    fn save_socket_target_dialog(&mut self) -> Task<M> {
        use kibo::repeater::web_socket_tab::web_socket_uri;

        if self.popup != Some(Popup::Draft(Dialog::SocketTarget))
            || self.tab != Tab::Repeater
            || !self.socket_tab()
            || self.draft_hidden()
        {
            return Task::none();
        }
        let text = self.drafts.strip.text.trim();
        let valid = text.len() <= 8192
            && !text.chars().any(char::is_control)
            && web_socket_uri(text).is_some_and(|url| {
                url.username().is_empty() && url.password().is_none() && url.fragment().is_none()
            });
        if !valid {
            self.drafts.strip.error =
                "Enter a ws:// or wss:// URL without credentials or a fragment.".into();
            return Task::none();
        }
        let headers = self.drafts.strip.ws_headers.trim().to_owned();
        let subprotocols = self.drafts.strip.ws_subprotocols.trim().to_owned();
        let info = &mut self.project.draft_info[self.draft];
        if info.socket_url.as_deref() != Some(text)
            || info.socket_headers != headers
            || info.socket_subprotocols != subprotocols
        {
            info.socket_url = Some(text.to_owned());
            info.socket_headers = headers;
            info.socket_subprotocols = subprotocols;
            info.socket_connection_id = None;
            self.ws_target_changed();
            self.mark_dirty();
        }
        self.popup = None;
        Task::none()
    }

    pub(super) fn can_configure_target(&self) -> bool {
        self.tab == Tab::Repeater
            && !self.socket_tab()
            && !self.drafts.original
            && !self.draft_hidden()
            && self.draft < self.project.drafts.len()
    }

    fn current_target(&self) -> Option<url::Url> {
        let info = self.project.draft_info.get(self.draft)?;
        let target = info.target_origin.clone().or_else(|| {
            self.draft_source()
                .map(|i| self.project.entries[i].origin())
        })?;
        url::Url::parse(&target).ok()
    }

    fn open_target_dialog(&mut self) -> Task<M> {
        use kibo::core::http_message::HttpMessage;
        if !self.can_configure_target() {
            return Task::none();
        }
        let current = self.current_target();
        let host = current
            .as_ref()
            .and_then(url::Url::host_str)
            .map(str::to_owned)
            .or_else(|| {
                let request = HttpMessage::new(self.project.drafts[self.draft].as_bytes().to_vec());
                let header = request.header("Host")?;
                let parsed = url::Url::parse(&format!("http://{}", header.trim())).ok()?;
                parsed.host_str().map(str::to_owned)
            });
        let override_sni = self
            .project
            .draft_info
            .get(self.draft)
            .is_some_and(|i| i.override_sni);
        let state = &mut self.drafts.strip;
        state.text = host.unwrap_or_default();
        state.target_https = current.as_ref().is_some_and(|url| url.scheme() == "https");
        state.target_override_sni = override_sni;
        state.target_port = current
            .as_ref()
            .and_then(url::Url::port_or_known_default)
            .unwrap_or(80)
            .to_string();
        state.error.clear();
        self.drafts.pending_paste = None;
        self.popup = Some(Popup::Draft(Dialog::Target));
        operation::focus("repeater-target-host")
            .chain(operation::select_all("repeater-target-host"))
    }

    fn save_target_dialog(&mut self) -> Task<M> {
        if self.popup != Some(Popup::Draft(Dialog::Target)) || !self.can_configure_target() {
            return Task::none();
        }
        let state = &mut self.drafts.strip;
        let Some(target) =
            kibo::repeater::configured_origin(&state.text, &state.target_port, state.target_https)
        else {
            state.error = "Enter a valid host and a port from 1 to 65535.".into();
            return Task::none();
        };
        let override_sni = state.target_override_sni;
        self.popup = None;
        if let Some(info) = self.project.draft_info.get_mut(self.draft)
            && info.override_sni != override_sni
        {
            info.override_sni = override_sni;
            self.mark_dirty();
        }
        if self
            .current_target()
            .is_none_or(|url| url.origin().ascii_serialization() != target)
        {
            self.store_draft_state(
                self.project.drafts[self.draft].clone(),
                Some(target),
                self.editors[0].cursor(),
            );
        }
        if std::mem::take(&mut self.drafts.runtime.pending_send_after_target) {
            return self.repeater_send_single(self.draft, false);
        }
        Task::none()
    }

    pub(super) fn visible_draft_indices(&self) -> impl Iterator<Item = usize> + '_ {
        (0..self.project.drafts.len()).filter(|&i| self.group(i).is_none_or(|g| !g.collapsed))
    }

    pub(super) fn closing(&self, kind: Close, at: usize) -> impl Iterator<Item = usize> + '_ {
        let limit = if matches!(kind, Close::All | Close::Group) {
            self.project.drafts.len()
        } else {
            self.visible_draft_indices().count().saturating_sub(1)
        };
        (0..self.project.drafts.len())
            .filter(move |&i| {
                let group = self.group(i);
                match kind {
                    Close::All => true,
                    Close::Group => group.is_some() && group == self.group(at),
                    _ if group.is_some_and(|g| g.collapsed) => false,
                    Close::Current => i == at,
                    Close::OthersInGroup => group.is_some() && group == self.group(at) && i != at,
                    Close::Others => i != at,
                    Close::Right => i > at,
                    Close::Left => i < at,
                }
            })
            .take(limit)
    }

    pub(super) fn request_close_drafts(&mut self, kind: Close, i: usize) -> bool {
        if self.history_evicted_count(kind, i) > 0 {
            self.popup = Some(Popup::Draft(Dialog::Confirm(kind, i)));
            return true;
        }
        self.close_drafts(kind, i);
        false
    }

    pub(super) fn history_evicted_count(&self, kind: Close, i: usize) -> usize {
        self.drafts
            .closed
            .len()
            .saturating_add(self.closing(kind, i).count())
            .saturating_sub(HISTORY)
    }

    pub(super) fn close_drafts(&mut self, kind: Close, at: usize) {
        let mut remove = self.closing(kind, at).peekable();
        if remove.peek().is_none() {
            return;
        }
        let indices: Vec<_> = remove.collect();
        let mut removed = indices.iter().copied().peekable();
        let was_active = indices.contains(&self.draft);
        let index = self.draft - indices.partition_point(|i| *i < self.draft);
        let p = &mut self.project;
        let mut kept = Vec::with_capacity(p.drafts.len() - indices.len());
        let mut meta = Vec::with_capacity(kept.capacity());
        let mut inactive = std::mem::take(&mut self.drafts.inactive);
        let mut ungrouped = Vec::new();
        for (i, (text, mut info)) in p.drafts.drain(..).zip(p.draft_info.drain(..)).enumerate() {
            if removed.next_if_eq(&i).is_some() {
                if info.number != 0 {
                    self.drafts.runtime.cleanup_tab(info.number);
                }
                let was_grouped = info.group.take().is_some();
                if kind == Close::All && !was_grouped {
                    ungrouped.push((text, info));
                } else {
                    self.drafts.closed.push((text, info));
                }
            } else {
                kept.push(text);
                meta.push(info);
                self.drafts
                    .inactive
                    .push(inactive.get_mut(i).and_then(Option::take));
            }
        }
        // The original implementation closes ungrouped tabs right-to-left after remembering group members.
        let closed = &mut self.drafts.closed;
        closed.extend(ungrouped.into_iter().rev());
        closed.drain(..closed.len().saturating_sub(HISTORY));
        p.drafts = kept;
        p.draft_info = meta;
        self.popup = None;
        self.mark_dirty();
        if matches!(kind, Close::All | Close::Group)
            && self.visible_draft_indices().next().is_none()
        {
            let blank = self.project.drafts.len();
            self.project.push_draft(String::new(), Info::default());
            self.load_draft(blank);
            self.go(Tab::Repeater, 0);
        } else if was_active {
            let next = index.min(self.project.drafts.len() - 1);
            self.load_draft(self.nearest_draft(next));
        } else {
            self.draft = index;
        }
    }
}
