//! The Intruder workspace: numbered attack tabs, each holding its target,
//! payload positions and the payloads, resource pool and settings panes at its
//! side (from `intruder.IntruderTool`). Attacks start from here;
//! their results live in `attack_results`.
use super::attack_panels::{
    self, ExtractEvent, Host, ListEvent, ListTarget, PanelDialogs, PanelUi, PayEdit, PoolEvent,
    RuleEvent, SettingsEdit,
};
use super::{App, M, View, settings};
use crate::traffic::{side_panel::VerticalLabel, split};
use crate::widgets::*;
use iced::{
    Center, Color, Fill, Font, Length, Point, Rectangle, Renderer, Size, Task, Theme,
    advanced::{Layout, Widget, layout, mouse, renderer, text as adv_text, widget::Tree},
    alignment,
    widget::{column, *},
};
use kibo::intruder::AttackType;
use kibo::intruder::intruder_tool::AttackTab;
use kibo::intruder::payloads_panel::MAX_SETS;
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Panel {
    Payloads,
    Resources,
    Settings,
}

/// A close awaiting the user's choice, following Settings > Tools > Intruder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseChoice {
    Background,
    Delete,
    Save,
    Memory,
}

/// One field of the results-window filter dialog being edited.
#[derive(Debug, Clone)]
pub enum FilterField {
    Unanswered(bool),
    Term(String),
    Regex(bool),
    Case(bool),
    Negative(bool),
    Class(usize, bool),
    Notes(bool),
    Highlighted(bool),
    ToggleHelp,
    ShowAll,
    HideAll,
    Revert,
    Apply,
    Cancel,
}

/// The layout the side dock keeps: which panel is open, where it stands and
/// how wide it is, plus which of the payloads pane's sections are folded.
#[derive(Debug, Clone, Default)]
pub struct DockState {
    pub(crate) initialized: bool,
    pub(crate) panel: Option<Panel>,
    pub(crate) left: bool,
    pub(crate) width: Option<f32>,
}

impl DockState {
    /// Apply the defaults once, the way SideDock does on its first layout.
    pub(crate) fn initialize(&mut self, width: f32, prefs: &settings::Preferences) {
        if !self.initialized && width > 0. {
            self.initialized = true;
            self.left = prefs.intruder_left;
            if !prefs.intruder_collapsed && width >= STRIP + PANEL_WIDTH + REQUEST_MIN {
                self.panel = Some(Panel::Payloads);
            }
        }
    }

    pub(crate) fn widths(&self, width: f32) -> (f32, f32) {
        let available = (width - STRIP).max(0.);
        if self.panel.is_none() {
            return (available, 0.);
        }
        let available = (available - split::GAP).max(0.);
        let side = self
            .width
            .unwrap_or(PANEL_WIDTH)
            .max(310.)
            .min((available - REQUEST_MIN).max(0.));
        (available - side, side)
    }
}

#[derive(Debug, Clone)]
pub enum Event {
    New,
    Duplicate(usize),
    Menu(usize),
    Rename(usize),
    Name(String),
    Commit,
    CloseOthers(usize),
    CloseLeft(usize),
    CloseRight(usize),
    Select(usize),
    Close(usize),
    Bottom,
    TabSearch,
    FindTab,
    Results(bool),
    Panel(Panel),
    HidePanel,
    DockLeft(bool),
    Resize(Option<f32>),
    AttackHelp,
    PositionsHelp,
    LearnMore,
    // The attack configuration.
    TargetUrl(String),
    UpdateHost(bool),
    AttackType(AttackType),
    AttackMenu(bool),
    RequestEdit(text_editor::Action),
    EditorSearch(String),
    EditorStep(bool),
    EditorMenu(bool),
    EditorWrap(bool),
    AddMark,
    ClearMarks,
    AutoMark,
    Start,
    StartAnyway,
    ErrorsClose,
    DialogClose,
    PayloadsIntroClose { never: bool },
    // Side panels.
    Pay(PayEdit),
    Rules(RuleEvent),
    Extract(ExtractEvent),
    List(ListTarget, ListEvent),
    Pool(PoolEvent),
    Settings(SettingsEdit),
    IteratorEdit(text_editor::Action),
}

/// Informational notice dialogs shown from the Positions/Payloads help buttons.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HelpNotice {
    Attack,
    Positions,
    PayloadsLearnMore,
}

/// Shared search, line-wrap, and `§...§` marker layout state for a Positions request editor.
pub(crate) struct EditorSearch {
    pub(super) query: String,
    pub(super) wrap: bool,
    pub(super) menu_open: bool,
    pub(super) matches: crate::message_view::Matches,
    pub(super) line_starts: Vec<usize>,
    pub(super) marker_ranges: Vec<std::ops::Range<usize>>,
}

impl Default for EditorSearch {
    fn default() -> Self {
        Self {
            query: String::new(),
            wrap: true,
            menu_open: false,
            matches: crate::message_view::Matches::default(),
            line_starts: Vec::new(),
            marker_ranges: Vec::new(),
        }
    }
}

impl EditorSearch {
    /// Recompute marker spans, line offsets, and search matches for `text`.
    pub(super) fn sync(&mut self, text: &str) {
        self.marker_ranges.clear();
        let mut cursor = 0usize;
        let mark_len = '§'.len_utf8();
        while let Some(rel_start) = text[cursor..].find('§') {
            let start = cursor + rel_start;
            let after_open = start + mark_len;
            let Some(rel_end) = text[after_open..].find('§') else {
                break;
            };
            let end = after_open + rel_end + mark_len;
            self.marker_ranges.push(start..end);
            cursor = end;
        }
        self.line_starts.clear();
        self.line_starts.push(0);
        self.line_starts
            .extend(text.match_indices('\n').map(|(i, _)| i + 1));
        if self.query.is_empty() {
            self.matches = crate::message_view::Matches::default();
        } else {
            self.matches = crate::message_view::Matches::search(text, &self.query, false, false);
        }
    }

    /// Move the editor selection to the next or previous search match.
    pub(super) fn step(&mut self, forward: bool, editor: &mut text_editor::Content) {
        if self.query.is_empty() {
            return;
        }
        if let Some(start) = self.matches.step(forward)
            && let Some(active_idx) = self.matches.active
            && let Some(hit) = self.matches.ranges.get(active_idx)
        {
            let end = hit.end;
            let position = |at: usize| {
                let line = self
                    .line_starts
                    .partition_point(|&offset| offset <= at)
                    .saturating_sub(1);
                let col = at.saturating_sub(self.line_starts.get(line).copied().unwrap_or(0));
                text_editor::Position { line, column: col }
            };
            editor.move_to(text_editor::Cursor {
                position: position(end),
                selection: Some(position(start)),
            });
        }
    }

    /// With nothing searched for, the tinted payload positions are the highlights
    /// (matching `PositionsPanel:302`).
    pub(super) fn highlight_count(&self, positions: usize) -> usize {
        if self.query.is_empty() {
            positions
        } else {
            self.matches.ranges.len()
        }
    }
}

fn send(event: Event) -> M {
    M::Tool(super::Event::Review(event))
}

/// One attack tab: its model and the layout its panes keep.
pub(crate) struct Sheet {
    // Distinguish live sheets after reordering or replacing the workspace.
    pub(crate) id: iced::widget::Id,
    /// Stable 1-based tab number (does not shift when earlier tabs are closed).
    pub(crate) number: usize,
    pub(crate) tab: AttackTab,
    dock: DockState,
}

impl Sheet {
    fn new_numbered(number: usize, title: impl Into<String>) -> Self {
        Self {
            id: iced::widget::Id::unique(),
            number,
            tab: AttackTab::new(title),
            dock: DockState::default(),
        }
    }
}

/// The Intruder workspace: one tab per attack configuration.
pub(crate) struct Workspace {
    pub(crate) sheets: Vec<Sheet>,
    pub(crate) active: usize,
    next: usize,
    pub(crate) results: bool,
    tab_name: String,
    /// The active sheet's request editor, swapped in when the tab changes.
    pub(crate) editor: text_editor::Content,
    /// The custom iterator's items editor for the set in front.
    pub(crate) iterator_editor: text_editor::Content,
    pub(crate) ui: PanelUi,
    pub(crate) dialogs: PanelDialogs,
    /// The problems Start attack found, awaiting Ignore or Go back.
    pub(crate) errors: Option<Vec<String>>,
    /// Any open help/info NoticeDialog.
    pub(super) notice: Option<HelpNotice>,
    /// Positions editor search, wrapping, and marker highlight state.
    pub(super) search: EditorSearch,
    payload_intro_closed: bool,
    bottom: bool,
}

pub(crate) const STRIP: f32 = 37.;
pub(crate) const PANEL_WIDTH: f32 = 455.;
pub(crate) const REQUEST_MIN: f32 = 420.;

/// Sand primary accent (`#EEDEC5`), shared with the rest of Kibo.
pub(super) use crate::widgets::ACCENT;
/// Error top bar and warning triangle colour from `NoticeDialog` (`#D6213F`).
pub(super) const NOTICE_RED: Color = Color::from_rgb8(0xD6, 0x21, 0x3F);
/// Info top bar and info circle colour from `NoticeDialog` (`#26649D`).
pub(super) const NOTICE_BLUE: Color = Color::from_rgb8(0x26, 0x64, 0x9D);

impl Default for Workspace {
    fn default() -> Self {
        let initial = AttackTab::default().positions.text;
        let mut search = EditorSearch::default();
        search.sync(&initial);
        Self {
            sheets: vec![Sheet::new_numbered(1, "1")],
            active: 0,
            next: 2,
            results: false,
            tab_name: String::new(),
            editor: text_editor::Content::with_text(&initial),
            iterator_editor: text_editor::Content::new(),
            ui: PanelUi::default(),
            dialogs: PanelDialogs::default(),
            errors: None,
            notice: None,
            search,
            payload_intro_closed: false,
            bottom: false,
        }
    }
}

impl Workspace {
    pub(crate) fn configure(
        &mut self,
        _p: &settings::Preferences,
        _old: Option<&settings::Preferences>,
    ) {
    }

    pub(crate) fn shortcut(&self, key: &str) -> Option<M> {
        if self.results {
            return None;
        }
        Some(match key {
            "=" | "-" => send(Event::Select(if key == "=" {
                (self.active + 1) % self.sheets.len()
            } else {
                (self.active + self.sheets.len() - 1) % self.sheets.len()
            })),
            _ => return None,
        })
    }

    pub(crate) fn tab_action(&self, name: &str) -> Option<M> {
        self.menu_action(name, self.active)
    }

    fn menu_action(&self, name: &str, i: usize) -> Option<M> {
        let many = self.sheets.len() > 1;
        Some(send(match name {
            "New Intruder tab" => Event::New,
            "Search tab names" => Event::TabSearch,
            "Rename tab" => Event::Rename(i),
            "Duplicate tab" => Event::Duplicate(i),
            "Close tab" if many => Event::Close(i),
            "Close other tabs" if many => Event::CloseOthers(i),
            "Close tabs to the left" if i > 0 => Event::CloseLeft(i),
            "Close tabs to the right" if i + 1 < self.sheets.len() => Event::CloseRight(i),
            _ => return None,
        }))
    }

    /// Open a new attack tab for a request sent to Intruder, and select it.
    pub(crate) fn open_request(
        &mut self,
        service: &kibo::core::http_service::HttpService,
        request: &str,
        append: bool,
    ) {
        let number = self.next;
        let title = number.to_string();
        self.next += 1;
        let mut sheet = Sheet::new_numbered(number, title);
        sheet.tab.target.url = service.url();
        sheet.tab.positions.set_marked_text(request.to_owned());
        sheet.tab.positions.auto_place(append);
        sheet.tab.sync_positions();
        self.sheets.push(sheet);
        self.active = self.sheets.len() - 1;
        self.load_editor();
        self.results = false;
    }

    pub(crate) fn menu(&self, i: usize) -> View<'_> {
        let mut list = column![];
        for name in [
            "Rename tab",
            "Duplicate tab",
            "Close tab",
            "Close other tabs",
            "Close tabs to the left",
            "Close tabs to the right",
        ] {
            if name == "Close tab" {
                list = list.push(hline());
            }
            list = if let Some(msg) = self.menu_action(name, i) {
                list.push(control(label(name), msg, CLEAR).width(Fill))
            } else {
                list.push(
                    container(label(name).color(iced::Color::from_rgb8(142, 142, 142)))
                        .padding([5, 10]),
                )
            };
        }
        list.width(216).into()
    }

    pub(crate) fn search_dialog(&self) -> View<'_> {
        let submit = send(Event::FindTab);
        column![
            title("Search tabs"),
            field("Tab name or number", &self.tab_name, |v| send(Event::Name(
                v
            )))
            .id("review-name")
            .on_submit(submit.clone()),
            row![
                space().width(Fill),
                btn("Cancel", M::Dismiss),
                primary("OK", submit)
            ]
            .spacing(7)
        ]
        .spacing(12)
        .padding(14)
        .width(320)
        .into()
    }

    /// The tab the events and views act on.
    pub(crate) fn sheet(&self) -> &Sheet {
        &self.sheets[self.active.min(self.sheets.len() - 1)]
    }

    pub(crate) fn sheet_mut(&mut self) -> &mut Sheet {
        let active = self.active.min(self.sheets.len() - 1);
        &mut self.sheets[active]
    }

    pub(crate) fn tab(&self) -> &AttackTab {
        &self.sheet().tab
    }

    pub(crate) fn tab_mut(&mut self) -> &mut AttackTab {
        &mut self.sheet_mut().tab
    }

    /// Re-derive the payload sets, iterator editor, and highlight spans after the request changed.
    fn sync(&mut self) {
        self.tab_mut().sync_positions();
        let text = self.sheet().tab.positions.text.clone();
        self.search.sync(&text);
        self.sync_iterator_editor();
    }

    /// Load the iterator items of the set in front into its editor.
    fn sync_iterator_editor(&mut self) {
        let index = self.tab().payloads.selected_set.min(MAX_SETS - 1);
        let set = &self.tab().payloads.sets[index];
        let position = set.custom_iterator.active_position.min(7);
        let text = set.custom_iterator.items[position].clone();
        self.iterator_editor = text_editor::Content::with_text(&text);
    }

    /// Swap the request editor in for the tab now in front.
    pub(crate) fn load_editor(&mut self) {
        let text = self.sheet().tab.positions.text.clone();
        self.editor = text_editor::Content::with_text(&text);
        self.search.sync(&text);
        self.sync_iterator_editor();
        self.ui = PanelUi::default();
        self.dialogs = PanelDialogs::default();
    }

    /// The active sheet's `(left, panel, width)` layout tuple, for the tests.
    #[cfg(test)]
    pub(crate) fn panel_layout(&self) -> (bool, Option<Panel>, Option<f32>) {
        let d = &self.sheet().dock;
        (d.left, d.panel, d.width)
    }

    pub(crate) fn update(&mut self, event: Event, prefs: &mut settings::Preferences) {
        match event {
            Event::Rename(i) => {
                if i < self.sheets.len() {
                    self.active = i;
                    self.tab_name = self.sheets[i].tab.title.clone();
                }
            }
            Event::Name(text) => self.tab_name = text,
            Event::Commit => {
                let name = self.tab_name.trim();
                if !name.is_empty() {
                    self.sheet_mut().tab.title = name.to_owned();
                }
            }
            Event::CloseLeft(i) | Event::CloseRight(i) | Event::CloseOthers(i) => {
                if i < self.sheets.len() {
                    if !matches!(event, Event::CloseLeft(_)) {
                        self.sheets.truncate(i + 1);
                    }
                    self.active = i;
                    if !matches!(event, Event::CloseRight(_)) {
                        self.sheets.drain(..i);
                        self.active = 0;
                    }
                    self.load_editor();
                }
            }
            Event::New | Event::Duplicate(_) => {
                self.results = false;
                let number = self.next;
                let title = number.to_string();
                let mut sheet = match event {
                    Event::Duplicate(at) => self.sheets.get(at).map(|s| {
                        let mut copy = Sheet::new_numbered(number, title.clone());
                        copy.tab = s.tab.clone();
                        copy.tab.title = title.clone();
                        copy
                    }),
                    _ => None,
                }
                .unwrap_or_else(|| Sheet::new_numbered(number, title.clone()));
                // A new tab may start as a copy of the first or the last tab's configuration
                // (type, payloads, resource pool, settings — not target or request).
                if matches!(event, Event::New)
                    && prefs.intruder_new_tab != settings::NewTab::Default
                {
                    let source = if prefs.intruder_new_tab == settings::NewTab::FirstTab {
                        self.sheets.first()
                    } else {
                        self.sheets.last()
                    };
                    if let Some(source) = source {
                        sheet.tab.apply_config_from(&source.tab);
                    }
                }
                sheet.dock = DockState::default();
                self.next += 1;
                self.sheets.push(sheet);
                self.active = self.sheets.len() - 1;
                self.load_editor();
            }
            Event::Menu(i) | Event::Select(i) => {
                if i < self.sheets.len() {
                    self.active = i;
                    self.load_editor();
                }
            }
            Event::Close(i) => {
                if i < self.sheets.len() && self.sheets.len() > 1 {
                    self.sheets.remove(i);
                    if i < self.active || self.active == self.sheets.len() {
                        self.active -= 1;
                    }
                    self.load_editor();
                }
            }
            Event::TabSearch => self.tab_name.clear(),
            Event::FindTab => {
                let query = self.tab_name.trim().to_lowercase();
                if !query.is_empty()
                    && let Some(index) = self
                        .sheets
                        .iter()
                        .position(|s| s.tab.title.to_lowercase().contains(&query))
                {
                    self.active = index;
                    self.load_editor();
                }
            }
            Event::Results(show) => self.results = show,
            Event::Bottom => self.bottom = !self.bottom,
            Event::Panel(p) => self.sheet_mut().dock.panel = Some(p),
            Event::HidePanel => self.sheet_mut().dock.panel = None,
            Event::DockLeft(left) => self.sheet_mut().dock.left = left,
            Event::Resize(width) => {
                self.sheet_mut().dock.width = width.map(f32::round);
            }
            Event::AttackHelp => {
                self.notice = Some(HelpNotice::Attack);
            }
            Event::PositionsHelp => {
                self.notice = Some(HelpNotice::Positions);
            }
            Event::LearnMore => {
                self.notice = Some(HelpNotice::PayloadsLearnMore);
            }
            Event::TargetUrl(url) => self.tab_mut().target.url = url,
            Event::UpdateHost(on) => self.tab_mut().target.update_host_header = on,
            Event::AttackType(t) => {
                self.tab_mut().positions.attack_type = t;
                self.ui.attack_menu_open = false;
                self.sync();
            }
            Event::AttackMenu(open) => self.ui.attack_menu_open = open,
            Event::RequestEdit(edit) => {
                self.editor.perform(edit);
                let text = self.editor.text();
                self.tab_mut().positions.text = text;
                self.sync();
            }
            Event::EditorSearch(query) => {
                self.search.query = query;
                let text = self.sheet().tab.positions.text.clone();
                self.search.sync(&text);
            }
            Event::EditorStep(forward) => {
                self.search.step(forward, &mut self.editor);
            }
            Event::EditorMenu(open) => self.search.menu_open = open,
            Event::EditorWrap(wrap) => {
                self.search.wrap = wrap;
                self.search.menu_open = false;
            }
            Event::AddMark => {
                let selection = editor_selection(&self.editor);
                self.tab_mut().positions.add_marker(selection);
                self.editor = text_editor::Content::with_text(&self.sheet().tab.positions.text);
                self.sync();
            }
            Event::ClearMarks => {
                self.search.menu_open = false;
                self.tab_mut().positions.clear_markers();
                self.editor = text_editor::Content::with_text(&self.sheet().tab.positions.text);
                self.sync();
            }
            Event::AutoMark => {
                let append = prefs.intruder_auto_place_append;
                self.tab_mut().positions.auto_place(append);
                self.editor = text_editor::Content::with_text(&self.sheet().tab.positions.text);
                self.sync();
            }
            Event::Start | Event::StartAnyway => {}
            Event::ErrorsClose => self.errors = None,
            Event::DialogClose => {
                self.errors = None;
                self.notice = None;
                self.dialogs = PanelDialogs::default();
            }
            Event::PayloadsIntroClose { never } => {
                self.payload_intro_closed = true;
                if never {
                    prefs.hide_intruder_payloads_intro = true;
                }
            }
            Event::Pay(edit) => self.pay(edit, prefs),
            Event::Rules(event) => self.rules(event),
            Event::Extract(event) => self.extract(event),
            Event::List(target, event) => self.list(target, event),
            Event::Pool(event) => self.pool(event),
            Event::Settings(edit) => self.settings(edit),
            Event::IteratorEdit(action) => {
                self.iterator_editor.perform(action);
                let text = self.iterator_editor.text();
                let index = self.tab().payloads.selected_set.min(MAX_SETS - 1);
                let set = &mut self.tab_mut().payloads.sets[index];
                let position = set.custom_iterator.active_position.min(7);
                set.custom_iterator.items[position] = text;
            }
        }
    }

    /// A copy of the active tab, for starting an attack or saving its config.
    pub(crate) fn active_tab(&self) -> AttackTab {
        self.sheet().tab.clone()
    }

    /// Keep Intruder tab numbering above any restored numeric title.
    pub(crate) fn next_id(&self) -> usize {
        self.next
    }

    /// The tabs as the project stores them, in order.
    pub(crate) fn tabs_for_project(&self) -> Vec<AttackTab> {
        self.sheets.iter().map(|s| s.tab.clone()).collect()
    }

    /// Restore the tabs a project saved, then put the first one in front.
    pub(crate) fn restore_tabs(&mut self, tabs: Vec<AttackTab>, counter: usize) {
        if tabs.is_empty() {
            return;
        }
        let mut used = std::collections::HashSet::new();
        let mut next = counter.max(1);
        for tab in &tabs {
            if let Ok(n) = tab.title.trim().parse::<usize>()
                && n > 0
            {
                next = next.max(n.saturating_add(1));
            }
        }
        let mut sheets = Vec::with_capacity(tabs.len());
        for tab in tabs {
            let number = match tab.title.trim().parse::<usize>().ok().filter(|&n| n > 0) {
                Some(n) if used.insert(n) => n,
                _ => {
                    let n = next;
                    next = next.saturating_add(1);
                    used.insert(n);
                    n
                }
            };
            sheets.push(Sheet {
                id: iced::widget::Id::unique(),
                number,
                tab,
                dock: DockState::default(),
            });
        }
        self.sheets = sheets;
        self.active = 0;
        self.next = next.max(self.next);
        self.load_editor();
    }

    /// Apply a stored configuration (`.properties` or JSON) to the tab in front,
    /// keeping its target and request intact.
    pub(crate) fn apply_config_report(
        &mut self,
        config: &str,
    ) -> kibo::intruder::intruder_tool::ConfigImportReport {
        let report = self.sheet_mut().tab.import_config_detailed(config);
        if report.applied {
            self.sync_iterator_editor();
        }
        report
    }

    #[cfg(test)]
    pub(crate) fn apply_config(&mut self, config: &str) -> bool {
        self.apply_config_report(config).applied
    }

    /// Copy the active tab's attack configuration to another tab (or a new tab when `None`).
    pub(crate) fn copy_config_to(&mut self, to: Option<usize>) {
        let src = self.sheet().tab.clone();
        match to {
            Some(index) => {
                if let Some(dest) = self.sheets.get_mut(index) {
                    dest.tab.apply_config_from(&src);
                }
                if index == self.active {
                    self.sync_iterator_editor();
                }
            }
            None => {
                let number = self.next;
                let title = number.to_string();
                self.next += 1;
                let mut sheet = Sheet::new_numbered(number, title);
                sheet.tab.apply_config_from(&src);
                self.sheets.push(sheet);
                self.active = self.sheets.len() - 1;
                self.results = false;
                self.load_editor();
            }
        }
    }

    /// The configuration of the tab in front, as `.properties` text for a file or library.
    pub(crate) fn config_text(&self) -> String {
        self.sheet().tab.export_config_text()
    }

    fn pay(&mut self, edit: PayEdit, prefs: &settings::Preferences) {
        let dir = if prefs.intruder_lists_custom {
            prefs.intruder_lists_dir.as_str()
        } else {
            ""
        };
        let active = self.active.min(self.sheets.len() - 1);
        let iterator_changed = attack_panels::apply_pay(
            dir,
            &mut self.sheets[active].tab,
            &mut self.ui,
            &mut self.dialogs,
            edit,
        );
        if iterator_changed {
            self.sync_iterator_editor();
        }
    }

    fn rules(&mut self, event: RuleEvent) {
        let active = self.active.min(self.sheets.len() - 1);
        attack_panels::apply_rules(
            &mut self.sheets[active].tab,
            &mut self.ui,
            &mut self.dialogs,
            event,
        );
    }

    fn extract(&mut self, event: ExtractEvent) {
        let active = self.active.min(self.sheets.len() - 1);
        attack_panels::apply_extract(
            &mut self.sheets[active].tab,
            &mut self.ui,
            &mut self.dialogs,
            event,
        );
    }

    fn list(&mut self, target: ListTarget, event: ListEvent) {
        let active = self.active.min(self.sheets.len() - 1);
        attack_panels::apply_list(&mut self.sheets[active].tab, &mut self.ui, target, event);
    }

    fn pool(&mut self, event: PoolEvent) {
        let active = self.active.min(self.sheets.len() - 1);
        attack_panels::apply_pool(&mut self.sheets[active].tab, &mut self.ui, event);
    }

    fn settings(&mut self, edit: SettingsEdit) {
        let active = self.active.min(self.sheets.len() - 1);
        attack_panels::apply_settings(&mut self.sheets[active].tab, &mut self.ui, edit);
    }

    // ---------------------------------------------------------------- views

    pub(crate) fn reveal_tab(&self) -> Task<M> {
        let x = self.active as f32 / (self.sheets.len() - 1).max(1) as f32;
        operation::snap_to("review-tabs", operation::RelativeOffset { x, y: 0. })
    }

    fn tabs(&self, renaming: bool) -> View<'_> {
        let mut items = row![].align_y(Center).spacing(6);
        for (i, sheet) in self.sheets.iter().enumerate() {
            let selected = i == self.active;
            let editing = selected && renaming;
            let name = if editing {
                &self.tab_name
            } else {
                &sheet.tab.title
            };
            // The close mark has a reserved slot, so picking a tab never moves its neighbours.
            let width = tab_width(name);
            let name_area: View = if editing {
                tab_title(name, |v| send(Event::Name(v)), None)
            } else {
                let title = container(label(name.clone()).wrapping(text::Wrapping::None))
                    .padding([0, 6])
                    .width(Fill)
                    .center_y(23)
                    .clip(true)
                    .align_x(if selected {
                        iced::Left
                    } else {
                        iced::alignment::Horizontal::Center
                    });
                mouse_area(title)
                    .on_press(send(Event::Select(i)))
                    .on_right_press(send(Event::Menu(i)))
                    .on_double_click(send(Event::Rename(i)))
                    .on_middle_press(send(Event::Close(i)))
                    .interaction(iced::mouse::Interaction::Pointer)
                    .into()
            };
            let mut head = row![name_area].width(width).height(23).align_y(Center);
            if selected {
                let icon = glyph("\u{e711}", "×", 12.);
                head = if self.sheets.len() > 1 {
                    head.push(control(icon, send(Event::Close(i)), CLEAR).padding(4))
                } else {
                    head.push(
                        container(icon.color(iced::Color::from_rgb8(147, 147, 147))).padding(4),
                    )
                };
            }
            let tab = container(column![
                head,
                bar(if selected { ACCENT } else { CLEAR }, width, 3)
            ])
            .width(width)
            .style(|theme| container::Style {
                background: Some(surface(theme, HEAD).into()),
                border: iced::border::rounded(4),
                ..Default::default()
            });
            let item: View = if editing {
                tab.into()
            } else {
                tooltip(
                    tab,
                    paper(label(name.clone()), HEAD).padding(5),
                    tooltip::Position::Bottom,
                )
                .delay(iced::time::Duration::from_millis(500))
                .into()
            };
            items = items.push(item);
        }
        items = items.push(control(label("+").size(21), send(Event::New), CLEAR).padding([0, 4]));
        let strip = row![
            scrollable(items)
                .id("review-tabs")
                .direction(scrollable::Direction::Horizontal(Default::default()))
                .width(Fill)
                .height(33)
        ]
        .align_y(Center)
        .spacing(5);
        let strip = strip
            .push(link("Results", send(Event::Results(true))))
            .push(control(glyph("\u{e721}", "⌕", 16.), send(Event::TabSearch), CLEAR).padding(4))
            .push(
                control(
                    label(if self.bottom { "⌄" } else { "⌃" }).size(17),
                    send(Event::Bottom),
                    CLEAR,
                )
                .padding(3),
            );
        paper(strip, BG)
            .padding([0, 10])
            .center_y(46)
            .width(Fill)
            .into()
    }

    /// The open side panel's content: the payloads, resource pool or settings pane.
    fn dock_side<'a>(
        &'a self,
        panel: Panel,
        pools: &'a [kibo::core::resource_pool::ResourcePool],
        prefs: &'a settings::Preferences,
    ) -> View<'a> {
        let host = Host::Tab;
        let name = match panel {
            Panel::Payloads => "Payloads",
            Panel::Resources => "Resource pool",
            Panel::Settings => "Settings",
        };
        let mut header = row![title(name.to_owned()), space().width(Fill)].align_y(Center);
        for (mark, hint, event, selected) in [
            (
                "◧",
                "Dock on left",
                Event::DockLeft(true),
                self.sheet().dock.left,
            ),
            (
                "◨",
                "Dock on right",
                Event::DockLeft(false),
                !self.sheet().dock.left,
            ),
            ("×", "Close panel", Event::HidePanel, false),
        ] {
            let close = matches!(event, Event::HidePanel);
            let icon = label(mark).size(if close { 21 } else { 16 });
            let icon = if selected {
                icon.on_accent_fg()
            } else {
                icon.tone(INK)
            };
            header = header.push(tooltip(
                control(
                    container(icon).center_x(26).center_y(21),
                    send(event),
                    if selected {
                        ACCENT
                    } else if close {
                        CLEAR
                    } else {
                        HEAD
                    },
                )
                .padding(0),
                paper(label(hint), HEAD).padding(5),
                tooltip::Position::Bottom,
            ));
        }
        let tab = self.tab();
        let body: View = match panel {
            Panel::Payloads => {
                let positions = tab.positions.position_count();
                if positions == 0
                    && !self.payload_intro_closed
                    && !prefs.hide_intruder_payloads_intro
                {
                    payloads_intro()
                } else {
                    attack_panels::payloads_view(
                        host,
                        &tab.payloads,
                        positions,
                        &self.iterator_editor,
                        &self.ui,
                        (prefs.intruder_lists_custom && !prefs.intruder_lists_dir.is_empty())
                            .then(|| std::path::Path::new(&prefs.intruder_lists_dir)),
                    )
                }
            }
            Panel::Resources => attack_panels::pool_view(host, pools, &tab.pool, &self.ui),
            Panel::Settings => attack_panels::settings_view(host, &tab.options, &self.ui),
        };
        paper(
            column![
                container(header).padding([0, 10]).center_y(41),
                hline(),
                container(body).height(Fill).width(Fill)
            ]
            .height(Fill),
            BG,
        )
        .into()
    }

    /// The whole Intruder tab: the attack header, target and positions over the
    /// side dock, with any open dialog over them.
    pub(crate) fn view<'a>(
        &'a self,
        renaming: bool,
        pools: &'a [kibo::core::resource_pool::ResourcePool],
        prefs: &'a settings::Preferences,
        width: f32,
        height: f32,
    ) -> View<'a> {
        let dock = &self.sheet().dock;
        let (content_width, side) = dock.widths(width);
        let rail_short = height < 630.;
        let rail = |short: bool| self.dock_rail(short);
        let mut edge = row![].height(Fill);
        if dock.left {
            edge = edge.push(rail(rail_short)).push(vline());
        }
        if let Some(panel) = dock.panel {
            let handle = split::resize_handle(side, false, !dock.left, |v| send(Event::Resize(v)));
            let content = container(self.dock_side(panel, pools, prefs)).width(side);
            edge = if dock.left {
                edge.push(content).push(handle)
            } else {
                edge.push(handle).push(content)
            };
        }
        if !dock.left {
            edge = edge.push(vline()).push(rail(rail_short));
        }
        // Keep the editor in the same widget slot when moving the dock.
        let blank = || space().width(0).into();
        let (left, right): (View<'_>, View<'_>) = if dock.left {
            (edge.into(), blank())
        } else {
            (blank(), edge.into())
        };
        let workspace = row![left, self.positions_view(content_width, width), right]
            .width(Fill)
            .height(Fill);
        let tabs = self.tabs(renaming);
        let page = if self.bottom {
            column![workspace, hline(), tabs]
        } else {
            column![tabs, hline(), workspace]
        }
        .height(Fill);
        let view: View = page.into();
        // Dialogs stand over the workspace: NoticeDialogs (errors or help) render
        // edge-to-edge with their 6px coloured top bar, while form dialogs keep 12px padding.
        let modal: Option<(View, bool)> = if let Some(errors) = &self.errors {
            Some((errors_view(errors), true))
        } else if let Some(notice) = self.notice {
            Some((help_notice_view(notice), true))
        } else if let Some(draft) = &self.dialogs.rule {
            Some((attack_panels::rule_dialog(Host::Tab, draft), false))
        } else if let Some(draft) = &self.dialogs.extract {
            Some((attack_panels::extract_dialog(Host::Tab, draft), false))
        } else if let Some(draft) = &self.dialogs.subst {
            Some((attack_panels::substitution_dialog(Host::Tab, draft), false))
        } else {
            None
        };
        match modal {
            None => view,
            Some((dialog, edge_to_edge)) => {
                let card = if edge_to_edge {
                    container(dialog).style(dialog_card)
                } else {
                    container(dialog).padding(12).style(dialog_card)
                };
                stack![
                    view,
                    opaque(
                        mouse_area(container(space().width(Fill).height(Fill)).style(|_| {
                            container::Style {
                                background: Some(Color::BLACK.scale_alpha(0.14).into()),
                                ..Default::default()
                            }
                        }),)
                        .on_press(send(Event::DialogClose)),
                    ),
                    opaque(container(card).center(Fill)),
                ]
                .into()
            }
        }
    }

    fn dock_rail(&self, short: bool) -> View<'_> {
        let dock = &self.sheet().dock;
        let hint = if dock.left {
            tooltip::Position::Right
        } else {
            tooltip::Position::Left
        };
        let mut tabs = column![].height(Fill).align_x(Center);
        for (panel, name, icon, h) in [
            (Panel::Payloads, "Payloads", "§", 78),
            (Panel::Resources, "Resource pool", "◷", 112),
            (Panel::Settings, "Settings", "⚙", 76),
        ] {
            let mark = match panel {
                Panel::Settings => glyph("\u{e713}", icon, 17.),
                Panel::Resources => glyph("\u{e823}", icon, 17.),
                Panel::Payloads => label(icon).size(19),
            };
            let mut body = column![container(mark).center_x(36)]
                .align_x(Center)
                .spacing(4);
            if !short {
                body = body.push(canvas(VerticalLabel(name)).width(33).height(h));
            }
            let item = control(
                body,
                send(Event::Panel(panel)),
                if dock.panel == Some(panel) {
                    SELECTED
                } else {
                    BG
                },
            )
            .padding([9, 0])
            .width(36);
            tabs = tabs
                .push(
                    tooltip(item, paper(label(name), HEAD).padding(5), hint)
                        .delay(iced::time::Duration::from_millis(400)),
                )
                .push(hline());
        }
        tabs = tabs.push(space().height(Fill)).push(tooltip(
            control(
                container(glyph("\u{e713}", "⚙", 17.)).center(35),
                settings::Page::Intruder.open(),
                CLEAR,
            )
            .padding(0),
            paper(label("Intruder settings"), HEAD).padding(5),
            hint,
        ));
        paper(tabs, BG).width(36).into()
    }

    /// The positions editor: three white 52px bands (attack type + Start attack,
    /// target row, positions buttons), highlighted request editor with line-number
    /// gutter, and the `MessageEditor.searchBar` footer matching `PositionsPanel`.
    fn positions_view(&self, content_width: f32, app_width: f32) -> View<'_> {
        let tab = self.tab();
        let compact = content_width < 685. || app_width < 685.;
        let positions = tab.positions.position_count();
        let attack_label = tab.positions.attack_type.label();
        let top = row![
            help_circle_btn(send(Event::AttackHelp)),
            control(
                attack_panels::box_label(attack_label, true),
                send(Event::AttackMenu(!self.ui.attack_menu_open)),
                CLEAR,
            )
            .padding(0)
            .width(Fill),
            start_button(),
        ]
        .align_y(Center)
        .spacing(10);
        let mut target = row![
            label("Target"),
            field("https://host", &tab.target.url, |v| send(Event::TargetUrl(
                v
            )))
            .width(Fill),
        ]
        .spacing(8)
        .align_y(Center);
        if !compact {
            target = target.push(
                checkbox(tab.target.update_host_header)
                    .label("Update Host header to match target")
                    .text_size(13)
                    .on_toggle(|v| send(Event::UpdateHost(v))),
            );
        }
        let positions_row = row![
            label("Positions"),
            btn("Add §", send(Event::AddMark)),
            btn("Clear §", send(Event::ClearMarks)),
            btn("Auto §", send(Event::AutoMark)),
        ]
        .spacing(6)
        .align_y(Center);
        let h = 52.;
        let mut area = column![paper(top, WHITE).padding([0, 15]).center_y(h).width(Fill),];
        if self.ui.attack_menu_open {
            area = area.push(attack_type_dropdown(tab.positions.attack_type, |t| {
                send(Event::AttackType(t))
            }));
        }
        area = area
            .push(hline())
            .push(
                paper(target, WHITE)
                    .padding([0, 15])
                    .center_y(h)
                    .width(Fill),
            )
            .push(hline())
            .push(
                paper(positions_row, WHITE)
                    .padding([0, 15])
                    .center_y(h)
                    .width(Fill),
            )
            .push(hline())
            .push(positions_editor_view(
                &self.editor,
                &self.search,
                &tab.positions.text,
                |a| send(Event::RequestEdit(a)),
                Some(M::Toggle(crate::Popup::Editor(
                    crate::edit_menu::Menu::Review,
                ))),
            ))
            .push(hline())
            .push(positions_footer(
                &self.search,
                positions,
                tab.positions.text.chars().count(),
                send(Event::PositionsHelp),
                send(Event::EditorMenu(!self.search.menu_open)),
                send(Event::EditorWrap(!self.search.wrap)),
                send(Event::ClearMarks),
                send(Event::EditorStep(false)),
                send(Event::EditorStep(true)),
                |q| send(Event::EditorSearch(q)),
            ));
        area.width(Fill).height(Fill).into()
    }
}

/// Dropdown list for the four attack types, rendered directly beneath the attack band.
pub(super) fn attack_type_dropdown<'a>(
    current: AttackType,
    choose: impl Fn(AttackType) -> M + Copy + 'a,
) -> View<'a> {
    let mut list = column![].width(Fill);
    for t in AttackType::ALL {
        let picked = t == current;
        list = list.push(
            control(
                container(
                    row![
                        label(if picked { "✓" } else { "" }).width(16),
                        label(t.label().to_owned()).size(13),
                    ]
                    .padding([4, 8]),
                ),
                choose(t),
                if picked { SELECTED } else { WHITE },
            )
            .width(Fill)
            .padding(0),
        );
    }
    paper(
        container(attack_panels::box_area(list, 114)).padding([0, 15]),
        WHITE,
    )
    .width(Fill)
    .into()
}

/// Circular `?` help button matching `Glyphs.help(21, Theme.TEXT)`.
pub(super) fn help_circle_btn(msg: M) -> View<'static> {
    control(
        container(label("?").size(12.5).tone(INK))
            .width(21)
            .height(21)
            .center_x(21)
            .center_y(21)
            .style(|theme: &Theme| container::Style {
                background: Some(surface(theme, WHITE).into()),
                border: iced::Border::default()
                    .width(1)
                    .color(surface(theme, LINE))
                    .rounded(11),
                ..Default::default()
            }),
        msg,
        CLEAR,
    )
    .padding(0)
    .into()
}

/// Outlined white button matching `FlatButtonUI.OUTLINED` (used for `"Ignore"`
/// in `AttackConfigDialog` and the marker buttons inside `ResultsWindow`).
pub(super) fn outlined_btn<'a>(name: &'static str, msg: M) -> Button<'a, M> {
    button(label(name).size(13))
        .on_press(msg)
        .padding([5, 14])
        .style(|theme: &Theme, status| {
            let hot = matches!(status, button::Status::Hovered | button::Status::Pressed);
            button::Style {
                background: Some(surface(theme, if hot { SELECTED } else { WHITE }).into()),
                text_color: theme.palette().text,
                border: iced::Border::default()
                    .width(1)
                    .color(surface(theme, LINE))
                    .rounded(3),
                ..Default::default()
            }
        })
}

/// White play triangle inside a crisp 14x14 ring (`PositionsPanel.circledPlay`).
struct CircledPlay;

impl canvas::Program<M> for CircledPlay {
    type State = ();

    fn draw(
        &self,
        _: &(),
        renderer: &Renderer,
        theme: &Theme,
        bounds: Rectangle,
        _: mouse::Cursor,
    ) -> Vec<canvas::Geometry> {
        let mut frame = canvas::Frame::new(renderer, bounds.size());
        let fg = on_accent(theme.palette().primary);
        let stroke = canvas::Stroke::default()
            .with_color(fg)
            .with_width(1.3);
        frame.stroke(&canvas::Path::circle(Point::new(7., 7.), 6.), stroke);
        let tri = canvas::Path::new(|b| {
            b.move_to(Point::new(5.6, 4.4));
            b.line_to(Point::new(9.8, 7.0));
            b.line_to(Point::new(5.6, 9.6));
            b.close();
        });
        frame.fill(&tri, fg);
        vec![frame.into_geometry()]
    }
}

fn start_button() -> View<'static> {
    control(
        container(
            row![
                canvas(CircledPlay).width(14).height(14),
                bold("Start attack".to_owned()).size(13).on_accent_fg(),
            ]
            .spacing(9)
            .align_y(Center),
        )
        .padding([0, 11])
        .center_y(26)
        .width(124),
        send(Event::Start),
        ACCENT,
    )
    .padding(0)
    .into()
}

fn dialog_card(theme: &Theme) -> container::Style {
    container::Style {
        background: Some(surface(theme, BG).into()),
        border: iced::Border::default()
            .width(1)
            .color(surface(theme, LINE))
            .rounded(3),
        shadow: iced::Shadow::default(),
        ..Default::default()
    }
}

/// Notice dialog category deciding its 6px top bar colour and left mark (`NoticeDialog.Kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NoticeKind {
    Info,
    Error,
}

struct NoticeMark(NoticeKind);

impl canvas::Program<M> for NoticeMark {
    type State = ();

    fn draw(
        &self,
        _: &(),
        renderer: &Renderer,
        _: &Theme,
        bounds: Rectangle,
        _: mouse::Cursor,
    ) -> Vec<canvas::Geometry> {
        let mut frame = canvas::Frame::new(renderer, bounds.size());
        match self.0 {
            NoticeKind::Error => {
                let stroke = canvas::Stroke::default()
                    .with_color(NOTICE_RED)
                    .with_width(1.8)
                    .with_line_cap(canvas::LineCap::Round)
                    .with_line_join(canvas::LineJoin::Round);
                let tri = canvas::Path::new(|b| {
                    b.move_to(Point::new(11.5, 2.0));
                    b.line_to(Point::new(21.5, 20.0));
                    b.line_to(Point::new(1.5, 20.0));
                    b.close();
                });
                frame.stroke(&tri, stroke);
                frame.stroke(
                    &canvas::Path::line(Point::new(11.5, 8.2), Point::new(11.5, 13.6)),
                    stroke,
                );
                frame.fill(
                    &canvas::Path::circle(Point::new(11.5, 16.8), 1.3),
                    NOTICE_RED,
                );
            }
            NoticeKind::Info => {
                let stroke = canvas::Stroke::default()
                    .with_color(NOTICE_BLUE)
                    .with_width(1.8)
                    .with_line_cap(canvas::LineCap::Round);
                frame.stroke(&canvas::Path::circle(Point::new(11.5, 11.5), 10.0), stroke);
                frame.fill(
                    &canvas::Path::circle(Point::new(11.5, 6.8), 1.3),
                    NOTICE_BLUE,
                );
                frame.stroke(
                    &canvas::Path::line(Point::new(11.5, 10.6), Point::new(11.5, 16.2)),
                    stroke,
                );
            }
        }
        vec![frame.into_geometry()]
    }
}

/// Shared `NoticeDialog` renderer: 6px coloured bar across the top, warning
/// or info mark beside the bold 16px title, paragraph, optional bold heading and
/// bullet list, hairline separator, and footer with optional left checkbox + buttons.
pub(super) fn notice_dialog<'a>(
    kind: NoticeKind,
    heading: &'static str,
    body_text: &'a str,
    list_heading: Option<&'static str>,
    items: &'a [String],
    footer_left: Option<View<'a>>,
    buttons: Vec<View<'a>>,
) -> View<'a> {
    let accent = match kind {
        NoticeKind::Error => NOTICE_RED,
        NoticeKind::Info => NOTICE_BLUE,
    };
    let mut right = column![bold(heading).size(16), label(body_text).size(13),]
        .spacing(10)
        .width(Fill);
    if !items.is_empty() {
        if let Some(lh) = list_heading {
            right = right.push(
                container(bold(lh).size(14.5))
                    .padding(iced::Padding::default().top(10.).bottom(2.)),
            );
        }
        for item in items {
            right = right.push(
                row![
                    label("•").size(13).width(14),
                    label(item.clone()).size(13).width(Fill),
                ]
                .padding(iced::Padding::default().left(10.)),
            );
        }
    }
    let content = row![
        container(canvas(NoticeMark(kind)).width(23).height(23))
            .padding(iced::Padding::default().top(2.)),
        right,
    ]
    .spacing(16)
    .padding(iced::Padding {
        top: 22.,
        right: 22.,
        bottom: 20.,
        left: 20.,
    });
    let mut footer = row![].align_y(Center).spacing(10).padding([12, 16]);
    if let Some(left) = footer_left {
        footer = footer.push(left);
    }
    footer = footer.push(space().width(Fill));
    for b in buttons {
        footer = footer.push(b);
    }
    column![bar(accent, Fill, 6), content, hline(), footer]
        .width(468)
        .into()
}

fn errors_view(errors: &[String]) -> View<'_> {
    notice_dialog(
        NoticeKind::Error,
        "Intruder attack configuration",
        "There are issues with your attack configuration.",
        Some("Errors"),
        errors,
        None,
        vec![
            outlined_btn("Ignore", send(Event::StartAnyway)).into(),
            primary("Go back", send(Event::ErrorsClose)).into(),
        ],
    )
}

fn help_notice_view(notice: HelpNotice) -> View<'static> {
    let (heading, text) = match notice {
        HelpNotice::Attack => (
            "Intruder",
            "Choose an attack type, mark the payload positions in the request below, \
             then configure the payloads on the right and start the attack.",
        ),
        HelpNotice::Positions => (
            "Payload positions",
            "Select a value and press Add § to mark it, or press Auto § to mark every \
             parameter. Each marked pair is one payload position.",
        ),
        HelpNotice::PayloadsLearnMore => (
            "Payloads",
            "Payload positions are marked with § pairs in the request editor. Choose an \
             attack type (Sniper, Battering ram, Pitchfork, or Cluster bomb), then add \
             payload items or choose a generator in the Payloads panel.",
        ),
    };
    notice_dialog(
        NoticeKind::Info,
        heading,
        text,
        None,
        &[],
        None,
        vec![primary("OK", send(Event::DialogClose)).into()],
    )
}

/// Isometric stacked-sheets illustration matching `EmptyState.art(0.85)`.
struct EmptySheets;

impl canvas::Program<M> for EmptySheets {
    type State = ();

    fn draw(
        &self,
        _: &(),
        renderer: &Renderer,
        theme: &Theme,
        bounds: Rectangle,
        _: mouse::Cursor,
    ) -> Vec<canvas::Geometry> {
        let mut frame = canvas::Frame::new(renderer, bounds.size());
        let dark = theme.extended_palette().is_dark;
        let back_fill = if dark {
            Color::from_rgb8(64, 68, 74)
        } else {
            Color::from_rgb8(232, 236, 241)
        };
        let front_fill = surface(theme, WHITE);
        let stroke = canvas::Stroke::default()
            .with_color(surface(theme, LINE))
            .with_width(1.2);
        let accent = theme.palette().primary;
        // Back tilted sheet
        let back =
            canvas::Path::rounded_rectangle(Point::new(26., 6.), Size::new(52., 62.), 5.into());
        frame.fill(&back, back_fill);
        frame.stroke(&back, stroke);
        // Front offset sheet
        let front =
            canvas::Path::rounded_rectangle(Point::new(14., 14.), Size::new(54., 62.), 5.into());
        frame.fill(&front, front_fill);
        frame.stroke(&front, stroke);
        // Accent header bar + lines on front sheet
        frame.fill(
            &canvas::Path::rounded_rectangle(Point::new(22., 24.), Size::new(22., 4.), 2.into()),
            accent,
        );
        for (y, w) in [(36., 38.), (45., 32.), (54., 36.), (63., 24.)] {
            frame.fill(
                &canvas::Path::rounded_rectangle(Point::new(22., y), Size::new(w, 3.), 1.5.into()),
                surface(theme, LINE),
            );
        }
        vec![frame.into_geometry()]
    }
}

/// The payloads pane's introduction, laid out as `EmptyState` / `IntruderTool:56-76`:
/// isometric artwork, bold 16px "Payloads", paragraph with bold `Add §`,
/// `Close` + primary `Learn more` buttons, and accent `"Don't show this again"` link.
fn payloads_intro() -> View<'static> {
    let bold_face = Font {
        weight: iced::font::Weight::Bold,
        ..FACE
    };
    let paragraph: iced::widget::text::Rich<'_, (), M> = rich_text![
        span("To begin, highlight the part of the request or target that payloads should replace, then click "),
        span("Add §").font(bold_face),
        span(" to set a payload position."),
    ]
    .size(13)
    .align_x(iced::alignment::Horizontal::Center)
    .width(260);
    let never = control(
        label("Don't show this again").size(13).tone(ACCENT),
        send(Event::PayloadsIntroClose { never: true }),
        CLEAR,
    )
    .padding([4, 8]);
    container(
        column![
            canvas(EmptySheets).width(92).height(84),
            space().height(16),
            bold("Payloads").size(16),
            space().height(16),
            paragraph,
            space().height(20),
            row![
                btn("Close", send(Event::PayloadsIntroClose { never: false })),
                primary("Learn more", send(Event::LearnMore)),
            ]
            .spacing(20),
            space().height(22),
            never,
        ]
        .align_x(Center),
    )
    .center(Fill)
    .into()
}

// ---------------------------------------------------------------- shared Positions editor & highlights

#[derive(Clone, Copy, PartialEq, Eq)]
enum PositionSyntax {
    Marker,
    HeaderName,
    HeaderValue,
}

#[derive(Clone, PartialEq)]
struct MarkerSettings {
    line_starts: Arc<[usize]>,
    markers: Arc<[std::ops::Range<usize>]>,
    body_start: usize,
}

struct PositionsHighlight {
    settings: MarkerSettings,
    next: usize,
}

impl adv_text::Highlighter for PositionsHighlight {
    type Settings = MarkerSettings;
    type Highlight = PositionSyntax;
    type Iterator<'a> = std::vec::IntoIter<(std::ops::Range<usize>, PositionSyntax)>;

    fn new(settings: &Self::Settings) -> Self {
        Self {
            settings: settings.clone(),
            next: 0,
        }
    }

    fn update(&mut self, settings: &Self::Settings) {
        self.settings = settings.clone();
        self.next = 0;
    }

    fn current_line(&self) -> usize {
        self.next
    }

    fn change_line(&mut self, line: usize) {
        self.next = self.next.min(line);
    }

    fn highlight_line(&mut self, line: &str) -> Self::Iterator<'_> {
        let mut out: Vec<(std::ops::Range<usize>, PositionSyntax)> = Vec::new();
        let line_idx = self.next;
        let base = self.settings.line_starts.get(line_idx).copied();

        if let Some(b) = base
            && b < self.settings.body_start
            && !line.trim().is_empty()
        {
            if line_idx == 0 {
                if let Some(sp) = line.find(' ') {
                    out.push((0..sp, PositionSyntax::HeaderName));
                    if sp + 1 < line.len() {
                        out.push(((sp + 1)..line.len(), PositionSyntax::HeaderValue));
                    }
                }
            } else if let Some(colon) = line.find(':')
                && colon > 0
                && line[..colon]
                    .bytes()
                    .all(|ch| ch.is_ascii_alphanumeric() || b"-_".contains(&ch))
            {
                out.push((0..(colon + 1), PositionSyntax::HeaderName));
                if colon + 1 < line.len() {
                    out.push(((colon + 1)..line.len(), PositionSyntax::HeaderValue));
                }
            }
        }

        if let Some(b) = base {
            let line_end = b + line.len();
            let first = self.settings.markers.partition_point(|r| r.end <= b);
            for r in &self.settings.markers[first..] {
                if r.start >= line_end {
                    break;
                }
                let mut a = r.start.saturating_sub(b).min(line.len());
                let mut e = r.end.saturating_sub(b).min(line.len());
                while a > 0 && !line.is_char_boundary(a) {
                    a -= 1;
                }
                while e < line.len() && !line.is_char_boundary(e) {
                    e += 1;
                }
                if a < e {
                    // Overlay `§...§` marker span on top of any header syntax spans.
                    let mut next_out = Vec::with_capacity(out.len() + 2);
                    for (span, kind) in out {
                        if span.end <= a || span.start >= e {
                            next_out.push((span, kind));
                        } else {
                            if span.start < a {
                                next_out.push((span.start..a, kind));
                            }
                            if e < span.end {
                                next_out.push((e..span.end, kind));
                            }
                        }
                    }
                    next_out.push((a..e, PositionSyntax::Marker));
                    next_out.sort_by_key(|(s, _)| s.start);
                    out = next_out;
                }
            }
        }
        self.next += 1;
        out.into_iter()
    }
}

fn marker_format(kind: &PositionSyntax, theme: &Theme) -> adv_text::highlighter::Format<Font> {
    let dark = theme.extended_palette().is_dark;
    let color = match kind {
        PositionSyntax::Marker => {
            if dark {
                Color::from_rgb8(0xFF, 0x8A, 0x80)
            } else {
                Color::from_rgb8(0xA0, 0x10, 0x10)
            }
        }
        PositionSyntax::HeaderName => {
            crate::message_view::repeater_ink(crate::message_view::NAME, dark)
        }
        PositionSyntax::HeaderValue => {
            crate::message_view::repeater_ink(crate::message_view::VALUE, dark)
        }
    };
    adv_text::highlighter::Format {
        color: Some(color),
        font: None,
    }
}

struct PositionsOverlay<'a> {
    markers: &'a [std::ops::Range<usize>],
    matches: &'a crate::message_view::Matches,
    starts: &'a [usize],
    width: f32,
    size: f32,
    empty: bool,
}

impl Widget<M, Theme, Renderer> for PositionsOverlay<'_> {
    fn size(&self) -> Size<Length> {
        Size::new(Fill, Fill)
    }

    fn layout(&mut self, _: &mut Tree, _: &Renderer, limits: &layout::Limits) -> layout::Node {
        layout::Node::new(limits.max())
    }

    fn draw(
        &self,
        _: &Tree,
        renderer: &mut Renderer,
        theme: &Theme,
        _: &renderer::Style,
        layout: Layout<'_>,
        _: mouse::Cursor,
        viewport: &Rectangle,
    ) {
        use iced::advanced::{
            Renderer as _,
            text::{Renderer as _, editor::Editor as _},
        };
        let bounds = layout.bounds();
        let Some(clip) = bounds.intersection(viewport) else {
            return;
        };
        let dark = theme.extended_palette().is_dark;
        let grey = if dark { 138 } else { 120 };
        let rule = if dark { 74 } else { 221 };
        if self.width > 0. {
            renderer.fill_quad(
                renderer::Quad {
                    bounds: Rectangle {
                        x: bounds.x + self.width - 1.,
                        width: 1.,
                        ..bounds
                    },
                    ..Default::default()
                },
                Color::from_rgb8(rule, rule, rule),
            );
        }
        let origin = Point::new(bounds.x + self.width + 5., bounds.y);
        let editor = renderer.editor_at(origin);
        let number = |renderer: &mut Renderer, n: usize, y: f32, h: f32| {
            if self.width == 0. || n == 0 {
                return;
            }
            renderer.fill_text(
                adv_text::Text {
                    content: n.to_string(),
                    bounds: Size::new(self.width, h),
                    size: self.size.into(),
                    line_height: adv_text::LineHeight::Absolute(h.into()),
                    font: Font::MONOSPACE,
                    align_x: adv_text::Alignment::Right,
                    align_y: alignment::Vertical::Top,
                    shaping: adv_text::Shaping::Basic,
                    wrapping: adv_text::Wrapping::None,
                },
                Point::new(bounds.x + self.width - 5., origin.y + y),
                Color::from_rgb8(grey, grey, grey),
                bounds,
            );
        };
        let band = |renderer: &mut Renderer, top: f32, height: f32| {
            let row = Rectangle {
                x: bounds.x + self.width,
                y: origin.y + top,
                width: (bounds.width - self.width).max(0.),
                height,
            };
            if let Some(bounds) = row.intersection(&clip) {
                let color = if dark { Color::WHITE } else { Color::BLACK };
                renderer.fill_quad(
                    renderer::Quad {
                        bounds,
                        ..Default::default()
                    },
                    Color { a: 0.055, ..color },
                );
            }
        };
        if self.empty {
            let h = (self.size * 1.22).round();
            number(renderer, 1, 0., h);
            band(renderer, 0., h);
            return;
        }
        let Some(editor) = editor else {
            return;
        };
        let caret = editor.cursor().position;
        let hits = &self.matches.ranges;
        let active = self.matches.active.and_then(|i| hits.get(i));
        let area = Rectangle::new(
            origin,
            Size::new((bounds.width - self.width - 10.).max(0.), bounds.height),
        );
        let Some(visible) = area.intersection(&clip) else {
            return;
        };
        // Translucent grey block closely matching #DEDEDE (light) / #4A4A4A (dark) over editor text.
        let marker_fill = if dark {
            Color::from_rgba8(0x98, 0x98, 0x98, 0.25)
        } else {
            Color::from_rgba8(0x68, 0x68, 0x68, 0.19)
        };
        for run in editor.buffer().layout_runs() {
            let line = run.line_i;
            if run.glyphs.is_empty() || run.glyphs.iter().any(|g| g.start == 0) {
                number(renderer, line + 1, run.line_top, run.line_height);
            }
            if line == caret.line
                && (run.glyphs.is_empty()
                    || run.glyphs.iter().any(|g| {
                        g.start == caret.column
                            || (g.end == caret.column && caret.column == run.text.len())
                    }))
            {
                band(renderer, run.line_top, run.line_height);
            }
            let Some(&base) = self.starts.get(line) else {
                continue;
            };
            for glyph in run.glyphs {
                let rect = Rectangle {
                    x: origin.x + glyph.x,
                    y: origin.y + run.line_top,
                    width: glyph.w,
                    height: run.line_height,
                };
                let Some(quad_bounds) = rect.intersection(&visible) else {
                    continue;
                };
                let start = base + glyph.start;
                let end = base + glyph.end;
                let mi = self.markers.partition_point(|r| r.end <= start);
                if self.markers.get(mi).is_some_and(|r| r.start < end) {
                    renderer.fill_quad(
                        renderer::Quad {
                            bounds: quad_bounds,
                            ..Default::default()
                        },
                        marker_fill,
                    );
                }
                let hi = hits.partition_point(|hit| hit.end <= start);
                if hits.get(hi).is_some_and(|hit| hit.start < end) {
                    let mut color = if active.is_some_and(|hit| hit.start < end && hit.end > start)
                    {
                        crate::message_view::ACTIVE
                    } else {
                        crate::message_view::MATCH
                    };
                    color.a = if dark { 0.29 } else { 0.46 };
                    renderer.fill_quad(
                        renderer::Quad {
                            bounds: quad_bounds,
                            ..Default::default()
                        },
                        color,
                    );
                }
            }
        }
    }
}

/// Shared highlighted request editor with line-number gutter, `§...§` dark-red
/// on grey highlighting, search match tints, and optional right-click menu.
pub(super) fn positions_editor_view<'a>(
    editor: &'a text_editor::Content,
    search: &'a EditorSearch,
    raw: &str,
    on_action: impl Fn(text_editor::Action) -> M + 'a,
    on_right_press: Option<M>,
) -> View<'a> {
    let size = 13.0f32;
    let line_count = search.line_starts.len().max(1);
    let gutter = crate::message_view::gutter_width(line_count, size as u8);
    let wrap = if search.wrap {
        text::Wrapping::WordOrGlyph
    } else {
        text::Wrapping::None
    };
    let body_start = raw
        .find("\r\n\r\n")
        .map(|i| i + 4)
        .or_else(|| raw.find("\n\n").map(|i| i + 2))
        .unwrap_or(raw.len());
    let settings = MarkerSettings {
        line_starts: Arc::from(search.line_starts.as_slice()),
        markers: Arc::from(search.marker_ranges.as_slice()),
        body_start,
    };
    let ed = text_editor(editor)
        .height(Fill)
        .font(Font::MONOSPACE)
        .size(size)
        .line_height(text::LineHeight::Absolute((size * 1.22).round().into()))
        .padding(iced::Padding::from([0., 5.]).left(gutter + 5.))
        .wrapping(wrap)
        .style(|theme: &Theme, status| {
            let mut style = text_editor::default(theme, status);
            style.background = surface(theme, WHITE).into();
            style.border = iced::Border::default();
            style
        })
        .highlight_with::<PositionsHighlight>(settings, marker_format)
        .on_action(on_action);
    let overlay = PositionsOverlay {
        markers: &search.marker_ranges,
        matches: &search.matches,
        starts: &search.line_starts,
        width: gutter,
        size,
        empty: raw.is_empty(),
    };
    let layered = paper(
        stack![
            Space::new().width(Fill).height(Fill),
            pin(ed).y(-1.),
            pin(iced::Element::new(overlay)).y(-1.),
        ]
        .clip(true),
        WHITE,
    )
    .width(Fill)
    .height(Fill);
    if let Some(menu) = on_right_press {
        mouse_area(layered).on_right_press(menu).into()
    } else {
        layered.into()
    }
}

/// Shared `MessageEditor.searchBar` footer matching `PositionsPanel:129-135`:
/// `?`, `⚙` (Wrap lines / Clear payload positions), `<`, `>`, `"Search"`,
/// then `N highlights | N payload positions | Length: N`.
#[allow(clippy::too_many_arguments)]
pub(super) fn positions_footer<'a>(
    search: &'a EditorSearch,
    positions: usize,
    char_len: usize,
    on_help: M,
    on_menu: M,
    on_wrap: M,
    on_clear: M,
    on_prev: M,
    on_next: M,
    on_search: impl Fn(String) -> M + 'a,
) -> View<'a> {
    let highlights = search.highlight_count(positions);
    let bar_row = row![
        help_circle_btn(on_help),
        control(glyph("\u{e713}", "⚙", 15.), on_menu, CLEAR).padding([3, 5]),
        control(label("<").size(13), on_prev, HEAD).padding([2, 7]),
        control(label(">").size(13), on_next, HEAD).padding([2, 7]),
        field("Search", &search.query, on_search).width(190),
        space().width(Fill),
        vline(),
        label(format!(
            "{highlights} highlight{}",
            if highlights == 1 { "" } else { "s" }
        ))
        .size(12),
        vline(),
        label(format!(
            "{positions} payload position{}",
            if positions == 1 { "" } else { "s" }
        ))
        .size(12),
        vline(),
        label(format!("Length: {char_len}")).size(12),
    ]
    .align_y(Center)
    .spacing(6);
    let footer = paper(bar_row, WHITE)
        .padding([0, 10])
        .center_y(46)
        .width(Fill);
    if search.menu_open {
        let menu = paper(
            row![
                checkbox(search.wrap)
                    .label("Wrap lines")
                    .text_size(12.5)
                    .on_toggle(move |_| on_wrap.clone()),
                space().width(14),
                btn("Clear payload positions", on_clear),
                space().width(Fill),
            ]
            .align_y(Center)
            .padding([5, 12]),
            BG,
        )
        .width(Fill);
        column![menu, hline(), footer].width(Fill).into()
    } else {
        footer.into()
    }
}

/// The byte range the request editor has selected, or the caret position if nothing is selected.
pub(crate) fn editor_selection(content: &text_editor::Content) -> Option<(usize, usize)> {
    let cursor = content.cursor();
    let caret = cursor.position;
    let anchor = cursor.selection.unwrap_or(caret);
    let offset = |pos: iced::widget::text_editor::Position| -> usize {
        let mut offset = 0usize;
        for (i, line) in content.lines().enumerate() {
            if i == pos.line {
                offset += line.text.floor_char_boundary(pos.column);
                return offset;
            }
            offset += line.text.len() + line.ending.as_str().len();
        }
        offset
    };
    let (a, b) = (offset(anchor), offset(caret));
    Some((a.min(b), a.max(b)))
}

// ---------------------------------------------------------------- app wiring

impl App {
    /// Keep the workspace's per-frame layout up to date with the window.
    pub(crate) fn sync_intruder(&mut self) -> Task<M> {
        let width = self.width / self.zoom;
        self.tools
            .workspace
            .sheet_mut()
            .dock
            .initialize(width, &self.settings.store.current);
        Task::none()
    }

    /// Write the attack tabs into the project, for saving.
    pub(crate) fn sync_intruder_project(&mut self) {
        self.project.intruder_tabs = self.tools.workspace.tabs_for_project();
        self.project.intruder_counter = self.tools.workspace.next_id();
    }

    /// Restore the attack tabs a loaded project saved.
    pub(crate) fn restore_intruder(&mut self) {
        let tabs = std::mem::take(&mut self.project.intruder_tabs);
        self.tools
            .workspace
            .restore_tabs(tabs, self.project.intruder_counter);
    }

    /// Send the marked request of the tab in front to Repeater, markers removed
    /// and the line ends rewritten to CRLF, as the reference does.
    pub(crate) fn intruder_to_repeater(&mut self) -> Task<M> {
        let tab = self.tools.workspace.tab();
        let target = tab.target.url.trim().to_owned();
        let plain: String = tab.positions.text.chars().filter(|&c| c != '§').collect();
        let plain = plain.replace("\r\n", "\n").replace('\n', "\r\n");
        self.create_draft(plain, None);
        if !target.is_empty()
            && let Some(info) = self.project.draft_info.get_mut(self.draft)
        {
            info.target_origin = Some(target);
        }
        Task::none()
    }

    /// Copy the tab in front's configuration to another tab, or to a new one.
    pub(crate) fn copy_intruder_config(&mut self, to: Option<usize>) {
        self.tools.workspace.copy_config_to(to);
    }

    pub(super) fn intruder_view(&self) -> View<'_> {
        self.tools.workspace.view(
            self.popup == Some(crate::Popup::ReviewName),
            &self.project.resource_pools,
            &self.settings.store.current,
            self.width / self.zoom,
            self.height / self.zoom,
        )
    }
}
