//! Live Intruder attacks and their results windows (from `intruder.ResultsWindow`).
//!
//! One window per attack: a sortable table of exchanges, request and response
//! viewers, capture and view filters, and a progress line. An attack runs on
//! background threads fed by [`AttackRun`]; this side drains the results into
//! the window's table and answers the window's menus.

use super::App;
use super::attack_panels::{
    self, ExtractEvent, Host, ListEvent, ListTarget, PanelDialogs, PanelUi, PayEdit, PoolEvent,
    RuleEvent, SettingsEdit,
};
use super::intruder::{self, CloseChoice, DockState, EditorSearch, FilterField, NoticeKind, Panel};
use crate::{
    Message as M, View,
    message_view::Pane,
    settings,
    traffic::{side_panel::VerticalLabel, split},
    widgets::*,
};
use kibo::core::{Highlight, bytes::latin1, http_service::HttpService};
use kibo::intruder::{
    AttackType,
    attack_file::{self, ColumnType, SavedResult},
    attack_filter::{ArchivedRow, AttackFilter},
    intruder_tool::{AttackRun, AttackTab},
    results_window::{cookies, time_of_day},
};
use kibo::report::export::csv;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use iced::{
    Center, Color, Fill, Length, Point, Rectangle, Renderer, Size, Theme,
    alignment::Vertical,
    mouse,
    widget::{column, *},
};

/// How long between pumps of results from the attack workers.
const PUMP_MILLIS: u64 = 150;

/// Rows the results table shows per page.
const PAGE_ROWS: usize = 100;

/// The columns every attack has, before any the response matching adds.
pub const FIXED: usize = 11;

const COLUMN_NAMES: [&str; FIXED] = [
    "Request",
    "Payload",
    "Status code",
    "Time of day",
    "Response received",
    "Response completed",
    "Error",
    "Timeout",
    "Length",
    "Cookies",
    "Comment",
];

/// Columns left out until they are asked for: Time of day, Response completed and Cookies.
const OPTIONAL: [usize; 3] = [3, 5, 9];

/// Proportional column widths measured in `ResultsWindow:135`.
const COL_WEIGHTS: [u16; FIXED] = [159, 397, 191, 180, 162, 162, 127, 127, 159, 200, 398];
const EXTRA_COL_WEIGHT: u16 = 130;

/// The highlight colours a row can be picked out in, as the row menu offers them.
const HIGHLIGHTS: [(&str, Highlight); 9] = [
    ("Red", Highlight::Red),
    ("Orange", Highlight::Orange),
    ("Yellow", Highlight::Yellow),
    ("Green", Highlight::Green),
    ("Cyan", Highlight::Cyan),
    ("Blue", Highlight::Blue),
    ("Pink", Highlight::Pink),
    ("Magenta", Highlight::Magenta),
    ("Grey", Highlight::Grey),
];

#[derive(Debug, Clone)]
pub enum Event {
    BackToMain,
    WindowHelp,
    AttackHelp,
    PositionsHelp,
    Pause(bool),
    Repeat,
    SaveCsv,
    SaveResponses,
    SaveConfig,
    SaveAttack,
    ApplyCapture(bool),
    CaptureFilter,
    ViewFilter,
    FilterField(FilterField),
    Columns,
    Column(usize),
    ColumnsDefault,
    SortColumn(usize),
    Page(usize),
    RowMenu(i32),
    Select(usize),
    OpenComment(i32),
    SaveComment(i32),
    CommentText(String),
    Highlight(i32, Option<Highlight>),
    SendToRepeater(i32),
    SendToIntruder(i32),
    SendToComparer(i32, bool),
    ExportNote(String),
    OverlayClose,
    CloseAsk(CloseChoice),
    CloseRemember(bool),
    AttackMenu,
    SaveMenu,
    Positions,
    Results,
    SplitTable(Option<f32>),
    // The Positions view: the attack's own record of its target and request.
    RequestEdit(text_editor::Action),
    EditorSearch(String),
    EditorStep(bool),
    EditorMenu(bool),
    EditorWrap(bool),
    AddMark,
    ClearMarks,
    AutoMark,
    AttackType(AttackType),
    AttackMenuOpen(bool),
    // Side panels of the window, editing the configuration Repeat starts from.
    Panel(Panel),
    HidePanel,
    DockLeft(bool),
    Resize(Option<f32>),
    Pay(PayEdit),
    Rules(RuleEvent),
    Extract(ExtractEvent),
    List(ListTarget, ListEvent),
    Pool(PoolEvent),
    Settings(SettingsEdit),
    IteratorEdit(text_editor::Action),
}

/// One result's row annotations: its comment and highlight colour.
#[derive(Default, Clone)]
pub struct Annotation {
    pub comment: String,
    pub highlight: Option<Highlight>,
}

/// The overlays a results window can show: its menus and dialogs.
/// Row-targeted overlays store the result's stable `number` (`i32`), not a view
/// or Vec index, so arriving results never shift the menu onto another row.
#[derive(Debug, Clone, PartialEq)]
pub enum Overlay {
    AttackMenu,
    SaveMenu,
    RowMenu(i32),
    Columns,
    Filter(bool),
    Comment(i32),
    Help(&'static str, &'static str),
}

/// One attack's results window state.
pub struct Results {
    /// The running attack; none for one opened from a saved file.
    pub run: Option<Arc<AttackRun>>,
    /// True for an attack opened from a saved `.otattack` file.
    pub saved: bool,
    /// True once saved with the project (auto-save or manual), so closing needs no prompt.
    pub kept_with_project: bool,
    pub number: usize,
    pub title: String,
    /// The attack's own record of its configuration, for Repeat and saving.
    pub tab: AttackTab,
    pub rows: Vec<SavedResult>,
    pub extra_names: Vec<String>,
    pub extra_types: Vec<ColumnType>,
    pub capture: AttackFilter,
    pub view: AttackFilter,
    /// A filter dialog being edited: (capture, working copy).
    pub filter_edit: Option<(bool, AttackFilter)>,
    pub filter_help: bool,
    pub apply_capture: bool,
    pub annotations: HashMap<i32, Annotation>,
    pub selected: Option<usize>,
    pub request_pane: Pane,
    pub response_pane: Pane,
    pub overlay: Option<Overlay>,
    pub pending_close: Option<CloseChoice>,
    pub finished: bool,
    pub paused: bool,
    pub status: String,
    /// Column visibility, in model order; the optional ones start hidden.
    pub shown: Vec<bool>,
    /// The Positions view editor of the attack's own record.
    pub editor: text_editor::Content,
    pub search: EditorSearch,
    pub dock: DockState,
    pub table_height: Option<f32>,
    pub sort_col: usize,
    pub sort_desc: bool,
    /// A note from the last save, shown beside the status.
    pub saved_note: String,
    /// The comment being typed for one row.
    pub comment_text: String,
    /// The iterator items editor of the window's payload panel.
    pub iterator_editor: text_editor::Content,
    /// How many results have been recorded into history.
    pub recorded: usize,
    /// Whether the Positions tab of the attack's own record is in front.
    pub positions_tab: bool,
    /// A close awaiting the user's choice: whether the attack is running.
    pub close_ask: Option<bool>,
    /// Whether "Remember my choice" is ticked in the close dialog.
    pub close_remember: bool,
    /// The results table's page, in display order.
    pub page: usize,
    pub ui: PanelUi,
    pub dialogs: PanelDialogs,
}

impl Results {
    pub fn live(
        number: usize,
        title: String,
        mut tab: AttackTab,
        run: Arc<AttackRun>,
        prefs: &crate::settings::Preferences,
    ) -> Self {
        tab.target.locked = true;
        let mut editor = text_editor::Content::with_text(&tab.positions.text);
        editor.perform(text_editor::Action::Move(
            text_editor::Motion::DocumentStart,
        ));
        let mut search = EditorSearch::default();
        search.sync(&tab.positions.text);
        let extra = tab.options.build_grep().column_names();
        let types = Self::extra_types(&tab.options);
        let mut request_pane = Pane::detached();
        let mut response_pane = Pane::detached();
        request_pane.configure(0, prefs, None);
        response_pane.configure(1, prefs, None);
        let set_index = tab
            .payloads
            .selected_set
            .min(kibo::intruder::payloads_panel::MAX_SETS - 1);
        let iter_pos = tab.payloads.sets[set_index]
            .custom_iterator
            .active_position
            .min(7);
        let iterator_editor = text_editor::Content::with_text(
            &tab.payloads.sets[set_index].custom_iterator.items[iter_pos],
        );
        let mut window = Self {
            run: Some(run),
            saved: false,
            kept_with_project: false,
            number,
            title,
            tab,
            rows: Vec::new(),
            extra_names: extra,
            extra_types: types,
            capture: AttackFilter::default(),
            view: AttackFilter::default(),
            filter_edit: None,
            filter_help: false,
            apply_capture: false,
            annotations: HashMap::new(),
            selected: None,
            request_pane,
            response_pane,
            overlay: None,
            pending_close: None,
            finished: false,
            paused: false,
            status: "Running".to_owned(),
            shown: Vec::new(),
            editor,
            search,
            dock: DockState {
                initialized: true,
                panel: None,
                left: false,
                width: Some(520.),
            },
            table_height: None,
            sort_col: usize::MAX,
            sort_desc: true,
            saved_note: String::new(),
            comment_text: String::new(),
            iterator_editor,
            recorded: 0,
            positions_tab: false,
            close_ask: None,
            close_remember: false,
            page: 0,
            ui: PanelUi::default(),
            dialogs: PanelDialogs::default(),
        };
        window.reset_columns();
        window
    }

    /// The declared type of each extra column, for reading saved attacks back.
    fn extra_types(options: &kibo::intruder::options_panel::OptionsPanel) -> Vec<ColumnType> {
        options.build_grep().column_types()
    }

    /// A window over a saved `.otattack` file: nothing is running.
    pub fn from_saved(
        number: usize,
        title: String,
        saved: attack_file::SavedAttack,
        prefs: &crate::settings::Preferences,
    ) -> Self {
        let mut window = Self::live(
            number,
            title,
            AttackTab::new(number.to_string()),
            Arc::new(AttackRun::standby()),
            prefs,
        );
        window.run = None;
        window.saved = true;
        window.finished = true;
        window.status = "Archive (.otattack)".to_owned();
        window.rows = saved.results;
        window.recorded = window.rows.len();
        for row in &window.rows {
            if !row.comment.is_empty() {
                window.annotations.entry(row.number).or_default().comment = row.comment.clone();
            }
        }
        window.extra_names = saved.extra_columns;
        window.extra_types = saved.extra_types;
        window.reset_columns();
        if !window.rows.is_empty() {
            window.selected = Some(0);
            window.sync_panes(560.);
        }
        window
    }

    /// Snapshot this attack window's current rows, comments, and extra columns
    /// for persistence inside a `.osrust` project.
    pub fn to_saved_attack(&self) -> attack_file::SavedAttack {
        let mut results = self.rows.clone();
        for row in &mut results {
            if let Some(ann) = self.annotations.get(&row.number) {
                row.comment = ann.comment.clone();
            }
        }
        attack_file::SavedAttack {
            title: self.title.clone(),
            extra_columns: self.extra_names.clone(),
            extra_types: self.extra_types.clone(),
            results,
        }
    }

    pub fn reset_columns(&mut self) {
        let mut shown = vec![true; FIXED + self.extra_names.len()];
        for index in OPTIONAL {
            if let Some(slot) = shown.get_mut(index) {
                *slot = false;
            }
        }
        self.shown = shown;
    }

    /// Synchronise the request and response message viewers for the selected row,
    /// clearing stale details when no row is selected.
    pub fn sync_panes(&mut self, width: f32) {
        let Some(result) = self.selected_result() else {
            self.request_pane.sync(None, "", width);
            self.response_pane.sync(None, "", width);
            return;
        };
        let key = usize::try_from(result.number.max(0)).unwrap_or(0);
        let raw_request = result
            .request
            .as_ref()
            .map(|m| latin1(m.raw()))
            .unwrap_or_default();
        let raw_response = result
            .response
            .as_ref()
            .map(|m| latin1(m.raw()))
            .unwrap_or_default();
        self.request_pane.sync(Some(key), &raw_request, width);
        self.response_pane.sync(Some(key), &raw_response, width);
    }

    /// Drop selection and clear old detail panes when the active view filter hides the selected row.
    pub fn prune_selection_for_view(&mut self) {
        if let Some(sel) = self.selected {
            let order = self.display_order();
            if !order.contains(&sel) {
                self.selected = None;
                self.sync_panes(560.);
            }
        }
    }

    pub fn column_count(&self) -> usize {
        FIXED + self.extra_names.len()
    }

    pub fn column_name(&self, index: usize) -> String {
        COLUMN_NAMES.get(index).map_or_else(
            || {
                self.extra_names
                    .get(index - FIXED)
                    .cloned()
                    .unwrap_or_default()
            },
            ToString::to_string,
        )
    }

    fn annotation(&self, row: usize) -> Option<&Annotation> {
        self.rows
            .get(row)
            .and_then(|r| self.annotations.get(&r.number))
    }

    /// The cell text of one row for one column, extra columns included.
    pub fn cell(&self, row: usize, column: usize) -> String {
        let Some(r) = self.rows.get(row) else {
            return String::new();
        };
        let failed = !r.error.is_empty();
        let timed_out = failed && r.error.to_lowercase().contains("timed out");
        let timed = |value: i64| {
            if r.response.is_some() {
                value.to_string()
            } else {
                String::new()
            }
        };
        let first = if r.first_byte >= 0 {
            r.first_byte.min(r.millis)
        } else {
            r.millis
        };
        match column {
            0 => r.number.to_string(),
            1 => r.payload.clone().unwrap_or_default(),
            2 => (r.status > 0)
                .then(|| r.status.to_string())
                .unwrap_or_default(),
            3 => time_of_day(r.sent_at),
            4 => timed(first),
            5 => timed(r.millis),
            6 => (failed && !timed_out)
                .then(|| "✓".to_owned())
                .unwrap_or_default(),
            7 => timed_out.then(|| "✓".to_owned()).unwrap_or_default(),
            8 => r
                .response
                .as_ref()
                .map(|_| r.length.to_string())
                .unwrap_or_default(),
            9 => cookies(r.response.as_ref()),
            10 => self
                .annotation(row)
                .map_or_else(String::new, |a| a.comment.clone()),
            extra => match r.extra.get(extra - FIXED) {
                Some(attack_file::Cell::Number(value)) => value.to_string(),
                Some(attack_file::Cell::Flag(value)) => {
                    value.then(|| "✓".to_owned()).unwrap_or_default()
                }
                Some(attack_file::Cell::Text(value)) => value.clone(),
                _ => String::new(),
            },
        }
    }

    /// A numeric key for sorting one column, with a text tiebreak.
    fn sort_key(&self, row: usize, column: usize) -> (i64, String) {
        let Some(r) = self.rows.get(row) else {
            return (0, String::new());
        };
        let failed = !r.error.is_empty();
        let timed_out = failed && r.error.to_lowercase().contains("timed out");
        let first = if r.first_byte >= 0 {
            r.first_byte.min(r.millis)
        } else {
            r.millis
        };
        let (number, text) = match column {
            0 => (i64::from(r.number), String::new()),
            1 => (0, r.payload.clone().unwrap_or_default()),
            2 => (i64::from(r.status), String::new()),
            3 => (0, time_of_day(r.sent_at)),
            4 => (
                r.response.is_some().then(|| first).unwrap_or(-1),
                String::new(),
            ),
            5 => (
                r.response.is_some().then(|| r.millis).unwrap_or(-1),
                String::new(),
            ),
            6 => (i64::from(failed && !timed_out), String::new()),
            7 => (i64::from(timed_out), String::new()),
            8 => (
                r.response.is_some().then_some(r.length).unwrap_or_default(),
                String::new(),
            ),
            9 => (0, cookies(r.response.as_ref())),
            10 => (
                0,
                self.annotation(row)
                    .map_or_else(String::new, |a| a.comment.clone()),
            ),
            extra => match r.extra.get(extra - FIXED) {
                Some(attack_file::Cell::Number(value)) => (*value, String::new()),
                Some(attack_file::Cell::Flag(value)) => (i64::from(*value), String::new()),
                Some(attack_file::Cell::Text(value)) => (0, value.clone()),
                _ => (0, String::new()),
            },
        };
        (number, text.to_lowercase())
    }

    /// The rows the view filter keeps, in their display order: newest first
    /// until a column header is clicked, as the reference starts out.
    pub fn display_order(&self) -> Vec<usize> {
        let filter = self.view.prepare();
        let mut order: Vec<usize> = (0..self.rows.len())
            .filter(|&row| {
                let r = &self.rows[row];
                let a = self.annotation(row);
                filter.accepts(&ArchivedRow {
                    status: r.status,
                    payload: r.payload.as_deref(),
                    request: r.request.as_ref().map(|m| m.raw()),
                    response: r.response.as_ref().map(|m| m.raw()),
                    comment: a.map(|a| a.comment.as_str()),
                    highlighted: a.is_some_and(|a| a.highlight.is_some()),
                })
            })
            .collect();
        if self.sort_col == usize::MAX {
            order.sort_by_key(|&row| std::cmp::Reverse(self.rows[row].number));
            return order;
        }
        let keys: Vec<(i64, String)> = (0..self.rows.len())
            .map(|row| self.sort_key(row, self.sort_col))
            .collect();
        order.sort_by(|&a, &b| keys[a].cmp(&keys[b]));
        if self.sort_desc {
            order.reverse();
        }
        order
    }

    /// Drain the running attack's inbox; returns `(changed, just_finished, just_auto_paused)`.
    pub fn pump(&mut self) -> (bool, bool, bool) {
        let Some(run) = self.run.clone() else {
            return (false, false, false);
        };
        let arrived = run.sink.drain();
        let done = run.sink.is_done();
        let paused_at = run.sink.take_auto_paused_at();
        let meta = run.sandbox_meta();
        let sandbox_err = run.sink.sandbox_error();
        let meta_note = (!self.paused && !done)
            .then_some(meta.as_ref())
            .flatten()
            .map(|m| {
                format!(
                    "Running (sandbox PID {} · {} threads)",
                    m.pid, m.worker_threads
                )
            });
        let status_needs_sync = meta_note
            .as_ref()
            .is_some_and(|s| !self.finished && &self.status != s);
        if arrived.is_empty() && done == self.finished && paused_at.is_none() && !status_needs_sync
        {
            return (false, false, false);
        }
        for result in arrived {
            if self.apply_capture && !self.capture_accepts(&result) {
                continue;
            }
            self.rows.push(result);
        }
        let just_auto_paused = paused_at.is_some();
        if let Some(number) = paused_at {
            self.paused = true;
            self.status = format!("Paused at request {number}");
        } else if let Some(status) = meta_note {
            self.status = status;
        }
        let mut just_finished = false;
        if done && !self.finished {
            self.finished = true;
            self.status = sandbox_err.unwrap_or_else(|| "Finished".to_owned());
            just_finished = true;
        }
        if self.selected.is_none() && !self.rows.is_empty() {
            self.selected = Some(0);
            self.sync_panes(560.);
        }
        (true, just_finished, just_auto_paused)
    }

    /// Whether the capture filter, when it is applied, keeps this result.
    fn capture_accepts(&self, result: &SavedResult) -> bool {
        self.capture.prepare().accepts(&ArchivedRow {
            status: result.status,
            payload: result.payload.as_deref(),
            request: result.request.as_ref().map(|m| m.raw()),
            response: result.response.as_ref().map(|m| m.raw()),
            comment: None,
            highlighted: false,
        })
    }

    pub fn completed(&self) -> usize {
        self.run
            .as_ref()
            .map_or(self.rows.len(), |run| run.sink.completed())
    }

    pub fn total(&self) -> usize {
        self.run
            .as_ref()
            .map_or(self.rows.len(), |run| run.sink.total())
            .max(1)
    }

    /// Whether this attack is still sending requests.
    pub fn running(&self) -> bool {
        self.run.is_some() && !self.finished
    }

    /// The selected row's result, for the viewers and the row menu.
    pub fn selected_result(&self) -> Option<&SavedResult> {
        self.selected.and_then(|row| self.rows.get(row))
    }

    /// Look up a result row index by its stable request `number`.
    pub fn row_by_number(&self, number: i32) -> Option<usize> {
        self.rows.iter().position(|r| r.number == number)
    }

    /// The attack's configuration as `.properties` text, for Save > Attack configuration.
    pub fn config_text(&self) -> String {
        self.tab.export_config_text()
    }

    /// Export all retained rows in model order (including hidden columns) with
    /// formula-injection neutralisation on text cells and unprefixed numbers.
    pub fn format_csv(&self) -> String {
        let mut out = COLUMN_NAMES
            .iter()
            .copied()
            .chain(self.extra_names.iter().map(String::as_str))
            .map(csv)
            .collect::<Vec<_>>()
            .join(",");
        out.push('\n');
        for row in 0..self.rows.len() {
            let r = &self.rows[row];
            let cells: Vec<String> = (0..self.column_count())
                .map(|c| match c {
                    0 | 2 | 4 | 5 | 8 => self.cell(row, c),
                    6 => {
                        let failed = !r.error.is_empty();
                        let timed_out = failed && r.error.to_lowercase().contains("timed out");
                        (failed && !timed_out).to_string()
                    }
                    7 => (!r.error.is_empty() && r.error.to_lowercase().contains("timed out"))
                        .to_string(),
                    extra if extra >= FIXED => r
                        .extra
                        .get(extra - FIXED)
                        .map_or_else(String::new, attack_file::Cell::export_csv),
                    _ => csv(&self.cell(row, c)),
                })
                .collect();
            out.push_str(&cells.join(","));
            out.push('\n');
        }
        out
    }
}

/// All the attacks: their open windows and the ones running out of sight or kept in memory.
#[derive(Default)]
pub struct AttackRuns {
    pub windows: HashMap<iced::window::Id, Results>,
    /// Closed windows kept alive: running in background or finished and retained in memory.
    pub retained: Vec<Results>,
    next_number: usize,
}

impl AttackRuns {
    pub fn next_number(&mut self) -> usize {
        self.next_number += 1;
        self.next_number
    }

    /// Whether any attack is live enough to need pumping.
    pub fn any_live(&self) -> bool {
        self.windows.values().any(Results::running) || self.retained.iter().any(Results::running)
    }

    /// The subscription that pulls results into the windows.
    pub fn subscription(&self) -> iced::Subscription<M> {
        if !self.any_live() {
            return iced::Subscription::none();
        }
        iced::time::every(std::time::Duration::from_millis(PUMP_MILLIS)).map(|_| M::AttackPump)
    }

    /// Move an open results window into the retained list (running in background or kept in memory).
    pub fn retain_window(&mut self, id: iced::window::Id) -> bool {
        if let Some(mut window) = self.windows.remove(&id) {
            window.close_ask = None;
            window.overlay = None;
            self.retained.push(window);
            true
        } else {
            false
        }
    }
}

// ---------------------------------------------------------------- update

impl App {
    /// Drain every live attack's results into its window or retained list.
    pub fn pump_attacks(&mut self) -> iced::Task<M> {
        let ids: Vec<iced::window::Id> = self.attack_runs.windows.keys().copied().collect();
        let mut tasks = Vec::new();
        let mut auto_save_ids = Vec::new();
        for id in ids {
            let (changed, just_finished, just_auto_paused, auto_save, attack_number) =
                match self.attack_runs.windows.get_mut(&id) {
                    Some(window) => {
                        let (changed, just_finished, just_auto_paused) = window.pump();
                        (
                            changed,
                            just_finished,
                            just_auto_paused,
                            window.tab.options.save_to_project,
                            window.number,
                        )
                    }
                    None => continue,
                };
            if changed {
                tasks.push(self.record_attack_results(id));
            }
            if just_finished || just_auto_paused {
                self.resource_allocator
                    .release_owner(kibo::core::resource_pool::PoolOwner::Attack(attack_number));
            }
            if just_finished && auto_save && self.project_file.is_some() {
                auto_save_ids.push(id);
            }
        }
        for id in auto_save_ids {
            tasks.push(self.save_attack_file(id));
        }
        // Pump closed background attacks so their rows and project history stay complete.
        let retained_len = self.attack_runs.retained.len();
        for idx in 0..retained_len {
            let (changed, just_finished, just_auto_paused, auto_save, attack_number) = {
                let window = &mut self.attack_runs.retained[idx];
                let (changed, just_finished, just_auto_paused) = window.pump();
                (
                    changed,
                    just_finished,
                    just_auto_paused,
                    window.tab.options.save_to_project,
                    window.number,
                )
            };
            if changed {
                tasks.push(self.record_retained_results(idx));
            }
            if just_finished || just_auto_paused {
                self.resource_allocator
                    .release_owner(kibo::core::resource_pool::PoolOwner::Attack(attack_number));
            }
            if just_finished && auto_save && self.project_file.is_some() {
                let (title, columns, types, rows) = {
                    let w = &self.attack_runs.retained[idx];
                    (
                        w.title.clone(),
                        w.extra_names.clone(),
                        w.extra_types.clone(),
                        w.rows.clone(),
                    )
                };
                if let Some(path) = self.project_attack_path(&title)
                    && let Ok(()) = attack_file::write_file(&path, &title, &columns, &types, &rows)
                {
                    self.attack_runs.retained[idx].kept_with_project = true;
                    self.attack_runs.retained[idx].saved_note =
                        format!("Saved to {}", path.display());
                }
            }
        }
        iced::Task::batch(tasks)
    }

    /// Snapshot all open and retained Intruder attack results for saving into a `.osrust` project.
    pub(crate) fn snapshot_intruder_results(&self) -> Vec<attack_file::SavedAttack> {
        let mut open: Vec<&Results> = self.attack_runs.windows.values().collect();
        open.sort_by_key(|w| w.number);
        let mut out = Vec::new();
        for window in open.into_iter().chain(self.attack_runs.retained.iter()) {
            if !window.rows.is_empty() {
                out.push(window.to_saved_attack());
            }
        }
        out
    }

    /// Restore saved Intruder attack results from `self.project.intruder_results`
    /// into `self.attack_runs.retained` so they can be reopened from Intruder.
    pub(crate) fn restore_intruder_results(&mut self) {
        self.attack_runs.retained.clear();
        for saved in self.project.intruder_results.clone() {
            let number = self.attack_runs.next_number();
            let title = if saved.title.trim().is_empty() {
                format!("Intruder attack {number}")
            } else {
                saved.title.clone()
            };
            let mut window = Results::from_saved(number, title, saved, &self.settings.store.current);
            window.status = "Saved in project".to_owned();
            window.kept_with_project = true;
            self.attack_runs.retained.push(window);
        }
    }

    /// Reopen a closed attack (background or kept in memory) into its own results window.
    pub fn reopen_retained_attack(&mut self, index: usize) -> iced::Task<M> {
        if index >= self.attack_runs.retained.len() {
            return iced::Task::none();
        }
        let mut window = self.attack_runs.retained.remove(index);
        window.sync_panes(560.);
        let number = window.number;
        let (window_id, open) = iced::window::open(iced::window::Settings {
            size: iced::Size::new(1160., 760.),
            min_size: Some(iced::Size::new(850., 560.)),
            position: iced::window::Position::Specific(iced::Point::new(
                80. + (number % 6) as f32 * 26.,
                60. + (number % 6) as f32 * 26.,
            )),
            exit_on_close_request: false,
            ..Default::default()
        });
        self.attack_runs.windows.insert(window_id, window);
        open.map(|_| M::Ignore)
    }

    fn record_rows_slice(&mut self, rows: &[SavedResult]) -> iced::Task<M> {
        if rows.is_empty() {
            return iced::Task::none();
        }
        let start = self.project.entries.len();
        let mut updated = Vec::new();
        for result in rows {
            let Some(request) = &result.request else {
                continue;
            };
            let svc = result
                .service
                .clone()
                .unwrap_or_else(|| HttpService::new("", 80, false));
            let target = request.request_target();
            let Ok(url) = url::Url::parse(&format!("{}{target}", svc.url())) else {
                continue;
            };
            let time = chrono::DateTime::from_timestamp_millis(result.sent_at.max(0))
                .map(|t| t.with_timezone(&chrono::Local).to_rfc3339())
                .unwrap_or_default();
            let outcome = self.project.upsert_entry(kibo::Entry {
                transaction_id: Some(format!("intruder:{}:{}", result.sent_at, result.number)),
                tool: Some("Intruder".into()),
                response_bytes: None,
                server_ip: None,
                listener_port: None,
                edited: Some(false),
                time,
                duration_ms: Some(result.millis as f64),
                method: request.method().to_owned(),
                url,
                status: result.status.max(0) as u16,
                request: latin1(request.raw()),
                response: result
                    .response
                    .as_ref()
                    .map(|r| latin1(r.raw()))
                    .unwrap_or_default(),
                original_request: None,
                original_response: None,
                original_http_encoding: None,
                http_encoding: Default::default(),
                annotation: None,
                highlight: None,
                frames: Vec::new(),
            });
            if let kibo::EntryUpsert::Updated(idx) = outcome {
                updated.push(idx);
            }
        }
        let end = self.project.entries.len();
        if end == start && updated.is_empty() {
            return iced::Task::none();
        }
        for &idx in &updated {
            self.traffic.index.update_row(idx, &self.project);
        }
        self.mark_dirty();
        let selected = self.traffic.selected;
        if start < end {
            self.archive_added(start..end);
        }
        self.traffic.selected = selected;
        self.refresh_searches()
    }

    /// Record the exchanges a window just took in, as the reference stores
    /// every attack request into history.
    fn record_attack_results(&mut self, id: iced::window::Id) -> iced::Task<M> {
        let pending: Vec<SavedResult> = {
            let Some(window) = self.attack_runs.windows.get_mut(&id) else {
                return iced::Task::none();
            };
            let from = window.recorded;
            if from >= window.rows.len() {
                return iced::Task::none();
            }
            window.recorded = window.rows.len();
            window.rows[from..].to_vec()
        };
        self.record_rows_slice(&pending)
    }

    fn record_retained_results(&mut self, index: usize) -> iced::Task<M> {
        let pending: Vec<SavedResult> = {
            let Some(window) = self.attack_runs.retained.get_mut(index) else {
                return iced::Task::none();
            };
            let from = window.recorded;
            if from >= window.rows.len() {
                return iced::Task::none();
            }
            window.recorded = window.rows.len();
            window.rows[from..].to_vec()
        };
        self.record_rows_slice(&pending)
    }

    /// One live attack launched from `tab`; opens its results window.
    pub fn launch_attack(&mut self, mut tab: AttackTab) -> iced::Task<M> {
        // Persist a newly created named resource pool into the project list.
        if !tab.pool.use_existing && !tab.pool.new_pool.name.trim().is_empty() {
            let pool_name = tab.pool.new_pool.name.trim().to_owned();
            if !self
                .project
                .resource_pools
                .iter()
                .any(|p| p.name == pool_name)
            {
                let mut pool = tab.pool.new_pool.clone();
                pool.name = pool_name;
                self.project.resource_pools.push(pool);
                self.mark_dirty();
            }
        }
        if tab.target.service().host().trim().is_empty() {
            self.status = "No target host is set.".to_owned();
            return iced::Task::none();
        }
        let pool = tab.pool.selected(&self.project.resource_pools);
        let wanted = sandbox_wanted_threads(&tab, &self.project.resource_pools);
        let number = self.attack_runs.next_number();
        let owner = kibo::core::resource_pool::PoolOwner::Attack(number);
        let granted = if self.new_tasks_paused {
            0
        } else {
            self.resource_allocator.acquire_owner(owner, &pool, wanted)
        };
        let Some(spec) = tab.build_job_spec(
            number,
            &self.project.resource_pools,
            Some(granted.max(1) as usize),
            self.project.scope.clone(),
            granted == 0,
        ) else {
            self.resource_allocator.release_owner(owner);
            self.status = "No target host is set.".to_owned();
            return iced::Task::none();
        };
        let title = format!("{number}. Intruder attack of {}", spec.service.url());
        let run = match AttackRun::start_sandboxed(spec) {
            Ok(run) => run,
            Err(err) => {
                self.resource_allocator.release_owner(owner);
                self.status = format!("Intruder sandbox unavailable: {err}");
                return iced::Task::none();
            }
        };
        let mut window = Results::live(
            number,
            title.clone(),
            tab,
            Arc::clone(&run),
            &self.settings.store.current,
        );
        if granted == 0 {
            window.paused = true;
            window.status = if self.new_tasks_paused {
                "Paused (auto-start paused)".to_owned()
            } else {
                format!("Waiting for capacity in pool '{}'", pool.name)
            };
        } else if let Some(pid) = run.sandbox_pid() {
            window.status = format!("Running (sandbox PID {pid})");
        }
        let (window_id, open) = iced::window::open(iced::window::Settings {
            size: iced::Size::new(1160., 760.),
            min_size: Some(iced::Size::new(850., 560.)),
            position: iced::window::Position::Specific(iced::Point::new(
                80. + (number % 6) as f32 * 26.,
                60. + (number % 6) as f32 * 26.,
            )),
            exit_on_close_request: false,
            ..Default::default()
        });
        self.attack_runs.windows.insert(window_id, window);
        self.status = format!("Started attack {number}");
        open.map(move |_| M::Ignore)
    }

    /// Repeat an attack from its window's own panes, as they now stand (`ResultsWindow:257`).
    pub fn repeat_attack(&mut self, id: iced::window::Id) -> iced::Task<M> {
        let Some(window) = self.attack_runs.windows.get(&id) else {
            return iced::Task::none();
        };
        if window.saved {
            return iced::Task::none();
        }
        let mut tab = window.tab.clone();
        tab.title = window.number.to_string();
        self.launch_attack(tab)
    }

    /// Answer one results window's events.
    pub fn attack_event(&mut self, id: iced::window::Id, event: Event) -> iced::Task<M> {
        // Events that borrow `self` beyond `self.attack_runs.windows` run first.
        match &event {
            Event::BackToMain => {
                return iced::Task::batch([
                    iced::window::minimize(self.main_window, false),
                    iced::window::gain_focus(self.main_window),
                ]);
            }
            Event::CloseAsk(choice) => return self.resolve_close(id, *choice),
            Event::Repeat => {
                if let Some(w) = self.attack_runs.windows.get_mut(&id) {
                    w.overlay = None;
                }
                return self.repeat_attack(id);
            }
            Event::SaveCsv => {
                if let Some(w) = self.attack_runs.windows.get_mut(&id) {
                    w.overlay = None;
                }
                return self.save_attack_csv(id);
            }
            Event::SaveResponses => {
                if let Some(w) = self.attack_runs.windows.get_mut(&id) {
                    w.overlay = None;
                }
                return self.save_attack_responses(id);
            }
            Event::SaveConfig => {
                if let Some(w) = self.attack_runs.windows.get_mut(&id) {
                    w.overlay = None;
                }
                return self.save_attack_config(id);
            }
            Event::SaveAttack => {
                if let Some(w) = self.attack_runs.windows.get_mut(&id) {
                    w.overlay = None;
                }
                return self.save_attack_file(id);
            }
            Event::SendToRepeater(number) => {
                let target_and_req = self.attack_runs.windows.get_mut(&id).and_then(|w| {
                    w.overlay = None;
                    let idx = w.row_by_number(*number)?;
                    let r = w.rows.get(idx)?;
                    let req = r.request.as_ref().map(|m| latin1(m.raw()))?;
                    let origin = r.service.as_ref().map(HttpService::url);
                    Some((req, origin))
                });
                if let Some((req, origin)) = target_and_req {
                    self.create_draft(req, None);
                    if let Some(origin) = origin
                        && let Some(info) = self.project.draft_info.get_mut(self.draft)
                    {
                        info.target_origin = Some(origin);
                    }
                }
                return iced::Task::none();
            }
            Event::SendToIntruder(number) => {
                let append = self.settings.store.current.intruder_auto_place_append;
                let item = self.attack_runs.windows.get_mut(&id).and_then(|w| {
                    w.overlay = None;
                    let idx = w.row_by_number(*number)?;
                    let r = w.rows.get(idx)?;
                    let req = r.request.as_ref().map(|m| latin1(m.raw()))?;
                    let svc = r.service.clone().unwrap_or_else(|| w.tab.target.service());
                    Some((svc, req))
                });
                if let Some((svc, req)) = item {
                    self.tools.workspace.open_request(&svc, &req, append);
                    self.go(crate::Tab::Intruder, 0);
                }
                return iced::Task::none();
            }
            Event::SendToComparer(number, send_response) => {
                let bytes = self.attack_runs.windows.get_mut(&id).and_then(|w| {
                    w.overlay = None;
                    let idx = w.row_by_number(*number)?;
                    let r = w.rows.get(idx)?;
                    if *send_response {
                        r.response.as_ref().map(|m| m.raw().to_vec())
                    } else {
                        r.request.as_ref().map(|m| m.raw().to_vec())
                    }
                });
                if let Some(data) = bytes.filter(|b| !b.is_empty()) {
                    return self.add_comparison_item(data, None);
                }
                return iced::Task::none();
            }
            Event::Pay(edit) => {
                if let Some(task) = attack_panels::async_pay_task(Host::Window(id), edit) {
                    return task;
                }
            }
            Event::List(target, ev) => {
                if let Some(task) = attack_panels::async_list_task(Host::Window(id), *target, ev) {
                    return task;
                }
            }
            _ => {}
        }
        let custom_dir = if self.settings.store.current.intruder_lists_custom {
            self.settings.store.current.intruder_lists_dir.clone()
        } else {
            String::new()
        };
        let append_marks = self.settings.store.current.intruder_auto_place_append;
        let Some(window) = self.attack_runs.windows.get_mut(&id) else {
            return iced::Task::none();
        };
        match event {
            Event::WindowHelp => {
                window.overlay = Some(Overlay::Help(
                    "Attack results",
                    "Results appear in the table as requests complete. Use the capture and view \
                     filters to narrow what is stored or displayed, click any row to inspect its \
                     request and response, and use Attack or Save for pause, repeat, and export.",
                ));
            }
            Event::AttackHelp => {
                window.overlay = Some(Overlay::Help(
                    "Intruder",
                    "Choose an attack type, mark the payload positions in the request below, \
                     then configure the payloads on the right and use Attack > Repeat to run \
                     the updated configuration.",
                ));
            }
            Event::PositionsHelp => {
                window.overlay = Some(Overlay::Help(
                    "Payload positions",
                    "Select a value and press Add § to mark it, or press Auto § to mark every \
                     parameter. Each marked pair is one payload position.",
                ));
            }
            Event::Pause(paused) => {
                if window.saved || window.finished {
                    return iced::Task::none();
                }
                let owner = kibo::core::resource_pool::PoolOwner::Attack(window.number);
                let pool = window.tab.pool.selected(&self.project.resource_pools);
                let wanted = sandbox_wanted_threads(&window.tab, &self.project.resource_pools);
                if paused {
                    self.resource_allocator.release_owner(owner);
                    window.paused = true;
                    window.overlay = None;
                    window.status = "Paused".to_owned();
                    if let Some(run) = &window.run {
                        run.set_paused(true);
                    }
                } else {
                    let granted = self.resource_allocator.acquire_owner(owner, &pool, wanted);
                    if granted == 0 {
                        window.paused = true;
                        window.overlay = None;
                        window.status =
                            format!("Pool '{}' is at full capacity (0 available)", pool.name);
                    } else {
                        window.paused = false;
                        window.overlay = None;
                        window.status = window
                            .run
                            .as_ref()
                            .and_then(|r| r.sandbox_meta())
                            .map_or_else(
                                || "Running".to_owned(),
                                |m| {
                                    format!(
                                        "Running (sandbox PID {} · {} threads)",
                                        m.pid, m.worker_threads
                                    )
                                },
                            );
                        if let Some(run) = &window.run {
                            run.set_paused(false);
                        }
                    }
                }
            }
            Event::ApplyCapture(on) => window.apply_capture = on,
            Event::CaptureFilter => {
                window.filter_help = false;
                window.filter_edit = Some((true, window.capture.clone()));
                window.overlay = Some(Overlay::Filter(true));
            }
            Event::ViewFilter => {
                window.filter_help = false;
                window.filter_edit = Some((false, window.view.clone()));
                window.overlay = Some(Overlay::Filter(false));
            }
            Event::FilterField(field) => apply_filter_field(window, field),
            Event::Columns => {
                window.overlay = if window.overlay == Some(Overlay::Columns) {
                    None
                } else {
                    Some(Overlay::Columns)
                };
            }
            Event::Column(i) => {
                let visible_count = window.shown.iter().filter(|&&v| v).count();
                if let Some(shown) = window.shown.get_mut(i)
                    && (!*shown || visible_count > 1)
                {
                    *shown = !*shown;
                }
            }
            Event::ColumnsDefault => {
                window.reset_columns();
                window.overlay = None;
            }
            Event::SortColumn(c) => {
                if window.sort_col == c {
                    window.sort_desc = !window.sort_desc;
                } else {
                    window.sort_col = c;
                    window.sort_desc = true;
                }
                window.page = 0;
            }
            Event::Page(p) => window.page = p,
            Event::RowMenu(number) => {
                if let Some(row) = window.row_by_number(number) {
                    window.selected = Some(row);
                    window.sync_panes(560.);
                }
                window.overlay = Some(Overlay::RowMenu(number));
            }
            Event::Select(row) => {
                window.selected = Some(row);
                window.sync_panes(560.);
            }
            Event::OpenComment(number) => {
                window.comment_text = window
                    .annotations
                    .get(&number)
                    .map(|a| a.comment.clone())
                    .unwrap_or_default();
                window.overlay = Some(Overlay::Comment(number));
            }
            Event::SaveComment(number) => {
                let text = std::mem::take(&mut window.comment_text);
                if let Some(idx) = window.row_by_number(number) {
                    window.rows[idx].comment = text.clone();
                }
                window.annotations.entry(number).or_default().comment = text;
                window.overlay = None;
                window.prune_selection_for_view();
            }
            Event::CommentText(text) => window.comment_text = text,
            Event::Highlight(number, color) => {
                match color {
                    Some(color) => {
                        window.annotations.entry(number).or_default().highlight = Some(color);
                    }
                    None => {
                        if let Some(a) = window.annotations.get_mut(&number) {
                            a.highlight = None;
                        }
                    }
                }
                window.overlay = None;
                window.prune_selection_for_view();
            }
            Event::ExportNote(note) => {
                window.saved_note = note;
            }
            Event::OverlayClose => {
                window.overlay = None;
                window.filter_edit = None;
                window.filter_help = false;
                window.dialogs = PanelDialogs::default();
                window.close_ask = None;
                window.close_remember = false;
            }
            Event::CloseRemember(v) => window.close_remember = v,
            Event::AttackMenu => {
                window.overlay = if window.overlay == Some(Overlay::AttackMenu) {
                    None
                } else {
                    Some(Overlay::AttackMenu)
                };
            }
            Event::SaveMenu => {
                window.overlay = if window.overlay == Some(Overlay::SaveMenu) {
                    None
                } else {
                    Some(Overlay::SaveMenu)
                };
            }
            Event::Positions => {
                if !window.saved {
                    window.positions_tab = true;
                }
            }
            Event::Results => window.positions_tab = false,
            Event::SplitTable(h) => window.table_height = h.map(f32::round),
            Event::RequestEdit(edit) => {
                window.editor.perform(edit);
                let text = window.editor.text();
                window.tab.positions.text = text.clone();
                window.tab.sync_positions();
                window.search.sync(&text);
            }
            Event::EditorSearch(query) => {
                window.search.query = query;
                window.search.sync(&window.tab.positions.text);
            }
            Event::EditorStep(forward) => {
                window.search.step(forward, &mut window.editor);
            }
            Event::EditorMenu(open) => window.search.menu_open = open,
            Event::EditorWrap(wrap) => {
                window.search.wrap = wrap;
                window.search.menu_open = false;
            }
            Event::AddMark => {
                let selection = intruder::editor_selection(&window.editor);
                window.tab.positions.add_marker(selection);
                window.editor = text_editor::Content::with_text(&window.tab.positions.text);
                window.tab.sync_positions();
                window.search.sync(&window.tab.positions.text);
            }
            Event::ClearMarks => {
                window.search.menu_open = false;
                window.tab.positions.clear_markers();
                window.editor = text_editor::Content::with_text(&window.tab.positions.text);
                window.tab.sync_positions();
                window.search.sync(&window.tab.positions.text);
            }
            Event::AutoMark => {
                window.tab.positions.auto_place(append_marks);
                window.editor = text_editor::Content::with_text(&window.tab.positions.text);
                window.tab.sync_positions();
                window.search.sync(&window.tab.positions.text);
            }
            Event::AttackType(t) => {
                window.tab.positions.attack_type = t;
                window.ui.attack_menu_open = false;
                window.tab.sync_positions();
            }
            Event::AttackMenuOpen(open) => window.ui.attack_menu_open = open,
            Event::Panel(p) => window.dock.panel = Some(p),
            Event::HidePanel => window.dock.panel = None,
            Event::DockLeft(left) => window.dock.left = left,
            Event::Resize(w) => window.dock.width = w.map(f32::round),
            Event::Pay(edit) => {
                let iterator_changed = attack_panels::apply_pay(
                    &custom_dir,
                    &mut window.tab,
                    &mut window.ui,
                    &mut window.dialogs,
                    edit,
                );
                if iterator_changed {
                    let index = window
                        .tab
                        .payloads
                        .selected_set
                        .min(kibo::intruder::payloads_panel::MAX_SETS - 1);
                    let position = window.tab.payloads.sets[index]
                        .custom_iterator
                        .active_position
                        .min(7);
                    window.iterator_editor = text_editor::Content::with_text(
                        &window.tab.payloads.sets[index].custom_iterator.items[position],
                    );
                }
            }
            Event::Rules(e) => {
                attack_panels::apply_rules(&mut window.tab, &mut window.ui, &mut window.dialogs, e)
            }
            Event::Extract(e) => attack_panels::apply_extract(
                &mut window.tab,
                &mut window.ui,
                &mut window.dialogs,
                e,
            ),
            Event::List(target, e) => {
                attack_panels::apply_list(&mut window.tab, &mut window.ui, target, e)
            }
            Event::Pool(e) => attack_panels::apply_pool(&mut window.tab, &mut window.ui, e),
            Event::Settings(e) => attack_panels::apply_settings(&mut window.tab, &mut window.ui, e),
            Event::IteratorEdit(action) => {
                window.iterator_editor.perform(action);
                let text = window.iterator_editor.text();
                let index = window
                    .tab
                    .payloads
                    .selected_set
                    .min(kibo::intruder::payloads_panel::MAX_SETS - 1);
                let set = &mut window.tab.payloads.sets[index];
                let position = set.custom_iterator.active_position.min(7);
                set.custom_iterator.items[position] = text;
            }
            Event::BackToMain
            | Event::CloseAsk(_)
            | Event::Repeat
            | Event::SaveCsv
            | Event::SaveResponses
            | Event::SaveConfig
            | Event::SaveAttack
            | Event::SendToRepeater(_)
            | Event::SendToIntruder(_)
            | Event::SendToComparer(_, _) => {}
        }
        iced::Task::none()
    }

    /// What closing a window does, following Settings > Tools > Intruder.
    /// If "Remember my choice" was checked in the NoticeDialog, persist that choice.
    pub(crate) fn resolve_close(
        &mut self,
        id: iced::window::Id,
        choice: CloseChoice,
    ) -> iced::Task<M> {
        let Some((remember, was_running)) = self
            .attack_runs
            .windows
            .get(&id)
            .map(|w| (w.close_remember, w.close_ask.unwrap_or_else(|| w.running())))
        else {
            return iced::Task::none();
        };
        if remember {
            let change = if was_running {
                match choice {
                    CloseChoice::Background => Some(settings::Change::IntruderCloseRunning(0)),
                    CloseChoice::Delete => Some(settings::Change::IntruderCloseRunning(1)),
                    _ => None,
                }
            } else {
                match choice {
                    CloseChoice::Save => Some(settings::Change::IntruderCloseFinished(0)),
                    CloseChoice::Memory => Some(settings::Change::IntruderCloseFinished(1)),
                    CloseChoice::Delete => Some(settings::Change::IntruderCloseFinished(2)),
                    _ => None,
                }
            };
            if let Some(change) = change {
                let _ = self.settings_event(settings::Event::Change(change));
            }
        }
        if let Some(w) = self.attack_runs.windows.get_mut(&id) {
            w.close_remember = false;
        }
        match choice {
            CloseChoice::Background | CloseChoice::Memory => {
                // Keep the attack (running in background, or finished in memory)
                // so it can be reopened from Intruder > Attack results, and close its OS window.
                self.attack_runs.retain_window(id);
                iced::window::close(id)
            }
            CloseChoice::Delete => {
                if let Some(window) = self.attack_runs.windows.get(&id) {
                    self.resource_allocator
                        .release_owner(kibo::core::resource_pool::PoolOwner::Attack(window.number));
                    if let Some(run) = &window.run {
                        run.stop();
                    }
                }
                self.attack_runs.windows.remove(&id);
                iced::window::close(id)
            }
            CloseChoice::Save => {
                if let Some(w) = self.attack_runs.windows.get_mut(&id) {
                    w.pending_close = Some(choice);
                    w.close_ask = None;
                }
                self.save_attack_file(id)
            }
        }
    }
}

impl App {
    /// What closing a results window does, following Settings > Tools > Intruder.
    /// Saved attacks or attacks already saved with the project close immediately (`ResultsWindow:726`).
    pub(crate) fn attack_window_close(&mut self, id: iced::window::Id) -> iced::Task<M> {
        let Some(window) = self.attack_runs.windows.get(&id) else {
            return iced::Task::none();
        };
        if window.saved || window.kept_with_project {
            return self.resolve_close(id, CloseChoice::Delete);
        }
        let running = window.running();
        let prefs = &self.settings.store.current;
        let choice = if running {
            match prefs.intruder_close_running {
                0 => Some(CloseChoice::Background),
                1 => Some(CloseChoice::Delete),
                _ => None,
            }
        } else {
            match prefs.intruder_close_finished {
                0 => Some(CloseChoice::Save),
                1 => Some(CloseChoice::Memory),
                2 => Some(CloseChoice::Delete),
                _ => None,
            }
        };
        match choice {
            Some(choice) => self.resolve_close(id, choice),
            None => {
                if let Some(window) = self.attack_runs.windows.get_mut(&id) {
                    window.close_remember = false;
                    window.close_ask = Some(running);
                }
                iced::Task::none()
            }
        }
    }
}

impl App {
    fn project_attack_path(&self, title: &str) -> Option<PathBuf> {
        let dir = self
            .project_file
            .as_ref()
            .map(|project| project.with_extension("osrust.attacks"))?;
        std::fs::create_dir_all(&dir).ok()?;
        let base: String = title
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                    c
                } else {
                    '-'
                }
            })
            .collect();
        let mut path = dir.join(format!("{base}.{}", attack_file::EXTENSION));
        let mut n = 2;
        while path.exists() {
            path = dir.join(format!("{base}-{n}.{}", attack_file::EXTENSION));
            n += 1;
        }
        Some(path)
    }

    fn save_attack_csv(&mut self, id: iced::window::Id) -> iced::Task<M> {
        let Some(window) = self.attack_runs.windows.get(&id) else {
            return iced::Task::none();
        };
        let rows_snapshot = window.rows.len();
        let out = window.format_csv().into_bytes();
        save_window_bytes_async(
            id,
            "intruder-results.csv",
            out,
            move |path| format!("Exported {rows_snapshot} rows to {}", path.display()),
            |err| format!("Export failed: {err}"),
        )
    }

    fn save_attack_responses(&mut self, id: iced::window::Id) -> iced::Task<M> {
        let Some(window) = self.attack_runs.windows.get(&id) else {
            return iced::Task::none();
        };
        let mut out = Vec::new();
        let mut kept = 0usize;
        for r in &window.rows {
            let Some(response) = &r.response else {
                continue;
            };
            let payload = r.payload.clone().unwrap_or_default();
            let head = format!(
                "======== request {}{} ========\r\n",
                r.number,
                if payload.is_empty() {
                    String::new()
                } else {
                    format!(" payload {payload}")
                }
            );
            out.extend_from_slice(head.as_bytes());
            out.extend_from_slice(response.raw());
            out.extend_from_slice(b"\r\n");
            kept += 1;
        }
        save_window_bytes_async(
            id,
            "intruder-responses.txt",
            out,
            move |path| format!("Saved {kept} responses to {}", path.display()),
            |err| format!("Could not save the responses: {err}"),
        )
    }

    fn save_attack_config(&mut self, id: iced::window::Id) -> iced::Task<M> {
        let Some(window) = self.attack_runs.windows.get(&id) else {
            return iced::Task::none();
        };
        let config = window.config_text();
        let Some(path) = pick_save("intruder-attack-config.properties") else {
            return iced::Task::none();
        };
        let note = std::fs::write(&path, config)
            .map(|_| format!("Saved the configuration to {}", path.display()))
            .unwrap_or_else(|e| format!("Could not save the configuration: {e}"));
        if let Some(window) = self.attack_runs.windows.get_mut(&id) {
            window.saved_note = note;
        }
        iced::Task::none()
    }

    /// Save the attack beside the project, or ask where to put it.
    fn save_attack_file(&mut self, id: iced::window::Id) -> iced::Task<M> {
        let Some(window) = self.attack_runs.windows.get(&id) else {
            return iced::Task::none();
        };
        let title = window.title.clone();
        let columns = window.extra_names.clone();
        let types = window.extra_types.clone();
        let mut rows = window.rows.clone();
        for row in &mut rows {
            if let Some(ann) = window.annotations.get(&row.number) {
                row.comment = ann.comment.clone();
            }
        }
        // A project with a file keeps its attacks in a folder beside it.
        let destination = self.project_attack_path(&title);
        let outcome = match destination {
            Some(path) => {
                Some(attack_file::write_file(&path, &title, &columns, &types, &rows).map(|()| path))
            }
            None => pick_save("intruder-attack.otattack").map(|path| {
                attack_file::write_file(&path, &title, &columns, &types, &rows).map(|()| path)
            }),
        };
        let (note, ok_saved) = match outcome {
            None => return iced::Task::none(),
            Some(Ok(path)) => (format!("Saved to {}", path.display()), true),
            Some(Err(error)) => (format!("Could not save the attack: {error}"), false),
        };
        let close_after = self
            .attack_runs
            .windows
            .get(&id)
            .is_some_and(|w| w.pending_close == Some(CloseChoice::Save));
        if let Some(window) = self.attack_runs.windows.get_mut(&id) {
            window.saved_note = note;
            if ok_saved {
                window.kept_with_project = true;
            }
            window.pending_close = None;
        }
        if close_after {
            if let Some(window) = self.attack_runs.windows.get(&id) {
                self.resource_allocator
                    .release_owner(kibo::core::resource_pool::PoolOwner::Attack(window.number));
                if let Some(run) = &window.run {
                    run.stop();
                }
            }
            self.attack_runs.windows.remove(&id);
            return iced::window::close(id);
        }
        iced::Task::none()
    }
}

fn sandbox_wanted_threads(
    tab: &AttackTab,
    pools: &[kibo::core::resource_pool::ResourcePool],
) -> u32 {
    let sandbox_cap =
        u32::try_from(kibo::intruder::sandbox::max_worker_threads()).unwrap_or(u32::MAX);
    u32::try_from(tab.threads(pools))
        .unwrap_or(sandbox_cap)
        .clamp(1, sandbox_cap)
}

fn apply_filter_field(window: &mut Results, field: FilterField) {
    let Some((capture, draft)) = &mut window.filter_edit else {
        return;
    };
    match field {
        FilterField::Unanswered(v) => draft.discard_unanswered = v,
        FilterField::Term(v) => draft.term = v,
        FilterField::Regex(v) => draft.regex = v,
        FilterField::Case(v) => draft.case_sensitive = v,
        FilterField::Negative(v) => draft.negative = v,
        FilterField::Class(i, v) => {
            if let Some(slot) = draft.status_classes.get_mut(i) {
                *slot = v;
            }
        }
        FilterField::Notes(v) => draft.notes_only = v,
        FilterField::Highlighted(v) => draft.highlighted_only = v,
        FilterField::ToggleHelp => window.filter_help = !window.filter_help,
        FilterField::ShowAll => *draft = AttackFilter::default(),
        FilterField::HideAll => draft.status_classes = [false; 4],
        FilterField::Revert => {
            let original = if *capture {
                window.capture.clone()
            } else {
                window.view.clone()
            };
            *draft = original;
        }
        FilterField::Apply => {
            let chosen = draft.clone();
            if chosen.regex && chosen.prepare().error().is_some() {
                return;
            }
            let is_capture = *capture;
            if is_capture {
                window.capture = chosen;
            } else {
                window.view = chosen;
                window.page = 0;
                window.prune_selection_for_view();
            }
            window.filter_edit = None;
            window.filter_help = false;
            window.overlay = None;
        }
        FilterField::Cancel => {
            window.filter_edit = None;
            window.filter_help = false;
            window.overlay = None;
        }
    }
}

// ---------------------------------------------------------------- file helpers

/// Where a save writes, as the reference's file chooser offers it.
fn pick_save(name: &str) -> Option<PathBuf> {
    crate::outputs::INTRUDER
        .dialog()
        .set_title("Save plaintext file — may contain sensitive data")
        .set_file_name(name)
        .save_file()
}

/// Prompt for a destination asynchronously and write `bytes` via the shared worker pool.
fn save_window_bytes_async(
    id: iced::window::Id,
    default_name: &'static str,
    bytes: Vec<u8>,
    on_ok: impl FnOnce(&std::path::Path) -> String + Send + 'static,
    on_err: impl FnOnce(String) -> String + Send + 'static,
) -> iced::Task<M> {
    iced::Task::perform(
        async move {
            let picked = crate::outputs::INTRUDER
                .async_dialog()
                .set_title("Save plaintext file — may contain sensitive data")
                .set_file_name(default_name)
                .save_file()
                .await
                .map(|f| f.path().to_owned());
            let Some(path) = picked else {
                return None;
            };
            let write_path = path.clone();
            let res = crate::workers::run(move || std::fs::write(&write_path, &bytes))
                .await
                .map_err(|e| e.to_owned())
                .and_then(|r| r.map_err(|e| e.to_string()));
            Some(match res {
                Ok(()) => on_ok(&path),
                Err(err) => on_err(err),
            })
        },
        move |note| match note {
            Some(msg) => M::AttackRun(id, Event::ExportNote(msg)),
            None => M::Ignore,
        },
    )
}

fn pick_open(extension: &str) -> Option<PathBuf> {
    rfd::FileDialog::new()
        .add_filter("Saved attack", &[extension])
        .pick_file()
}

/// One saved attack opened from a file, in a results window of its own.
pub fn open_saved(_app: &mut App) -> iced::Task<M> {
    let Some(path) = pick_open(attack_file::EXTENSION) else {
        return iced::Task::none();
    };
    let label_path = path.clone();
    iced::Task::perform(
        async move {
            crate::workers::run(move || attack_file::read_file(&path).map_err(|e| e.to_string()))
                .await
                .unwrap_or_else(|err| Err(err.to_owned()))
        },
        move |res| M::SavedAttackLoaded(label_path.clone(), res),
    )
}

pub fn open_saved_result(
    app: &mut App,
    path: &std::path::Path,
    result: Result<attack_file::SavedAttack, String>,
) -> iced::Task<M> {
    match result {
        Ok(saved) => {
            let number = app.attack_runs.next_number();
            let name = path
                .file_name()
                .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
            let title = format!(
                "{} (saved: {name})",
                if saved.title.trim().is_empty() {
                    "Intruder attack"
                } else {
                    saved.title.trim()
                }
            );
            let window = Results::from_saved(number, title, saved, &app.settings.store.current);
            let (window_id, open) = iced::window::open(iced::window::Settings {
                size: iced::Size::new(1160., 760.),
                min_size: Some(iced::Size::new(850., 560.)),
                exit_on_close_request: false,
                ..Default::default()
            });
            app.attack_runs.windows.insert(window_id, window);
            open.map(|_| M::Ignore)
        }
        Err(error) => {
            app.status = format!("Could not open the attack: {error}");
            iced::Task::none()
        }
    }
}

// ---------------------------------------------------------------- view

/// Tag-with-arrow icon bringing the main window forward (`ResultsWindow.backMark`).
struct BackTagMark;

impl canvas::Program<M> for BackTagMark {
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
        let stroke = canvas::Stroke::default()
            .with_color(theme.palette().text)
            .with_width(1.5)
            .with_line_cap(canvas::LineCap::Round)
            .with_line_join(canvas::LineJoin::Round);
        let tag = canvas::Path::new(|b| {
            b.move_to(Point::new(2., 10.));
            b.line_to(Point::new(9., 3.));
            b.line_to(Point::new(17., 3.));
            b.line_to(Point::new(17., 17.));
            b.line_to(Point::new(9., 17.));
            b.close();
        });
        frame.stroke(&tag, stroke);
        frame.stroke(
            &canvas::Path::line(Point::new(7.5, 10.), Point::new(13.5, 10.)),
            stroke,
        );
        frame.stroke(
            &canvas::Path::line(Point::new(7.5, 10.), Point::new(10., 7.5)),
            stroke,
        );
        frame.stroke(
            &canvas::Path::line(Point::new(7.5, 10.), Point::new(10., 12.5)),
            stroke,
        );
        vec![frame.into_geometry()]
    }
}

/// Rounded 6px full-width progress bar matching `ResultsWindow.ThinBar`.
struct ThinBar {
    fraction: f32,
}

impl canvas::Program<M> for ThinBar {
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
        let h = 6.0f32;
        let y = ((bounds.height - h) / 2.0).max(0.0);
        let track = canvas::Path::rounded_rectangle(
            Point::new(0., y),
            Size::new(bounds.width.max(h), h),
            (h / 2.0).into(),
        );
        frame.fill(&track, surface(theme, LINE));
        let fill_w = (bounds.width * self.fraction.clamp(0.0, 1.0)).round();
        if fill_w > 0.0 {
            let bar = canvas::Path::rounded_rectangle(
                Point::new(0., y),
                Size::new(fill_w.max(h).min(bounds.width), h),
                (h / 2.0).into(),
            );
            frame.fill(&bar, theme.palette().primary);
        }
        vec![frame.into_geometry()]
    }
}

/// The overlay view helpers take a window id, so every control sends its
/// event to the right window.
impl App {
    /// One attack's results window, laid out as `ResultsWindow` draws it:
    /// header (back mark + title + Attack/Save/?), full-width underlined tabs
    /// (`Results` / `Positions`), and `SideDock` wrapping both views.
    pub fn attack_window_view(&self, id: iced::window::Id) -> View<'_> {
        let Some(window) = self.attack_runs.windows.get(&id) else {
            return space().into();
        };
        let run = move |event| M::AttackRun(id, event);
        // Header strip: back-to-main tag + attack title on left; Attack, Save, ? on right.
        let back = tooltip(
            control(
                container(canvas(BackTagMark).width(20).height(20)).center(24),
                run(Event::BackToMain),
                CLEAR,
            )
            .padding(0),
            paper(label("Show the main window"), HEAD).padding(5),
            tooltip::Position::Bottom,
        );
        let drop_btn = |name: &'static str, width: f32, msg: Event| {
            control(
                row![label(name).size(13).width(Fill), label("⌄").size(13),]
                    .align_y(Center)
                    .padding([0, 6]),
                run(msg),
                HEAD,
            )
            .width(width)
            .height(26)
            .padding([0, 4])
        };
        let header = paper(
            row![
                back,
                space().width(14),
                bold(window.title.clone()).size(13.5),
                space().width(Fill),
                drop_btn("Attack", 104., Event::AttackMenu),
                space().width(11),
                drop_btn("Save", 91., Event::SaveMenu),
                space().width(18),
                intruder::help_circle_btn(run(Event::WindowHelp)),
            ]
            .align_y(Center)
            .padding([0, 20]),
            BG,
        )
        .center_y(50)
        .width(Fill);

        // Full-width underlined tabs row (`TAB_ROW`, over both main view and side dock).
        let mut tabs_row = row![tab("Results", run(Event::Results), !window.positions_tab)]
            .align_y(Center)
            .spacing(2)
            .padding(iced::Padding::default().left(16.));
        if !window.saved {
            tabs_row = tabs_row.push(tab(
                "Positions",
                run(Event::Positions),
                window.positions_tab,
            ));
        }
        let tab_strip = paper(tabs_row, BG).width(Fill);

        let main_view: View = if window.positions_tab && !window.saved {
            positions_record_view(id, window)
        } else {
            self.attack_results_body(id, window)
        };

        // Side dock wraps BOTH Results and Positions tabs, matching ResultsWindow:260-268.
        let body: View = if window.saved {
            main_view
        } else {
            let side = window.dock.width.unwrap_or(520.).max(310.).min(620.);
            let rail = || window_dock_rail(id, window);
            let mut edge = row![].height(Fill);
            if window.dock.left {
                edge = edge.push(rail()).push(vline());
            }
            if let Some(panel) = window.dock.panel {
                let handle = split::resize_handle(side, false, !window.dock.left, move |v| {
                    run(Event::Resize(v))
                });
                let content = container(window_side_panel(
                    Host::Window(id),
                    window,
                    panel,
                    &self.project.resource_pools,
                    &self.settings.store.current,
                ))
                .width(side);
                edge = if window.dock.left {
                    edge.push(content).push(handle)
                } else {
                    edge.push(handle).push(content)
                };
            }
            if !window.dock.left {
                edge = edge.push(vline()).push(rail());
            }
            if window.dock.left {
                row![edge, main_view].height(Fill).width(Fill).into()
            } else {
                row![main_view, edge].height(Fill).width(Fill).into()
            }
        };

        let page: View = column![header, tab_strip, hline(), body]
            .height(Fill)
            .into();
        let modal: Option<View> = if let Some(running) = window.close_ask {
            Some(close_ask_view(id, running, window.close_remember))
        } else if let Some(draft) = &window.dialogs.rule {
            Some(window_dialog_card(
                id,
                attack_panels::rule_dialog(Host::Window(id), draft),
                false,
            ))
        } else if let Some(draft) = &window.dialogs.extract {
            Some(window_dialog_card(
                id,
                attack_panels::extract_dialog(Host::Window(id), draft),
                false,
            ))
        } else if let Some(draft) = &window.dialogs.subst {
            Some(window_dialog_card(
                id,
                attack_panels::substitution_dialog(Host::Window(id), draft),
                false,
            ))
        } else {
            window_overlay_view(id, window)
        };
        match modal {
            Some(layer) => stack![page, layer].into(),
            None => page,
        }
    }

    /// The results tab: filter strips, proportional sortable table, resizable
    /// request/response `MessagePair`, and status + `ThinBar` progress line.
    fn attack_results_body<'a>(&'a self, id: iced::window::Id, window: &'a Results) -> View<'a> {
        let run = move |event| M::AttackRun(id, event);
        let order = window.display_order();
        let pages = (order.len() / PAGE_ROWS) + usize::from(order.len() % PAGE_ROWS > 0);
        let page = window.page.min(pages.saturating_sub(1));
        let rows: Vec<usize> = order
            .iter()
            .skip(page * PAGE_ROWS)
            .take(PAGE_ROWS)
            .copied()
            .collect();

        // White framed filter buttons matching `Ui.filterButton()` + `Ui.switchBox`.
        let filter_strip = |text_val: String, msg: Event| {
            button(
                label(text_val)
                    .size(13)
                    .wrapping(text::Wrapping::None)
                    .width(Fill),
            )
            .on_press(run(msg))
            .padding([5, 10])
            .width(Fill)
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
        };
        let capture_bar = row![
            filter_strip(
                format!(
                    "Capture filter: {}",
                    window.capture.summary("Capturing all items")
                ),
                Event::CaptureFilter,
            ),
            toggler(window.apply_capture)
                .label("Apply capture filter")
                .size(16)
                .text_size(13)
                .on_toggle(move |v| run(Event::ApplyCapture(v))),
        ]
        .align_y(Vertical::Center)
        .spacing(12)
        .padding(iced::Padding {
            top: 10.,
            right: 19.,
            bottom: 5.,
            left: 20.,
        });
        let mut view_bar = row![
            filter_strip(
                format!(
                    "View filter: {} ({} of {})",
                    window.view.summary("Showing all items"),
                    order.len(),
                    window.rows.len()
                ),
                Event::ViewFilter,
            ),
            control(
                row![label("Columns").size(13), label(" ⌄").size(12)],
                run(Event::Columns),
                HEAD,
            )
            .padding([4, 10]),
        ]
        .align_y(Vertical::Center)
        .spacing(10)
        .padding(iced::Padding {
            top: 5.,
            right: 19.,
            bottom: 10.,
            left: 20.,
        });
        if pages > 1 {
            view_bar = view_bar
                .push(btn(
                    "Prev",
                    if page > 0 {
                        run(Event::Page(page - 1))
                    } else {
                        M::Ignore
                    },
                ))
                .push(label(format!("Page {} of {}", page + 1, pages)).size(12))
                .push(btn(
                    "Next",
                    if page + 1 < pages {
                        run(Event::Page(page + 1))
                    } else {
                        M::Ignore
                    },
                ));
        }

        // Proportional sortable table matching `ResultsWindow:135`.
        let col_weight =
            |c: usize| -> u16 { COL_WEIGHTS.get(c).copied().unwrap_or(EXTRA_COL_WEIGHT) };
        let visible_cols: Vec<usize> = (0..window.column_count())
            .filter(|&c| window.shown.get(c).copied().unwrap_or(false))
            .collect();
        let mut head = row![].height(26).align_y(Vertical::Center);
        for (idx, &c) in visible_cols.iter().enumerate() {
            let name = window.column_name(c);
            head = head.push(
                control(
                    container(
                        row![
                            label(name)
                                .size(12)
                                .wrapping(text::Wrapping::None)
                                .width(Fill),
                            label(if window.sort_col == c {
                                if window.sort_desc { "⌄" } else { "⌃" }
                            } else {
                                ""
                            })
                            .size(11),
                        ]
                        .align_y(Vertical::Center)
                        .padding([0, 6]),
                    )
                    .clip(true)
                    .height(26),
                    run(Event::SortColumn(c)),
                    HEAD,
                )
                .padding(0)
                .width(Length::FillPortion(col_weight(c))),
            );
            if idx + 1 < visible_cols.len() {
                head = head.push(vline());
            }
        }
        let mut rows_view = column![].width(Fill);
        for row_idx in rows {
            let selected = window.selected == Some(row_idx);
            let number = window.rows.get(row_idx).map_or(0, |r| r.number);
            let tint = (!selected)
                .then(|| {
                    window
                        .annotations
                        .get(&number)
                        .and_then(|a| a.highlight)
                        .map(highlight_color)
                })
                .flatten();
            let mut line = row![].align_y(Vertical::Center);
            for &c in &visible_cols {
                let text_val = window.cell(row_idx, c);
                // Highlighted unselected rows keep black text over their tint (`ResultsWindow:110`).
                let cell_text = if tint.is_some() {
                    label(text_val)
                        .size(12)
                        .color(Color::BLACK)
                        .wrapping(text::Wrapping::None)
                } else {
                    label(text_val).size(12).wrapping(text::Wrapping::None)
                };
                line = line.push(
                    container(cell_text)
                        .padding([2, 6])
                        .height(22)
                        .width(Length::FillPortion(col_weight(c)))
                        .clip(true),
                );
            }
            let row_bg = if selected {
                SELECTED
            } else if let Some(c) = tint {
                c
            } else {
                WHITE
            };
            rows_view = rows_view.push(
                mouse_area(
                    control(container(line), run(Event::Select(row_idx)), row_bg)
                        .padding(0)
                        .width(Fill),
                )
                .on_right_press(run(Event::RowMenu(number))),
            );
            rows_view = rows_view.push(hline());
        }
        let table_h = window.table_height.unwrap_or(230.).clamp(110., 480.);
        let table_box = container(
            container(column![
                paper(head, HEAD).width(Fill),
                hline(),
                scrollable(rows_view).height(Fill),
            ])
            .style(|theme: &Theme| container::Style {
                background: Some(surface(theme, WHITE).into()),
                border: iced::Border::default()
                    .width(1)
                    .color(surface(theme, LINE))
                    .rounded(6),
                ..Default::default()
            })
            .height(table_h)
            .width(Fill),
        )
        .padding(iced::Padding {
            top: 0.,
            right: 19.,
            bottom: 2.,
            left: 20.,
        });

        let divider =
            split::resize_handle(table_h, true, false, move |v| run(Event::SplitTable(v)));

        // Request/response `MessagePair` gets the remaining vertical space.
        let viewers: View = if window.selected_result().is_some() {
            row![
                container(window.request_pane.contents(false))
                    .height(Fill)
                    .width(Fill),
                vline(),
                container(window.response_pane.contents(true))
                    .height(Fill)
                    .width(Fill),
            ]
            .height(Fill)
            .width(Fill)
            .into()
        } else {
            paper(
                container(label("No result selected").size(12)).center(Fill),
                BG,
            )
            .height(Fill)
            .width(Fill)
            .into()
        };

        let completed = window.completed();
        let total = window.total();
        let progress = (completed as f32 / total.max(1) as f32).clamp(0., 1.);
        let mut status_line = row![
            label(window.status.clone()).size(12.5),
            canvas(ThinBar { fraction: progress })
                .width(Fill)
                .height(14),
            label(format!("{completed} of {total}")).size(12),
        ]
        .align_y(Vertical::Center)
        .spacing(10)
        .padding([4, 14]);
        if !window.saved_note.is_empty() {
            status_line = status_line.push(label(window.saved_note.clone()).size(12));
        }

        paper(
            column![
                capture_bar,
                view_bar,
                table_box,
                divider,
                viewers,
                hline(),
                status_line,
            ]
            .height(Fill)
            .width(Fill),
            BG,
        )
        .height(Fill)
        .width(Fill)
        .into()
    }
}

fn highlight_color(color: Highlight) -> Color {
    match color {
        Highlight::Red => Color::from_rgb8(255, 107, 107),
        Highlight::Orange => Color::from_rgb8(255, 169, 77),
        Highlight::Yellow => Color::from_rgb8(255, 224, 102),
        Highlight::Green => Color::from_rgb8(140, 233, 154),
        Highlight::Cyan => Color::from_rgb8(102, 217, 232),
        Highlight::Blue => Color::from_rgb8(116, 192, 252),
        Highlight::Pink => Color::from_rgb8(250, 162, 193),
        Highlight::Magenta => Color::from_rgb8(229, 153, 247),
        Highlight::Grey => Color::from_rgb8(206, 212, 218),
    }
}

/// The Positions tab of a live results window (`ResultsWindow:236-245`):
/// locked non-editable target row, hidden Start attack button, outlined marker
/// buttons, highlighted request editor, and full `MessageEditor.searchBar` footer.
fn positions_record_view(id: iced::window::Id, window: &Results) -> View<'_> {
    let run = move |event| M::AttackRun(id, event);
    let positions = window.tab.positions.position_count();
    let target = window.tab.target.service();
    let attack_label = window.tab.positions.attack_type.label();
    let top = row![
        intruder::help_circle_btn(run(Event::AttackHelp)),
        control(
            attack_panels::box_label(attack_label, true),
            run(Event::AttackMenuOpen(!window.ui.attack_menu_open)),
            CLEAR,
        )
        .padding(0)
        .width(Fill),
    ]
    .align_y(Center)
    .spacing(10);
    // Target row is locked (`target.lock()` in ResultsWindow:240).
    let locked_url = text_input("", &target.url())
        .padding([4, 7])
        .size(13)
        .width(Fill)
        .style(|theme: &Theme, _| text_input::Style {
            background: surface(theme, HEAD).into(),
            border: iced::Border::default()
                .width(1)
                .color(surface(theme, LINE))
                .rounded(3),
            icon: theme.palette().text,
            placeholder: Color::from_rgb8(126, 126, 126),
            value: theme.palette().text,
            selection: surface(theme, SELECTED),
        });
    let target_row = row![
        label("Target"),
        locked_url,
        checkbox(window.tab.target.update_host_header)
            .label("Update Host header to match target")
            .text_size(13),
    ]
    .spacing(8)
    .align_y(Center);
    // Outlined marker buttons (`PositionsPanel.hideStart()`).
    let positions_row = row![
        label("Positions"),
        intruder::outlined_btn("Add §", run(Event::AddMark)),
        intruder::outlined_btn("Clear §", run(Event::ClearMarks)),
        intruder::outlined_btn("Auto §", run(Event::AutoMark)),
    ]
    .spacing(6)
    .align_y(Center);
    let h = 52.;
    let mut area = column![paper(top, WHITE).padding([0, 15]).center_y(h).width(Fill)];
    if window.ui.attack_menu_open {
        area = area.push(intruder::attack_type_dropdown(
            window.tab.positions.attack_type,
            move |t| run(Event::AttackType(t)),
        ));
    }
    area = area
        .push(hline())
        .push(
            paper(target_row, WHITE)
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
        .push(intruder::positions_editor_view(
            &window.editor,
            &window.search,
            &window.tab.positions.text,
            move |a| run(Event::RequestEdit(a)),
            None,
        ))
        .push(hline())
        .push(intruder::positions_footer(
            &window.search,
            positions,
            window.tab.positions.text.chars().count(),
            run(Event::PositionsHelp),
            run(Event::EditorMenu(!window.search.menu_open)),
            run(Event::EditorWrap(!window.search.wrap)),
            run(Event::ClearMarks),
            run(Event::EditorStep(false)),
            run(Event::EditorStep(true)),
            move |q| run(Event::EditorSearch(q)),
        ));
    area.height(Fill).width(Fill).into()
}

/// The dock rail of a results window, with vertical labels and the bottom Intruder settings gear.
fn window_dock_rail(id: iced::window::Id, window: &Results) -> View<'_> {
    let run = move |event| M::AttackRun(id, event);
    let hint = if window.dock.left {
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
        let item = control(
            column![
                container(mark).center_x(36),
                canvas(VerticalLabel(name)).width(33).height(h),
            ]
            .align_x(Center)
            .spacing(4),
            run(Event::Panel(panel)),
            if window.dock.panel == Some(panel) {
                SELECTED
            } else {
                BG
            },
        )
        .padding([9, 0])
        .width(36);
        tabs = tabs
            .push(tooltip(item, paper(label(name), HEAD).padding(5), hint))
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

/// One side panel of a results window, editing what Repeat starts from.
fn window_side_panel<'a>(
    host: Host,
    window: &'a Results,
    panel: Panel,
    pools: &'a [kibo::core::resource_pool::ResourcePool],
    prefs: &'a crate::settings::Preferences,
) -> View<'a> {
    let id = match host {
        Host::Window(id) => id,
        Host::Tab => return space().into(),
    };
    let run = move |event| M::AttackRun(id, event);
    let name = match panel {
        Panel::Payloads => "Payloads",
        Panel::Resources => "Resource pool",
        Panel::Settings => "Settings",
    };
    let mut header = row![title(name.to_owned()), space().width(Fill)].align_y(Center);
    for (mark, hint, event, selected) in [
        ("◧", "Dock on left", Event::DockLeft(true), window.dock.left),
        (
            "◨",
            "Dock on right",
            Event::DockLeft(false),
            !window.dock.left,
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
                run(event),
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
    let custom_dir = (prefs.intruder_lists_custom && !prefs.intruder_lists_dir.is_empty())
        .then(|| std::path::Path::new(&prefs.intruder_lists_dir));
    let body: View = match panel {
        Panel::Payloads => {
            let positions = window.tab.positions.position_count();
            attack_panels::payloads_view(
                host,
                &window.tab.payloads,
                positions,
                &window.iterator_editor,
                &window.ui,
                custom_dir,
            )
        }
        Panel::Resources => attack_panels::pool_view(host, pools, &window.tab.pool, &window.ui),
        Panel::Settings => attack_panels::settings_view(host, &window.tab.options, &window.ui),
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

fn window_dialog_card<'a>(id: iced::window::Id, body: View<'a>, edge_to_edge: bool) -> View<'a> {
    let send = move |event| M::AttackRun(id, event);
    let card_style = |theme: &Theme| container::Style {
        background: Some(surface(theme, BG).into()),
        border: iced::Border::default()
            .width(1)
            .color(surface(theme, LINE))
            .rounded(3),
        ..Default::default()
    };
    let card = if edge_to_edge {
        container(body).style(card_style)
    } else {
        container(body).padding(12).style(card_style)
    };
    stack![
        opaque(
            mouse_area(
                container(space().width(Fill).height(Fill)).style(|_| container::Style {
                    background: Some(Color::BLACK.scale_alpha(0.14).into()),
                    ..Default::default()
                }),
            )
            .on_press(send(Event::OverlayClose)),
        ),
        opaque(container(card).center(Fill)),
    ]
    .into()
}

/// Framed titled-border group box matching `AttackFilterDialog.Group`.
fn filter_group<'a>(heading: String, width: f32, content: impl Into<View<'a>>) -> View<'a> {
    column![
        container(label(heading).size(12.5)).padding(iced::Padding::default().left(4.).bottom(2.)),
        container(content)
            .padding([8, 10])
            .width(width)
            .height(126)
            .style(|theme: &Theme| container::Style {
                background: Some(surface(theme, BG).into()),
                border: iced::Border::default()
                    .width(1)
                    .color(surface(theme, LINE))
                    .rounded(2),
                ..Default::default()
            }),
    ]
    .width(width)
    .into()
}

/// The overlays of a results window: its menus, `AttackFilterDialog`, and info `NoticeDialog`.
fn window_overlay_view<'a>(id: iced::window::Id, window: &'a Results) -> Option<View<'a>> {
    let send = move |event| M::AttackRun(id, event);
    let card = |body: View<'a>| -> View<'a> { window_dialog_card(id, body, false) };
    let menu_row = |name: &str, enabled: bool, msg: Event| -> View<'a> {
        if enabled {
            control(
                container(label(name.to_owned()).size(13)).padding([6, 10]),
                send(msg),
                WHITE,
            )
            .width(Fill)
            .padding(0)
            .into()
        } else {
            paper(
                container(
                    label(name.to_owned())
                        .size(13)
                        .color(Color::from_rgb8(145, 145, 145)),
                )
                .padding([6, 10]),
                WHITE,
            )
            .width(Fill)
            .into()
        }
    };
    match window.overlay.clone()? {
        Overlay::Help(heading, body_text) => Some(window_dialog_card(
            id,
            intruder::notice_dialog(
                NoticeKind::Info,
                heading,
                body_text,
                None,
                &[],
                None,
                vec![primary("OK", send(Event::OverlayClose)).into()],
            ),
            true,
        )),
        Overlay::AttackMenu => Some(card(
            column![
                menu_row(
                    if window.paused { "Resume" } else { "Pause" },
                    !window.saved && !window.finished && window.run.is_some(),
                    Event::Pause(!window.paused),
                ),
                menu_row("Repeat", !window.saved, Event::Repeat),
            ]
            .width(160)
            .into(),
        )),
        Overlay::SaveMenu => Some(card(
            column![
                menu_row("Results table", true, Event::SaveCsv),
                menu_row("Server responses", true, Event::SaveResponses),
                menu_row("Attack configuration", !window.saved, Event::SaveConfig),
                menu_row("Project File", true, Event::SaveAttack),
            ]
            .width(200)
            .into(),
        )),
        Overlay::Columns => {
            let mut list = column![].width(210);
            for c in 0..window.column_count() {
                let on = window.shown.get(c).copied().unwrap_or(false);
                list = list.push(
                    control(
                        row![
                            label(if on { "✓ " } else { "   " }),
                            label(window.column_name(c)).size(13),
                        ]
                        .padding([4, 8]),
                        send(Event::Column(c)),
                        WHITE,
                    )
                    .width(Fill)
                    .padding(0),
                );
            }
            list =
                list.push(hline())
                    .push(menu_row("Restore default", true, Event::ColumnsDefault));
            Some(card(list.into()))
        }
        Overlay::RowMenu(number) => {
            let mut list = column![].width(200);
            list = list.push(
                control(
                    container(label("Highlight").size(12)).padding([4, 8]),
                    send(Event::OverlayClose),
                    HEAD,
                )
                .width(Fill)
                .padding(0),
            );
            for (name, color) in HIGHLIGHTS {
                list = list.push(
                    control(
                        container(label(name.to_owned()).size(13).color(Color::BLACK))
                            .padding([4, 8]),
                        send(Event::Highlight(number, Some(color))),
                        highlight_color(color),
                    )
                    .width(Fill)
                    .padding(0),
                );
            }
            list = list.push(
                control(
                    container(label("None").size(13)).padding([4, 8]),
                    send(Event::Highlight(number, None)),
                    WHITE,
                )
                .width(Fill)
                .padding(0),
            );
            let has_resp = window
                .row_by_number(number)
                .and_then(|idx| window.rows.get(idx))
                .is_some_and(|r| r.response.is_some());
            list = list
                .push(hline())
                .push(menu_row("Add comment", true, Event::OpenComment(number)))
                .push(hline())
                .push(menu_row(
                    "Send to Repeater",
                    true,
                    Event::SendToRepeater(number),
                ))
                .push(menu_row(
                    "Send to Intruder",
                    true,
                    Event::SendToIntruder(number),
                ))
                .push(menu_row(
                    "Send request to Comparer",
                    true,
                    Event::SendToComparer(number, false),
                ))
                .push(menu_row(
                    "Send response to Comparer",
                    has_resp,
                    Event::SendToComparer(number, true),
                ));
            Some(card(list.into()))
        }
        Overlay::Filter(capture) => {
            let Some((_, draft)) = &window.filter_edit else {
                return None;
            };
            let regex_err = draft
                .regex
                .then(|| draft.prepare().error().map(ToString::to_string))
                .flatten();
            let verb = if capture { "Capture" } else { "Filter" };
            let mut groups = row![].spacing(10);
            if capture {
                groups = groups.push(filter_group(
                    format!("{verb} by response type"),
                    224.,
                    container(
                        checkbox(draft.discard_unanswered)
                            .label("Discard items without responses")
                            .text_size(12.5)
                            .on_toggle(move |v| {
                                send(Event::FilterField(FilterField::Unanswered(v)))
                            }),
                    )
                    .center_y(Fill),
                ));
            }
            let mut search_col = column![
                field("", &draft.term, move |v| {
                    send(Event::FilterField(FilterField::Term(v)))
                })
                .on_submit(send(Event::FilterField(FilterField::Apply)))
                .width(Fill),
                checkbox(draft.regex)
                    .label("Regex")
                    .text_size(12.5)
                    .on_toggle(move |v| send(Event::FilterField(FilterField::Regex(v)))),
                row![
                    checkbox(draft.case_sensitive)
                        .label("Case sensitive")
                        .text_size(12.5)
                        .on_toggle(move |v| send(Event::FilterField(FilterField::Case(v)))),
                    checkbox(draft.negative)
                        .label("Negative search")
                        .text_size(12.5)
                        .on_toggle(move |v| send(Event::FilterField(FilterField::Negative(v)))),
                ]
                .spacing(12),
            ]
            .spacing(9);
            if let Some(err) = &regex_err {
                search_col = search_col.push(
                    label(format!("Invalid regex: {err}"))
                        .size(11.5)
                        .style(|theme: &Theme| text::Style {
                            color: Some(if theme.extended_palette().is_dark {
                                Color::from_rgb8(255, 135, 138)
                            } else {
                                Color::from_rgb8(185, 28, 28)
                            }),
                        }),
                );
            }
            groups = groups.push(filter_group(
                format!("{verb} by search term"),
                260.,
                search_col,
            ));
            let classes = [
                "2xx  [success]",
                "3xx  [redirection]",
                "4xx  [request error]",
                "5xx  [server error]",
            ];
            let mut status_col = column![].spacing(6);
            for (i, name) in classes.iter().enumerate() {
                status_col = status_col.push(
                    checkbox(draft.status_classes[i])
                        .label(*name)
                        .text_size(12.5)
                        .on_toggle(move |v| send(Event::FilterField(FilterField::Class(i, v)))),
                );
            }
            groups = groups.push(filter_group(
                format!("{verb} by status code"),
                if capture { 164. } else { 154. },
                status_col,
            ));
            groups = groups.push(filter_group(
                format!("{verb} by annotation"),
                204.,
                column![
                    checkbox(draft.notes_only)
                        .label("Show only items with notes")
                        .text_size(12.5)
                        .on_toggle(move |v| send(Event::FilterField(FilterField::Notes(v)))),
                    checkbox(draft.highlighted_only)
                        .label("Show only highlighted items")
                        .text_size(12.5)
                        .on_toggle(move |v| send(Event::FilterField(FilterField::Highlighted(v)))),
                ]
                .spacing(10),
            ));
            let mut body = column![
                row![
                    title(if capture {
                        "Intruder capture filter"
                    } else {
                        "Intruder view filter"
                    }),
                    space().width(Fill),
                    intruder::help_circle_btn(send(Event::FilterField(FilterField::ToggleHelp))),
                    space().width(6),
                    link("×", send(Event::FilterField(FilterField::Cancel))),
                ]
                .align_y(Center),
                hline(),
            ]
            .spacing(10);
            if window.filter_help {
                body = body.push(
                    paper(
                        label(if capture {
                            "While the capture filter is on, it decides which results are kept \
                             in the table. A result it excludes is not kept and cannot be brought back."
                        } else {
                            "The view filter hides rows without throwing them away. Clear it to \
                             see every result again."
                        })
                        .size(12),
                        SELECTED,
                    )
                    .padding([6, 10])
                    .width(Fill),
                );
            }
            body = body.push(groups).push(
                row![
                    btn("Show all", send(Event::FilterField(FilterField::ShowAll))),
                    btn("Hide all", send(Event::FilterField(FilterField::HideAll))),
                    btn(
                        "Revert changes",
                        send(Event::FilterField(FilterField::Revert))
                    ),
                    space().width(Fill),
                    btn("Cancel", send(Event::FilterField(FilterField::Cancel))),
                    primary(
                        if capture { "Save settings" } else { "Apply" },
                        send(Event::FilterField(FilterField::Apply)),
                    )
                    .on_press_maybe(
                        regex_err
                            .is_none()
                            .then_some(send(Event::FilterField(FilterField::Apply))),
                    ),
                ]
                .spacing(8)
                .align_y(Center),
            );
            Some(card(body.into()))
        }
        Overlay::Comment(number) => Some(card(
            column![
                title("Comment"),
                hline(),
                field("Comment", &window.comment_text, move |v| {
                    send(Event::CommentText(v))
                })
                .on_submit(send(Event::SaveComment(number))),
                label("Choose a colour in the row menu to keep the highlight.").size(12),
                row![
                    space().width(Fill),
                    primary("OK", send(Event::SaveComment(number))),
                    btn("Cancel", send(Event::OverlayClose)),
                ]
                .spacing(8),
            ]
            .spacing(8)
            .width(360)
            .into(),
        )),
    }
}

/// The close confirmation `NoticeDialog` (`ResultsWindow:731-749`):
/// 6px blue bar, info circle mark, `"Remember my choice"` checkbox in footer left,
/// and the original button labels with `"Discard"` as primary.
fn close_ask_view(id: iced::window::Id, running: bool, remember: bool) -> View<'static> {
    let send = move |choice: CloseChoice| M::AttackRun(id, Event::CloseAsk(choice));
    let cancel = M::AttackRun(id, Event::OverlayClose);
    let remember_tick: View<'static> = checkbox(remember)
        .label("Remember my choice")
        .text_size(12.5)
        .on_toggle(move |v| M::AttackRun(id, Event::CloseRemember(v)))
        .into();
    let dialog = if running {
        intruder::notice_dialog(
            NoticeKind::Info,
            "Close attack?",
            "This attack is still running. If continued in the background, it remains listed \
             under Intruder > Attack results.",
            None,
            &[],
            Some(remember_tick),
            vec![
                btn("Continue in background", send(CloseChoice::Background)).into(),
                primary("Discard", send(CloseChoice::Delete)).into(),
            ],
        )
    } else {
        intruder::notice_dialog(
            NoticeKind::Info,
            "Save attack?",
            "An attack kept in memory can be opened again from Intruder > Attack results until \
             Kibo is closed.",
            None,
            &[],
            Some(remember_tick),
            vec![
                btn("Save to project file", send(CloseChoice::Save)).into(),
                btn("Keep in memory", send(CloseChoice::Memory)).into(),
                primary("Discard", send(CloseChoice::Delete)).into(),
            ],
        )
    };
    stack![
        opaque(
            mouse_area(
                container(space().width(Fill).height(Fill)).style(|_| container::Style {
                    background: Some(Color::BLACK.scale_alpha(0.18).into()),
                    ..Default::default()
                }),
            )
            .on_press(cancel),
        ),
        opaque(
            container(container(dialog).style(|theme: &Theme| {
                container::Style {
                    background: Some(surface(theme, BG).into()),
                    border: iced::Border::default()
                        .width(1)
                        .color(surface(theme, LINE))
                        .rounded(3),
                    ..Default::default()
                }
            }))
            .center(Fill),
        ),
    ]
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use kibo::core::http_message::HttpMessage;

    fn sample_result(number: i32, payload: &str) -> SavedResult {
        SavedResult {
            number,
            payload: Some(payload.to_owned()),
            service: Some(HttpService::new("example.test", 80, false)),
            request: Some(HttpMessage::new(
                format!("GET /{number} HTTP/1.1\r\nHost: example.test\r\n\r\n").into_bytes(),
            )),
            response: Some(HttpMessage::new(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec(),
            )),
            status: 200,
            length: 2,
            millis: 5,
            sent_at: 0,
            first_byte: 2,
            error: String::new(),
            extra: Vec::new(),
            comment: String::new(),
        }
    }

    #[test]
    fn from_saved_initialises_shown_columns_including_extra_columns() {
        let saved = attack_file::SavedAttack {
            title: "Saved run".into(),
            extra_columns: vec!["error".into(), "token".into()],
            extra_types: vec![ColumnType::Boolean, ColumnType::String],
            results: vec![sample_result(1, "a")],
        };
        let prefs = crate::settings::Preferences::default();
        let w = Results::from_saved(1, "Saved".into(), saved, &prefs);
        assert_eq!(w.column_count(), FIXED + 2);
        assert_eq!(w.shown.len(), FIXED + 2);
        assert!(w.shown[FIXED]);
        assert!(w.shown[FIXED + 1]);
        assert!(!w.shown[3]);
    }

    #[test]
    fn row_menu_highlight_and_comment_target_right_clicked_result_after_new_arrivals() {
        let mut app = App::default();
        let id = iced::window::Id::unique();
        let mut w = Results::live(
            1,
            "1. Test".into(),
            AttackTab::new("1"),
            Arc::new(AttackRun::standby()),
            &app.settings.store.current,
        );
        w.rows.push(sample_result(1, "p1"));
        w.rows.push(sample_result(2, "p2"));
        w.rows.push(sample_result(3, "p3"));
        app.attack_runs.windows.insert(id, w);

        // Right-click result #2.
        let _ = app.attack_event(id, Event::RowMenu(2));
        assert_eq!(
            app.attack_runs.windows[&id].overlay,
            Some(Overlay::RowMenu(2))
        );

        // Another result arrives while the menu is open (shifting display rows down).
        app.attack_runs
            .windows
            .get_mut(&id)
            .unwrap()
            .rows
            .push(sample_result(4, "p4"));

        // Apply Red highlight and comment via the menu targeting result #2.
        let _ = app.attack_event(id, Event::Highlight(2, Some(Highlight::Red)));
        assert_eq!(app.attack_runs.windows[&id].overlay, None);
        assert_eq!(
            app.attack_runs.windows[&id]
                .annotations
                .get(&2)
                .and_then(|a| a.highlight),
            Some(Highlight::Red)
        );
        assert!(app.attack_runs.windows[&id].annotations.get(&3).is_none());

        let _ = app.attack_event(id, Event::OpenComment(2));
        assert_eq!(
            app.attack_runs.windows[&id].overlay,
            Some(Overlay::Comment(2))
        );
        let _ = app.attack_event(id, Event::CommentText("interesting".into()));
        let _ = app.attack_event(id, Event::SaveComment(2));
        assert_eq!(
            app.attack_runs.windows[&id].annotations[&2].comment,
            "interesting"
        );
        // Reopening comment prefills existing text.
        let _ = app.attack_event(id, Event::OpenComment(2));
        assert_eq!(app.attack_runs.windows[&id].comment_text, "interesting");
    }

    #[test]
    fn close_policy_retains_background_and_memory_attacks_and_filters_manage_overlay() {
        let mut app = App::default();
        let id = iced::window::Id::unique();
        let mut w = Results::live(
            1,
            "1. Live".into(),
            AttackTab::new("1"),
            Arc::new(AttackRun::standby()),
            &app.settings.store.current,
        );
        w.rows.push(sample_result(1, "=cmd|calc"));
        app.attack_runs.windows.insert(id, w);

        // Capture & view filters open and close overlay cleanly.
        let _ = app.attack_event(id, Event::ViewFilter);
        assert_eq!(
            app.attack_runs.windows[&id].overlay,
            Some(Overlay::Filter(false))
        );
        let _ = app.attack_event(id, Event::FilterField(FilterField::Apply));
        assert_eq!(app.attack_runs.windows[&id].overlay, None);

        // CSV neutralises formula payload while preserving request number.
        let csv_out = app.attack_runs.windows[&id].format_csv();
        assert!(csv_out.contains("1,'=cmd|calc,200,"));

        // Closing a running attack with Background retains it for reopening.
        app.settings.store.current.intruder_close_running = 0;
        let _ = app.attack_window_close(id);
        assert!(!app.attack_runs.windows.contains_key(&id));
        assert_eq!(app.attack_runs.retained.len(), 1);

        // Cannot hide the last visible column.
        let id2 = iced::window::Id::unique();
        let mut w2 = app.attack_runs.retained.remove(0);
        w2.shown = vec![false; w2.column_count()];
        w2.shown[0] = true;
        app.attack_runs.windows.insert(id2, w2);
        let _ = app.attack_event(id2, Event::Column(0));
        assert!(app.attack_runs.windows[&id2].shown[0]);
    }

    #[test]
    fn close_remember_persists_choice_and_saved_window_closes_without_prompt() {
        let mut app = App::default();
        let id = iced::window::Id::unique();
        let w = Results::live(
            1,
            "1. Live".into(),
            AttackTab::new("1"),
            Arc::new(AttackRun::standby()),
            &app.settings.store.current,
        );
        app.attack_runs.windows.insert(id, w);

        // Default policy asks; ticking Remember my choice and picking Background updates preference.
        let _ = app.attack_window_close(id);
        assert_eq!(app.attack_runs.windows[&id].close_ask, Some(true));
        let _ = app.attack_event(id, Event::CloseRemember(true));
        let _ = app.attack_event(id, Event::CloseAsk(CloseChoice::Background));
        assert_eq!(app.settings.store.current.intruder_close_running, 0);
        assert_eq!(app.attack_runs.retained.len(), 1);

        // Saved attack closes immediately without prompting even when close policy is "ask".
        let saved = attack_file::SavedAttack {
            title: "Saved run".into(),
            extra_columns: Vec::new(),
            extra_types: Vec::new(),
            results: vec![sample_result(1, "x")],
        };
        let sid = iced::window::Id::unique();
        let sw = Results::from_saved(2, "Saved".into(), saved, &app.settings.store.current);
        assert!(sw.saved);
        app.attack_runs.windows.insert(sid, sw);
        let _ = app.attack_window_close(sid);
        assert!(!app.attack_runs.windows.contains_key(&sid));
    }

    #[test]
    fn positions_search_highlights_and_views_render_cleanly() {
        let mut app = App::default();
        let id = iced::window::Id::unique();
        let w = Results::live(
            1,
            "1. Live".into(),
            AttackTab::new("1"),
            Arc::new(AttackRun::standby()),
            &app.settings.store.current,
        );
        // Default request has 5 §...§ payload positions highlighted when query is empty.
        assert_eq!(w.search.marker_ranges.len(), 5);
        assert_eq!(w.search.highlight_count(5), 5);
        app.attack_runs.windows.insert(id, w);

        let _ = app.attack_event(id, Event::EditorSearch("p1".into()));
        assert!(app.attack_runs.windows[&id].search.highlight_count(5) >= 2);
        let _ = app.attack_event(id, Event::EditorStep(true));

        // Rendering Results, Positions, Filter dialog, and Close dialog never panics.
        drop(app.attack_window_view(id));
        let _ = app.attack_event(id, Event::Positions);
        drop(app.attack_window_view(id));
        let _ = app.attack_event(id, Event::CaptureFilter);
        let _ = app.attack_event(id, Event::FilterField(FilterField::ToggleHelp));
        drop(app.attack_window_view(id));
    }

    #[test]
    fn resource_allocator_sandbox_cap_auto_pause_release_and_archive_status() {
        use kibo::core::resource_pool::{PoolOwner, ResourcePool};

        let mut app = App::default();
        let mut pool = ResourcePool::new("SharedPool");
        pool.limit_concurrent = true;
        pool.concurrent = 20;
        app.project.resource_pools = vec![pool.clone()];

        // Dashboard task holds 1 slot on the shared pool.
        assert_eq!(app.resource_allocator.acquire(99, &pool, 1), 1);
        assert_eq!(app.resource_allocator.used_for("SharedPool"), 1);

        // Configure an attack tab requesting 20 threads; sandbox cap limits it to <= max(1, cpu/4).
        let mut tab = AttackTab::new("1");
        tab.pool.use_existing = true;
        tab.pool.existing = "SharedPool".into();
        let wanted = sandbox_wanted_threads(&tab, &app.project.resource_pools);
        assert!(wanted >= 1);
        assert!(usize::try_from(wanted).unwrap() <= kibo::intruder::sandbox::max_worker_threads());

        let id = iced::window::Id::unique();
        let w = Results::live(
            7,
            "7. Live".into(),
            tab,
            Arc::new(AttackRun::standby()),
            &app.settings.store.current,
        );
        let run = Arc::clone(w.run.as_ref().expect("live run"));
        let owner = PoolOwner::Attack(7);
        assert_eq!(
            app.resource_allocator.acquire_owner(owner, &pool, wanted),
            wanted
        );
        assert_eq!(app.resource_allocator.used_for("SharedPool"), 1 + wanted);
        app.attack_runs.windows.insert(id, w);

        // Manual Pause releases attack slots, Resume re-acquires clamped wanted (not raw 20).
        let _ = app.attack_event(id, Event::Pause(true));
        assert!(app.attack_runs.windows[&id].paused);
        assert_eq!(app.resource_allocator.leased_for_owner(owner), None);
        assert_eq!(app.resource_allocator.used_for("SharedPool"), 1);

        let _ = app.attack_event(id, Event::Pause(false));
        assert!(!app.attack_runs.windows[&id].paused);
        assert_eq!(
            app.resource_allocator.leased_for_owner(owner),
            Some(("SharedPool", wanted))
        );
        assert_eq!(app.resource_allocator.used_for("SharedPool"), 1 + wanted);

        // Engine auto_pause signal in SharedSink pauses the window and releases pool lease on pump.
        run.sink.auto_paused_at.lock().unwrap().replace(3);
        let _ = app.pump_attacks();
        assert!(app.attack_runs.windows[&id].paused);
        assert_eq!(app.attack_runs.windows[&id].status, "Paused at request 3");
        assert_eq!(app.resource_allocator.leased_for_owner(owner), None);
        assert_eq!(app.resource_allocator.used_for("SharedPool"), 1);

        // Archive (.otattack) window has an explicit archive status distinct from live runs.
        let saved = attack_file::SavedAttack {
            title: "Archived".into(),
            extra_columns: Vec::new(),
            extra_types: Vec::new(),
            results: vec![sample_result(1, "old")],
        };
        let sw = Results::from_saved(8, "8. Saved".into(), saved, &app.settings.store.current);
        assert!(sw.saved);
        assert_eq!(sw.status, "Archive (.otattack)");
    }

    #[test]
    fn sort_filter_selection_prune_comparer_regex_validation_and_safe_csv() {
        let mut app = App::default();
        let id = iced::window::Id::unique();
        let mut w = Results::live(
            1,
            "1. Results Test".into(),
            AttackTab::new("1"),
            Arc::new(AttackRun::standby()),
            &app.settings.store.current,
        );
        w.extra_names = vec!["Match".into()];
        w.extra_types = vec![ColumnType::Boolean];
        w.reset_columns();

        let mut r1 = sample_result(1, "alpha");
        r1.length = 12;
        r1.extra = vec![attack_file::Cell::Flag(false)];
        let mut r2 = sample_result(2, "beta");
        r2.request = Some(HttpMessage::new(b"GET /?p=beta HTTP/1.1\r\n\r\n".to_vec()));
        r2.response = Some(HttpMessage::new(
            b"HTTP/1.1 200 OK\r\n\r\nbeta-body".to_vec(),
        ));
        r2.length = 900;
        r2.status = 403;
        r2.extra = vec![attack_file::Cell::Flag(true)];
        let mut r3 = sample_result(3, "gamma");
        r3.length = 45;
        r3.extra = vec![attack_file::Cell::Flag(false)];
        w.rows = vec![r1, r2, r3];
        app.attack_runs.windows.insert(id, w);

        // Sort by Length descending -> order becomes [row 1 (num=2, len=900), row 2 (num=3, len=45), row 0 (num=1, len=12)].
        let _ = app.attack_event(id, Event::SortColumn(8));
        assert_eq!(app.attack_runs.windows[&id].display_order(), vec![1, 2, 0]);

        // Select visual row (number=2, index 1) and add formula/comma/Unicode comment + Comparer items.
        let _ = app.attack_event(id, Event::RowMenu(2));
        assert_eq!(
            app.attack_runs.windows[&id]
                .selected_result()
                .map(|r| r.number),
            Some(2)
        );
        let _ = app.attack_event(id, Event::CommentText("=1+1, ü\nline2".into()));
        let _ = app.attack_event(id, Event::SaveComment(2));
        assert_eq!(
            app.attack_runs.windows[&id].annotations[&2].comment,
            "=1+1, ü\nline2"
        );

        // Context menu actions (Send to Comparer request & response) point to transaction #2 after sort.
        let _ = app.attack_event(id, Event::SendToComparer(2, false));
        let _ = app.attack_event(id, Event::SendToComparer(2, true));
        assert_eq!(app.project.comparer_items.len(), 2);
        assert!(String::from_utf8_lossy(&app.project.comparer_items[0].data).contains("p=beta"));
        assert!(String::from_utf8_lossy(&app.project.comparer_items[1].data).contains("beta-body"));

        // Invalid regex in View filter is blocked explicitly without panicking or hiding rows.
        let _ = app.attack_event(id, Event::ViewFilter);
        let _ = app.attack_event(id, Event::FilterField(FilterField::Regex(true)));
        let _ = app.attack_event(
            id,
            Event::FilterField(FilterField::Term("[unclosed".into())),
        );
        let _ = app.attack_event(id, Event::FilterField(FilterField::Apply));
        assert!(app.attack_runs.windows[&id].overlay == Some(Overlay::Filter(false)));

        // Valid filter matching only "alpha" (number=1) prunes old selection (#2) and clears detail panes.
        let _ = app.attack_event(id, Event::FilterField(FilterField::Regex(false)));
        let _ = app.attack_event(id, Event::FilterField(FilterField::Term("alpha".into())));
        let _ = app.attack_event(id, Event::FilterField(FilterField::Apply));
        assert_eq!(app.attack_runs.windows[&id].overlay, None);
        assert_eq!(app.attack_runs.windows[&id].selected, None);
        assert_eq!(app.attack_runs.windows[&id].display_order(), vec![0]);
        assert!(app.attack_runs.windows[&id].request_pane.is_empty());
        assert!(app.attack_runs.windows[&id].response_pane.is_empty());

        // CSV export contains formula-neutralised comment, exact row IDs, and re-parses cleanly.
        let csv_out = app.attack_runs.windows[&id].format_csv();
        assert!(csv_out.contains("'=1+1"));
        let parsed = kibo::intruder::Results::parse(csv_out.as_bytes()).expect("parse CSV");
        assert_eq!(parsed.rows.len(), 3);
        assert_eq!(parsed.rows[1].number, 2);
        assert_eq!(parsed.rows[1].status, Some(403));
        assert_eq!(parsed.rows[1].length, Some(900));
    }
}
