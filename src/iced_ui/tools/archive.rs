//! Local review of metrics from a legacy results-table CSV.
//! The CSV row index is the identity. Request numbers can repeat.
use crate::{FileAction, Message as M, Popup, View, traffic::highlight, widgets::*};
use iced::{
    Center, Fill, Length, Task,
    keyboard::{self, Key, key::Named},
    widget::*,
};
use kibo::{
    core::Highlight,
    intruder::{Results, Row as Metric},
};
use regex::RegexBuilder;
use std::{
    cmp::Ordering,
    collections::{BTreeSet, HashMap},
    sync::Arc,
};

#[cfg(test)]
mod tests;
mod view;

const PAGE: usize = 100;
const BODY: &str = "results-body";
const HEADERS: [(&str, u16); 9] = [
    ("Request", 9),
    ("Status code", 11),
    ("Time of day", 19),
    ("Response received", 17),
    ("Response completed", 18),
    ("Error", 7),
    ("Timeout", 9),
    ("Length", 9),
    ("Comment", 20),
];
const DEFAULT_COLUMNS: [bool; 9] = [true, true, false, true, false, true, true, true, true];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dialog {
    Filter,
    Columns,
    Note,
    Clear,
    RowMenu,
    CopyLimit,
}

#[derive(Clone, Debug)]
pub enum Event {
    Open(Dialog),
    Apply,
    Revert,
    ShowAll,
    HideAll,
    Search(String),
    Regex(bool),
    Case(bool),
    Negative(bool),
    Class(usize, bool),
    WithStatus(bool),
    Notes(bool),
    Marked(bool),
    Status(String),
    Failed(bool),
    Reset,
    Column(usize, bool),
    Defaults,
    Sort(usize),
    Page(usize),
    Select(usize),
    RowMenu(usize),
    SelectAll,
    Move(bool),
    Boundary(bool),
    Comment(String),
    Mark(Option<Highlight>),
    Copy,
}

fn send(event: Event) -> M {
    M::Archive(event)
}

#[derive(Default)]
struct Annotation {
    time: String,
    instant: Option<chrono::NaiveDateTime>,
    text: Arc<str>,
    mark: Option<Highlight>,
}

#[derive(Clone, PartialEq, Eq)]
struct Filter {
    term: String,
    regex: bool,
    case: bool,
    negative: bool,
    classes: [bool; 5],
    with_status: bool,
    notes: bool,
    marked: bool,
}
impl Default for Filter {
    fn default() -> Self {
        Self {
            term: String::new(),
            regex: false,
            case: false,
            negative: false,
            classes: [true; 5],
            with_status: false,
            notes: false,
            marked: false,
        }
    }
}
impl Filter {
    fn pattern(&self) -> Result<Option<regex::Regex>, regex::Error> {
        if self.term.is_empty() {
            return Ok(None);
        }
        let pattern = if self.regex {
            self.term.clone()
        } else {
            regex::escape(&self.term)
        };
        RegexBuilder::new(&pattern)
            .case_insensitive(!self.case)
            .size_limit(1024 * 1024)
            .build()
            .map(Some)
    }
}

pub(crate) struct Archive {
    data: Results,
    order: Vec<usize>,
    page: usize,
    selected: Option<usize>,
    anchor: Option<usize>,
    selection: BTreeSet<usize>,
    sort: Option<(usize, bool)>,
    columns: [bool; 9],
    status: String,
    pub(crate) failed: bool,
    filter: Filter,
    draft: Filter,
    annotations: HashMap<usize, Annotation>,
    note: String,
}

impl Default for Archive {
    fn default() -> Self {
        Self {
            data: Results::default(),
            order: vec![],
            page: 0,
            selected: None,
            anchor: None,
            selection: BTreeSet::new(),
            sort: None,
            columns: DEFAULT_COLUMNS,
            status: String::new(),
            failed: false,
            filter: Filter::default(),
            draft: Filter::default(),
            annotations: HashMap::new(),
            note: String::new(),
        }
    }
}

fn compare(a: &Metric, b: &Metric, col: usize) -> Ordering {
    match col {
        0 => a.number.cmp(&b.number),
        1 => a.status.cmp(&b.status),
        3 => a.first_byte_ms.cmp(&b.first_byte_ms),
        4 => a.completed_ms.cmp(&b.completed_ms),
        5 => a.error.cmp(&b.error),
        6 => a.timed_out.cmp(&b.timed_out),
        _ => a.length.cmp(&b.length),
    }
}
fn comment(notes: &HashMap<usize, Annotation>, i: usize) -> &str {
    notes.get(&i).map_or("", |v| v.text.as_ref())
}

impl Archive {
    pub(crate) fn len(&self) -> usize {
        self.data.rows.len()
    }

    pub(crate) fn load(&mut self, data: Results) {
        *self = Self {
            data,
            columns: self.columns,
            failed: self.failed,
            ..Self::default()
        };
        self.refresh();
    }

    pub(crate) fn open_csv(&mut self, path: &std::path::Path) -> kibo::Result<()> {
        let (data, details) = Results::load_review(path)?;
        self.load(data);
        for (i, d) in details.into_iter().enumerate() {
            if d.time_of_day.is_empty() && d.comment.is_empty() {
                continue;
            }
            let time = kibo::core::log_entry::display_time(&d.time_of_day);
            let instant = chrono::NaiveDateTime::parse_from_str(&time, "%H:%M:%S %d %b %Y").ok();
            self.annotations.insert(
                i,
                Annotation {
                    time,
                    instant,
                    text: d.comment.into(),
                    mark: None,
                },
            );
        }
        Ok(())
    }

    fn time(&self, i: usize) -> &str {
        self.annotations.get(&i).map_or("", |a| a.time.as_str())
    }

    pub(crate) fn export_csv(&self, path: &std::path::Path) -> kibo::Result<()> {
        if self.len() == 0 {
            return Err("Open a results CSV before exporting.".into());
        }
        self.data
            .export_review(path, |i| (self.time(i), comment(&self.annotations, i)))
    }

    fn values(&self, i: usize) -> [String; 9] {
        let r = &self.data.rows[i];
        let number = |v: Option<u64>| v.map_or_else(String::new, |n| n.to_string());
        let flag = |yes| if yes { "✓".to_owned() } else { String::new() };
        [
            r.number.to_string(),
            number(r.status.map(u64::from)),
            self.time(i).to_owned(),
            number(r.first_byte_ms),
            number(r.completed_ms),
            flag(r.error),
            flag(r.timed_out),
            number(r.length),
            comment(&self.annotations, i).to_owned(),
        ]
    }

    fn copied(&self, i: usize) -> String {
        let mut cells = self.values(i);
        let row = &self.data.rows[i];
        cells[5] = row.error.to_string();
        cells[6] = row.timed_out.to_string();
        cells
            .into_iter()
            .zip(self.columns)
            .filter_map(|(v, shown)| shown.then_some(v))
            .collect::<Vec<_>>()
            .join("\t")
    }

    fn select(&mut self, id: usize, modifiers: keyboard::Modifiers) {
        self.selected = crate::traffic::select_rows(
            &self.order,
            id,
            modifiers,
            &mut self.anchor,
            &mut self.selection,
        );
    }

    fn selected_text(&self) -> Option<String> {
        // A single shared comment can be repeated on many thousands of rows.
        let mut text = String::new();
        for &id in self.order.iter().filter(|id| self.selection.contains(id)) {
            if !text.is_empty() {
                text.push('\n');
            }
            let row = self.copied(id);
            if text.len() + row.len() > 16 * 1024 * 1024 {
                return None;
            }
            text.push_str(&row);
        }
        Some(text)
    }

    fn refresh(&mut self) {
        let Ok(term) = self.filter.pattern() else {
            return;
        };
        let status = self.status.trim().parse::<u16>().ok();
        let f = &self.filter;
        self.order = (0..self.len())
            .filter(|&i| {
                let r = &self.data.rows[i];
                if self.failed && !(r.error || r.timed_out) {
                    return false;
                }
                if !self.status.trim().is_empty() && (status.is_none() || r.status != status) {
                    return false;
                }
                let class = match r.status.map(|s| s / 100) {
                    Some(n @ 2..=5) => usize::from(n - 2),
                    _ => 4,
                };
                if !f.classes[class]
                    || f.with_status && r.status.is_none()
                    || f.notes && comment(&self.annotations, i).trim().is_empty()
                    || f.marked && self.annotations.get(&i).and_then(|a| a.mark).is_none()
                {
                    return false;
                }
                term.as_ref()
                    .is_none_or(|re| re.is_match(&self.copied(i)) != f.negative)
            })
            .collect();
        if let Some((col, down)) = self.sort {
            let rows = &self.data.rows;
            let notes = &self.annotations;
            self.order.sort_by(|&a, &b| {
                let order = if col == 2 {
                    let key = |i| notes.get(&i).map(|v| (v.instant, v.time.as_str()));
                    key(a).cmp(&key(b))
                } else if col == 8 {
                    comment(notes, a).cmp(comment(notes, b))
                } else {
                    compare(&rows[a], &rows[b], col)
                };
                if down { order.reverse() } else { order }
            });
        }
        // Never act on hidden rows after narrowing a filter.
        if !self.selection.is_empty() {
            self.selection = self
                .order
                .iter()
                .copied()
                .filter(|i| self.selection.contains(i))
                .collect();
        }
        if self.anchor.is_some_and(|i| !self.order.contains(&i)) {
            self.anchor = None;
        }
        if self.selected.is_some_and(|i| !self.selection.contains(&i)) {
            self.selected = self
                .order
                .iter()
                .copied()
                .find(|i| self.selection.contains(i));
        }
        self.page = self.position().unwrap_or(0) / PAGE;
    }

    fn position(&self) -> Option<usize> {
        let id = self.selected?;
        self.order.iter().position(|&i| i == id)
    }

    fn displayed(&self) -> &[usize] {
        let start = self.page * PAGE;
        &self.order[start..(start + PAGE).min(self.order.len())]
    }

    pub(crate) fn key(&self, event: &keyboard::Event) -> Option<M> {
        let keyboard::Event::KeyPressed { key, modifiers, .. } = event else {
            return None;
        };
        if modifiers.alt() || (modifiers.shift() && modifiers.command()) {
            return None;
        }
        if modifiers.command() {
            return match key.as_ref() {
                Key::Character("a" | "A") if !self.order.is_empty() => Some(send(Event::SelectAll)),
                Key::Character("c" | "C") if self.selected.is_some() => Some(send(Event::Copy)),
                _ => None,
            };
        }
        Some(send(match key {
            Key::Named(Named::ArrowUp) => Event::Move(false),
            Key::Named(Named::ArrowDown) => Event::Move(true),
            Key::Named(Named::PageUp) => Event::Page(self.page.saturating_sub(1)),
            Key::Named(Named::PageDown) => Event::Page(self.page + 1),
            Key::Named(Named::Home) => Event::Boundary(false),
            Key::Named(Named::End) => Event::Boundary(true),
            Key::Named(Named::Enter) if self.selected.is_some() => Event::Open(Dialog::Note),
            _ => return None,
        }))
    }

    pub(crate) fn update(
        &mut self,
        event: Event,
        popup: &mut Option<Popup>,
        modifiers: keyboard::Modifiers,
    ) -> Task<M> {
        use Event::*;
        let columns_changed = matches!(event, Defaults | Column(..));
        let refresh = columns_changed
            || matches!(
                event,
                Apply | Status(_) | Failed(_) | Reset | Mark(_) | Sort(_)
            );
        match event {
            Open(dialog) => {
                let id = match dialog {
                    Dialog::Note => {
                        let Some(i) = self.selected else {
                            return Task::none();
                        };
                        self.note = comment(&self.annotations, i).to_owned();
                        Some("metric-comment")
                    }
                    Dialog::Filter => {
                        self.draft = self.filter.clone();
                        Some("metric-search")
                    }
                    _ => None,
                };
                *popup = Some(Popup::Archive(dialog));
                if let Some(id) = id {
                    return operation::focus(id).chain(operation::select_all(id));
                }
            }
            Apply => {
                match *popup {
                    Some(Popup::Archive(Dialog::Filter)) => {
                        if self.draft.pattern().is_err() {
                            return Task::none();
                        }
                        self.filter = self.draft.clone();
                    }
                    Some(Popup::Archive(Dialog::Clear)) => self.load(Results::default()),
                    Some(Popup::Archive(Dialog::Note)) => {
                        let text: Arc<str> = self.note.trim().into();
                        for &i in &self.selection {
                            self.annotations.entry(i).or_default().text = Arc::clone(&text);
                        }
                    }
                    _ => return Task::none(),
                }
                *popup = None;
            }
            ShowAll => self.draft = Filter::default(),
            HideAll => self.draft.classes.fill(false),
            Revert => self.draft = self.filter.clone(),
            Search(value) => self.draft.term = value,
            Regex(v) => self.draft.regex = v,
            Case(v) => self.draft.case = v,
            Negative(v) => self.draft.negative = v,
            Class(i, v) => self.draft.classes[i] = v,
            WithStatus(v) => self.draft.with_status = v,
            Notes(v) => self.draft.notes = v,
            Marked(v) => self.draft.marked = v,
            Comment(text) => self.note = text,
            Status(text) => self.status = text,
            Failed(yes) => self.failed = yes,
            Reset => {
                self.status.clear();
                self.failed = false;
                self.filter = Filter::default();
            }
            Mark(color) => {
                for &i in &self.selection {
                    self.annotations.entry(i).or_default().mark = color;
                }
                if *popup == Some(Popup::Archive(Dialog::RowMenu)) {
                    *popup = None;
                }
            }
            Defaults => self.columns = DEFAULT_COLUMNS,
            Column(i, show) => {
                if show || self.columns.iter().filter(|&&b| b).count() > 1 {
                    self.columns[i] = show;
                }
            }
            Sort(i) => self.sort = Some((i, self.sort == Some((i, false)))),
            Select(id) => {
                if self.displayed().contains(&id) {
                    self.select(id, modifiers)
                }
                return Task::none();
            }
            RowMenu(id) => {
                if !self.displayed().contains(&id) {
                    return Task::none();
                }
                if !self.selection.contains(&id) {
                    self.select(id, keyboard::Modifiers::empty());
                }
                *popup = Some(Popup::Archive(Dialog::RowMenu));
            }
            SelectAll => {
                self.selection = self.order.iter().copied().collect();
                self.selected = self.selected.or_else(|| self.displayed().first().copied());
                self.anchor = self.selected;
            }
            Page(n) => {
                if n > self.order.len().saturating_sub(1) / PAGE || n == self.page {
                    return Task::none();
                }
                self.page = n;
                if let Some(&id) = self.displayed().first() {
                    self.select(id, modifiers);
                }
                return operation::snap_to(BODY, operation::RelativeOffset::START);
            }
            Boundary(end) => {
                let i = if end {
                    self.order.len().saturating_sub(1)
                } else {
                    0
                };
                self.page = i / PAGE;
                if let Some(&id) = self.order.get(i) {
                    self.select(id, modifiers);
                }
                return self.reveal();
            }
            Move(forward) => {
                let index = self.position().map_or(self.page * PAGE, |i| {
                    i.saturating_add_signed(if forward { 1 } else { -1 })
                        .min(self.order.len().saturating_sub(1))
                });
                self.page = index / PAGE;
                if let Some(&id) = self.order.get(index) {
                    self.select(id, modifiers);
                }
                return self.reveal();
            }
            Copy => {
                if !self.selection.is_empty() {
                    if let Some(text) = self.selected_text() {
                        *popup = None;
                        return iced::clipboard::write(text);
                    }
                    *popup = Some(Popup::Archive(Dialog::CopyLimit));
                }
            }
        }
        if refresh {
            if columns_changed && self.sort.is_some_and(|(i, _)| !self.columns[i]) {
                self.sort = None;
            }
            self.refresh();
            return self.reveal();
        }
        Task::none()
    }

    fn reveal(&self) -> Task<M> {
        let row = self.position().unwrap_or(0) % PAGE;
        operation::scroll_to(
            BODY,
            operation::AbsoluteOffset {
                x: 0.,
                y: row.saturating_sub(3) as f32 * 22.,
            },
        )
    }
}
