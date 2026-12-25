//! WebSocket history for local listeners and imported HAR data. Index pairs always address original frames.
use super::{App, Event as E, M, Popup, View, logger, split};
use kibo::{
    Project,
    websocket::{Direction, FrameFilter, FrameIndex, FrameReview},
};
use regex::Regex;
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::rc::Rc;

mod detached;
#[cfg(test)]
mod tests;
mod view;
pub(crate) use detached::FrameWindow;
pub(super) use view::{format_time, opcode};

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Dialog {
    Filter,
    Help,
    Columns,
    Note(FrameIndex),
    Remove { all: bool },
}
impl Dialog {
    pub fn title(self) -> &'static str {
        match self {
            Self::Filter => "WebSockets history filter",
            Self::Help => "About WebSockets history",
            Self::Columns => "Table layout",
            Self::Note(_) => "Message annotation",
            Self::Remove { all: true } => "Clear WebSockets history",
            Self::Remove { all: false } => "Delete WebSocket messages",
        }
    }
}

pub use kibo::core::history_filter::WebSocketHistory as Filter;

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub enum Field {
    #[default]
    Number,
    Url,
    Direction,
    Edited,
    Length,
    Notes,
    Tls,
    Time,
    Listener,
    Id,
}
use Field as F;
const COLUMNS: [(&str, F, u16); 10] = [
    ("#", F::Number, 82),
    ("URL", F::Url, 450),
    ("Direction", F::Direction, 224),
    ("Edited", F::Edited, 120),
    ("Length", F::Length, 150),
    ("Notes", F::Notes, 224),
    ("TLS", F::Tls, 90),
    ("Time", F::Time, 180),
    ("Listener port", F::Listener, 180),
    ("WebSocket ID", F::Id, 210),
];

struct RowCache {
    entries_len: usize,
    total_frames: usize,
    reviews_len: usize,
    quick: String,
    exchange: Option<usize>,
    scoped: bool,
    off: bool,
    applied: Filter,
    order: Field,
    descending: bool,
    scope: kibo::core::scope::Scope,
    rows: Rc<Vec<(usize, FrameIndex)>>,
}

#[derive(Default)]
pub(super) struct State {
    details: bool,
    hidden: Vec<Field>,
    widths: Vec<(Field, f32)>,
    order: Field,
    descending: bool,
    off: bool,
    applied: Filter,
    opened: Filter,
    draft: Filter,
    pattern: Option<Regex>,
    error: Option<&'static str>,
    note: FrameReview,
    note_changed: bool,
    color_changed: bool,
    marked: BTreeSet<FrameIndex>,
    anchor: Option<FrameIndex>,
    targets: BTreeSet<FrameIndex>,
    cache: RefCell<Option<RowCache>>,
}

#[derive(Debug, Clone)]
pub enum Action {
    Open(Dialog),
    Enabled(bool),
    Draft(Filter),
    Revert,
    Apply(bool),
    Reset,
    Sort(Field),
    Show(Field, bool),
    ResizeColumn(Field, Option<f32>),
    Restore,
    Details,
    Note(String),
    Highlight(Option<kibo::core::Highlight>),
    Save(FrameIndex),
    Delete,
    Mark(Option<kibo::core::Highlight>),
}
use Action as A;
pub(crate) fn frame_note(key: FrameIndex) -> M {
    send(A::Open(Dialog::Note(key)))
}

fn send(a: A) -> M {
    M::Traffic(E::Frames(a))
}

impl State {
    pub(super) fn invalidate_cache(&self) {
        self.cache.borrow_mut().take();
    }

    pub(super) fn clear_selection(&mut self) {
        self.marked.clear();
        self.anchor = None;
    }

    fn summary(&self, count: usize, scoped: bool, exchange: bool, searching: bool) -> String {
        let mut parts = Vec::new();
        let f = &self.applied;
        if scoped || (!self.off && f.scope) {
            parts.push("In scope".to_owned());
        }
        if searching {
            parts.push("Quick search".into());
        }
        if exchange {
            parts.push("Selected exchange".into());
        }
        if !self.off {
            if f.hide_out {
                parts.push("Hiding outgoing".into());
            }
            if f.hide_in {
                parts.push("Hiding incoming".into());
            }
            if f.notes {
                parts.push("With notes".into());
            }
            if f.highlighted {
                parts.push("Highlighted".into());
            }
            if !f.listener_port.trim().is_empty() {
                parts.push(format!("Listener {}", f.listener_port.trim()));
            }
            if !f.port.trim().is_empty() {
                parts.push(format!("Destination {}", f.port.trim()));
            }
            if let Some(code) = f.opcode {
                parts.push(view::opcode(code));
            }
            if !f.term.is_empty() {
                parts.push(format!(
                    "{} “{}”",
                    if f.negative { "Excluding" } else { "Matching" },
                    f.term
                ));
            }
        }
        if parts.is_empty() {
            parts.push("Showing all items".into());
        }
        format!("{count} messages · {}", parts.join(" · "))
    }

    fn columns(&self) -> impl Iterator<Item = (&'static str, F, u16)> + '_ {
        COLUMNS
            .into_iter()
            .filter(|(_, f, _)| !self.hidden.contains(f))
    }

    pub(super) fn set_width(&mut self, field: Field, width: Option<f32>) {
        match width {
            Some(w) if w.is_finite() => {
                let clamped = w.clamp(super::table::MIN_COL_WIDTH, super::table::MAX_COL_WIDTH);
                if let Some((_, existing)) = self.widths.iter_mut().find(|(f, _)| *f == field) {
                    *existing = clamped;
                } else {
                    self.widths.push((field, clamped));
                }
            }
            _ => self.widths.retain(|(f, _)| *f != field),
        }
    }

    pub(super) fn column_widths(&self, available: f32) -> Vec<(&'static str, F, u16, f32)> {
        let visible: Vec<_> = self.columns().collect();
        let gaps = visible.len() as f32 * split::COL_GAP;
        let base_total: f32 = visible.iter().map(|(_, _, w)| f32::from(*w) * 0.62).sum();
        let default_total = (base_total + gaps).max(available) - gaps;
        let weight_sum = visible
            .iter()
            .map(|(_, _, w)| f32::from(*w))
            .sum::<f32>()
            .max(1.);
        visible
            .into_iter()
            .map(|(name, field, weight)| {
                let default_px = (default_total.max(0.) * f32::from(weight) / weight_sum)
                    .max(super::table::MIN_COL_WIDTH);
                let px = self
                    .widths
                    .iter()
                    .find_map(|&(f, w)| (f == field).then_some(w))
                    .unwrap_or(default_px);
                (name, field, weight, px)
            })
            .collect()
    }

    pub(super) fn total_width(&self, available: f32) -> f32 {
        self.column_widths(available)
            .iter()
            .map(|(_, _, _, px)| *px + split::COL_GAP)
            .sum()
    }

    pub(super) fn rows_cached(
        &self,
        p: &Project,
        quick: &str,
        exchange: Option<usize>,
        scoped: bool,
    ) -> Rc<Vec<(usize, FrameIndex)>> {
        let entries_len = p.entries.len();
        let total_frames: usize = p.entries.iter().map(|e| e.frames.len()).sum();
        let reviews_len: usize = p.frame_reviews.values().map(|m| m.len()).sum();
        if let Some(cached) = self.cache.borrow().as_ref()
            && cached.entries_len == entries_len
            && cached.total_frames == total_frames
            && cached.reviews_len == reviews_len
            && cached.quick == quick
            && cached.exchange == exchange
            && cached.scoped == scoped
            && cached.off == self.off
            && cached.applied == self.applied
            && cached.order == self.order
            && cached.descending == self.descending
            && cached.scope.rules() == p.scope.rules()
        {
            return Rc::clone(&cached.rows);
        }
        let default = Filter::default();
        let (filter, pattern) = if self.off {
            (&default, None)
        } else {
            (&self.applied, self.pattern.as_ref())
        };
        let mut rows = p.websocket_history_rows(quick, exchange, scoped, filter, pattern);
        if self.order != F::Number {
            rows.sort_by(|&(_, a @ (i, j)), &(_, b @ (k, l))| {
                let (x, y) = (&p.entries[i], &p.entries[k]);
                let (u, v) = (&x.frames[j], &y.frames[l]);
                match self.order {
                    F::Url => x.url.as_str().cmp(y.url.as_str()),
                    F::Direction => direction(&u.direction).cmp(direction(&v.direction)),
                    F::Length => u.payload_len().cmp(&v.payload_len()),
                    F::Notes => notes(p, a).cmp(notes(p, b)),
                    F::Tls => tls(x).cmp(&tls(y)),
                    F::Time => u
                        .time
                        .partial_cmp(&v.time)
                        .unwrap_or(std::cmp::Ordering::Equal),
                    F::Edited => u.edited.cmp(&v.edited),
                    F::Id => connection_id(u, i).cmp(&connection_id(v, k)),
                    F::Listener => listener_port(x, u).cmp(&listener_port(y, v)),
                    _ => std::cmp::Ordering::Equal,
                }
            });
        }
        if self.descending {
            rows.reverse();
        }
        let rows = Rc::new(rows);
        *self.cache.borrow_mut() = Some(RowCache {
            entries_len,
            total_frames,
            reviews_len,
            quick: quick.to_owned(),
            exchange,
            scoped,
            off: self.off,
            applied: self.applied.clone(),
            order: self.order,
            descending: self.descending,
            scope: p.scope.clone(),
            rows: Rc::clone(&rows),
        });
        rows
    }

    #[cfg(test)]
    fn rows(
        &self,
        p: &Project,
        quick: &str,
        exchange: Option<usize>,
        scoped: bool,
    ) -> Vec<(usize, FrameIndex)> {
        self.rows_cached(p, quick, exchange, scoped)
            .as_ref()
            .clone()
    }
}
fn listener_port(entry: &kibo::Entry, frame: &kibo::WebSocketFrame) -> Option<u16> {
    frame.history_port(entry)
}
fn connection_id(frame: &kibo::WebSocketFrame, index: usize) -> u64 {
    frame.connection_id.unwrap_or(index as u64 + 1)
}
pub(super) fn direction(value: &str) -> &str {
    match Direction::from_capture(value) {
        Direction::Outgoing => "To server",
        Direction::Incoming => "To client",
        Direction::Other => value,
    }
}
fn tls(e: &kibo::Entry) -> bool {
    matches!(e.url.scheme(), "wss" | "https")
}
fn notes(p: &Project, key: FrameIndex) -> &str {
    p.frame_review(key).map_or("", |n| n.notes.as_str())
}
impl App {
    fn frame_keys(&self) -> Vec<FrameIndex> {
        let t = &self.traffic;
        let rows = t.frames.rows_cached(
            &self.project,
            &self.search,
            t.frame_exchange,
            t.scope_only,
        );
        rows.iter().map(|&(_, key)| key).collect()
    }

    pub(super) fn sync_frame_view(&mut self) -> iced::Task<M> {
        use iced::widget::operation;
        let Some(key) = self.visible_frame(&self.frame_keys()) else {
            self.panes[0].sync(None, "", self.width / self.zoom);
            return iced::Task::none();
        };
        let frame = &self.project.entries[key.0].frames[key.1];
        if !frame.has_payload() {
            self.panes[0].sync(None, "", self.width / self.zoom);
            return iced::Task::none();
        }
        let raw = &frame.data;
        let width = (self.width / self.zoom
            - if self.traffic.frames.details {
                274.
            } else {
                0.
            })
        .max(200.);
        if self.panes[0].sync_socket(key, raw, frame.encoding, width) {
            return operation::snap_to(
                self.panes[0].body_id(false),
                operation::RelativeOffset::START,
            );
        }
        iced::Task::none()
    }

    pub(crate) fn selected_frames(&self) -> Vec<FrameIndex> {
        let keys = self.frame_keys();
        let Some(current) = self.visible_frame(&keys) else {
            return Vec::new();
        };
        let marked = &self.traffic.frames.marked;
        if !marked.contains(&current) {
            return vec![current];
        }
        keys.into_iter()
            .filter(|key| marked.contains(key))
            .collect()
    }

    pub(crate) fn frame_urls(&self) -> String {
        self.selected_frames()
            .into_iter()
            .map(|(i, _)| self.project.entries[i].url.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub(super) fn select_frame(&mut self, key: FrameIndex, menu: bool) {
        let keys = self.frame_keys();
        if !keys.contains(&key) {
            return;
        }
        let t = &mut self.traffic;
        let s = &mut t.frames;
        if menu && s.marked.contains(&key) {
            t.frame = Some(key);
        } else {
            let modifiers = if menu {
                iced::keyboard::Modifiers::empty()
            } else {
                self.dock.modifiers
            };
            t.frame = super::select_rows(&keys, key, modifiers, &mut s.anchor, &mut s.marked);
        }
        self.popup = menu.then_some(Popup::Editor(crate::edit_menu::Menu::Frame(key)));
    }

    pub(crate) fn restore_frame_filter(&mut self) {
        let state = &mut self.traffic.frames;
        let saved = &self.project.websocket_history;
        match saved.compile() {
            Ok(pattern) => {
                state.pattern = pattern;
                state.applied.clone_from(saved);
                state.off = self.project.websocket_filter_off;
            }
            Err(error) => {
                self.status = format!("WebSocket history filter was reset. {error}");
                self.project.websocket_history = Filter::default();
                self.project.websocket_filter_off = false;
            }
        }
    }

    pub(crate) fn set_frame_direction(&mut self, outgoing: Option<bool>, on: bool) {
        let state = &mut self.traffic.frames;
        let change = |f: &mut Filter| match outgoing {
            Some(true) => f.hide_out = !on,
            Some(false) => f.hide_in = !on,
            None => f.scope = on,
        };
        change(&mut state.applied);
        change(&mut state.draft);
        change(&mut state.opened);
        self.frame_action(A::Enabled(true));
    }

    pub(super) fn frame_action(&mut self, action: Action) {
        self.update_frame_history(action, None);
    }

    fn update_frame_history(&mut self, action: Action, mut detached: Option<&mut FrameWindow>) {
        // Removing a frame compacts its exchange. Invalidate pending dialogs
        // in every view before the old indices can name different messages.
        if matches!(action, A::Delete) {
            let (popup, state) = match &mut detached {
                Some(w) => (w.popup, &mut w.state),
                None => (self.popup, &mut self.traffic.frames),
            };
            if !matches!(popup, Some(Popup::Frames(Dialog::Remove { .. }))) {
                return;
            }
            let targets = std::mem::take(&mut state.targets);
            self.traffic
                .intercept
                .before_frame_removal(&self.project, &targets);
            let count = self
                .settings
                .remove_history_frames(&mut self.project, &targets);
            for w in self.traffic.frame_windows.values_mut().chain(detached) {
                w.reset_after_delete();
            }
            let t = &mut self.traffic;
            t.frames.invalidate_cache();
            t.frames.clear_selection();
            t.frames.targets.clear();
            t.frame = None;
            if t.frame_exchange
                .is_some_and(|i| self.project.entries[i].frames.is_empty())
            {
                t.frame_exchange = None;
            }
            if self.tab == crate::Tab::Proxy && self.page() == 2 {
                self.traffic.frame_scroll = 0.;
                self.panes[0].sync(None, "", self.width / self.zoom);
            }
            if matches!(
                self.popup,
                Some(Popup::Frames(_) | Popup::Editor(crate::edit_menu::Menu::Frame(_)))
            ) {
                self.popup = None;
            }
            self.mark_dirty_if(count > 0);
            self.status = format!("Deleted {count} WebSocket messages");
            return;
        }
        let mut selected = if matches!(
            action,
            A::Open(Dialog::Note(_) | Dialog::Remove { all: false }) | A::Mark(_)
        ) {
            match &detached {
                Some(w) => w.selected(&self.project),
                None => self.selected_frames(),
            }
        } else {
            Vec::new()
        };
        let primary = detached.is_none();
        let t = &mut self.traffic;
        let (s, frame, exchange, query, popup) = match detached {
            Some(w) => (
                &mut w.state,
                &mut w.frame,
                &mut w.exchange,
                &mut w.search,
                &mut w.popup,
            ),
            None => (
                &mut t.frames,
                &mut t.frame,
                &mut t.frame_exchange,
                &mut self.search,
                &mut self.popup,
            ),
        };
        if let A::Open(Dialog::Note(key)) = action {
            let mut targets = std::mem::take(&mut selected);
            if !targets.contains(&key) {
                targets = vec![key];
            }
            s.targets = targets.into_iter().collect();
        }
        if let A::Open(Dialog::Remove { all }) = action {
            let selected = if all {
                self.project.frame_rows(&FrameFilter::default())
            } else {
                std::mem::take(&mut selected)
            };
            if selected.is_empty() {
                return;
            }
            s.targets = selected.into_iter().collect();
        }
        if let A::Mark(color) = action {
            let mut any_changed = false;
            for key in selected {
                let mut note = self.project.frame_review(key).cloned().unwrap_or_default();
                note.color = color;
                note.highlighted = color.is_some();
                let changed = self.project.set_frame_review(key, note);
                if changed {
                    any_changed = true;
                    crate::record_dirty(&mut self.dirty, &mut self.project_revision);
                }
            }
            if any_changed {
                s.invalidate_cache();
            }
            *popup = None;
            return;
        }
        if matches!(action, A::Enabled(_) | A::Apply(_) | A::Reset) {
            s.clear_selection();
        }
        match action {
            A::Open(kind) => {
                match kind {
                    Dialog::Filter => {
                        s.opened = s.applied.clone();
                        s.draft = s.opened.clone();
                        s.error = None;
                    }
                    Dialog::Note(key) => {
                        if self.project.frame(key).is_none() {
                            return;
                        }
                        *frame = Some(key);
                        s.note_changed = false;
                        s.color_changed = false;
                        s.note = self.project.frame_review(key).cloned().unwrap_or_default();
                    }
                    _ => {}
                }
                *popup = Some(Popup::Frames(kind));
            }
            A::Enabled(on) => s.off = !on,
            A::Draft(value) => {
                s.draft = value;
                s.error = None;
            }
            A::Revert => {
                s.draft = s.opened.clone();
                s.error = None;
            }
            A::Apply(close) => {
                match s.draft.compile() {
                    Ok(pattern) => s.pattern = pattern,
                    Err(msg) => {
                        s.error = Some(msg);
                        return;
                    }
                }
                s.applied = s.draft.clone();
                s.off = false;
                s.error = None;
                if close {
                    *popup = None;
                }
            }
            A::Reset => {
                s.applied = Filter::default();
                s.pattern = None;
                s.off = false;
                *exchange = None;
                query.clear();
            }
            A::Sort(field) => {
                s.descending = s.order == field && !s.descending;
                s.order = field;
            }
            A::Show(field, show) => {
                if show {
                    s.hidden.retain(|f| *f != field);
                } else if !s.hidden.contains(&field) && s.columns().count() > 1 {
                    s.hidden.push(field);
                    if field == s.order {
                        s.order = F::Number;
                        s.descending = false;
                    }
                }
            }
            A::ResizeColumn(field, width) => s.set_width(field, width),
            A::Restore => {
                s.hidden.clear();
                s.widths.clear();
            }
            A::Details => s.details = !s.details,
            A::Note(text) => {
                s.note_changed = true;
                s.note.notes = text;
            }
            A::Highlight(value) => {
                s.color_changed = true;
                s.note.highlighted = value.is_some();
                s.note.color = value;
            }
            A::Save(key) if *popup == Some(Popup::Frames(Dialog::Note(key))) => {
                let mut any_changed = false;
                for target in std::mem::take(&mut s.targets) {
                    let mut review = self
                        .project
                        .frame_review(target)
                        .cloned()
                        .unwrap_or_default();
                    if s.note_changed {
                        review.notes.clone_from(&s.note.notes);
                    }
                    if s.color_changed {
                        review.highlighted = s.note.highlighted;
                        review.color = s.note.color;
                    }
                    let changed = self.project.set_frame_review(target, review);
                    if changed {
                        any_changed = true;
                        crate::record_dirty(&mut self.dirty, &mut self.project_revision);
                    }
                }
                if any_changed {
                    s.invalidate_cache();
                }
                *popup = None;
            }
            A::Save(_) | A::Delete | A::Mark(_) => {}
        }
        if primary
            && (self.project.websocket_history != s.applied
                || self.project.websocket_filter_off != s.off)
        {
            self.project.websocket_history.clone_from(&s.applied);
            self.project.websocket_filter_off = s.off;
            self.mark_dirty();
        }
    }
}
