//! History bookmarks and independent Intercept copies share collection names.
use super::{App, Event as E, M, Popup, REVIEW, Tab, Task, View};
use crate::widgets::*;
use iced::{
    Center, Fill,
    widget::{column, *},
};
use indexmap::IndexMap;
use kibo::{Annotation, Entry, Project, Review};
use std::collections::{BTreeSet, HashSet};
use std::fmt::Write as _;

const INBOX: &str = "Inbox";

fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    let n = needle.as_bytes();
    if n.is_empty() {
        return true;
    }
    haystack
        .as_bytes()
        .windows(n.len())
        .any(|w| w.eq_ignore_ascii_case(n))
}

fn contains_ci(haystack: &str, needle: &str, needle_lower: &str) -> bool {
    if haystack.is_ascii() && needle.is_ascii() {
        contains_ascii_ci(haystack, needle)
    } else {
        haystack.to_lowercase().contains(needle_lower)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    Json,
    Csv,
    Markdown,
}
pub(super) fn collection(a: &Annotation) -> &str {
    if a.collection.trim().is_empty() {
        INBOX
    } else {
        &a.collection
    }
}
pub(super) fn source(a: &Annotation) -> &str {
    if a.source_tool.is_empty() {
        "Import"
    } else {
        &a.source_tool
    }
}
pub(super) fn bookmark(tab: Tab) -> Annotation {
    Annotation {
        source_tool: if tab == Tab::Dashboard {
            "Scanner"
        } else {
            tab.label()
        }
        .into(),
        saved_at: chrono::Local::now().to_rfc3339(),
        ..Default::default()
    }
}
pub(super) fn status(r: Review) -> &'static str {
    REVIEW
        .iter()
        .find(|(_, v)| *v == r)
        .map_or("New", |(s, _)| s)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dialog {
    New,
    Rename,
    DeleteCollection,
    Item(usize),
    Delete(usize),
    Clear,
}
impl Dialog {
    pub fn title(self) -> &'static str {
        match self {
            Self::New => "New collection",
            Self::Rename => "Rename collection",
            Self::DeleteCollection => "Delete collection",
            Self::Item(_) => "Organizer item",
            Self::Delete(_) => "Delete item",
            Self::Clear => "Clear all items",
        }
    }
}

#[derive(Debug, Clone)]
pub enum Action {
    Open(Dialog),
    Name(String),
    Save,
    DeleteCollection,
    Choose(String),
    Copies(bool),
    Search(String),
    Move(usize, String),
    Delete(usize),
    Export(ExportFormat),
    Clear,
}
fn send(action: Action) -> M {
    M::Traffic(E::Organize(action))
}

const TOOLS: [&str; 7] = [
    "Target",
    "Proxy",
    "Scanner",
    "Intruder",
    "Repeater",
    "Sequencer",
    "Logger",
];
pub(super) const STATUS_ORDER: [usize; 5] = [0, 4, 1, 3, 2];

#[derive(Default, Clone)]
pub(super) struct Groups {
    pub hidden: [bool; 5],
    pub tools: BTreeSet<String>,
}
impl Groups {
    fn matches(&self, a: &Annotation) -> bool {
        !self
            .tools
            .iter()
            .any(|tool| tool.eq_ignore_ascii_case(source(a)))
            && !REVIEW
                .iter()
                .zip(self.hidden)
                .any(|((_, r), hide)| *r == a.status && hide)
    }
    pub fn summarize(&self, parts: &mut Vec<String>) {
        if !self.tools.is_empty() {
            let names = self.tools.iter().map(String::as_str).collect::<Vec<_>>();
            parts.push(format!("Hiding {} items", names.join(", ")));
        }
        let hidden = STATUS_ORDER
            .into_iter()
            .filter(|&i| self.hidden[i])
            .map(|i| REVIEW[i].0)
            .collect::<Vec<_>>();
        if !hidden.is_empty() {
            parts.push(format!("Hiding {} status", hidden.join(", ")));
        }
    }
}
#[derive(Default)]
pub(super) struct State {
    copies: bool,
    selected: String,
    search: String,
    saved_query: String,
    name: String,
    error: String,
    pub groups: Groups,
    pub filter: super::HistoryFilter,
    pub scope: bool,
}
impl State {
    pub(super) fn showing_copies(&self, tab: Tab) -> bool {
        tab == Tab::Organizer && self.copies
    }
    pub(super) fn entries<'a>(&self, tab: Tab, project: &'a Project) -> &'a [Entry] {
        if self.showing_copies(tab) {
            &project.organizer_copies
        } else {
            &project.entries
        }
    }
    pub(super) fn entry_mut<'a>(
        &self,
        tab: Tab,
        project: &'a mut Project,
        index: usize,
    ) -> Option<&'a mut Entry> {
        if self.showing_copies(tab) {
            project.organizer_copies.get_mut(index)
        } else {
            project.entries.get_mut(index)
        }
    }
    pub(super) fn show_inbox_copies(&mut self) {
        self.show(INBOX.to_owned());
        self.copies = true;
    }
    pub fn selected(&self) -> &str {
        if self.selected.is_empty() {
            INBOX
        } else {
            &self.selected
        }
    }
    pub fn show(&mut self, name: String) {
        self.copies = false;
        self.selected = name;
        self.search.clear();
    }
    pub fn reset_filters(&mut self) {
        self.groups = Groups::default();
        self.scope = false;
        self.filter = Default::default();
    }
}
impl App {
    pub(crate) fn switch_history_search(&mut self, next: Tab) {
        if self.traffic.organizer.showing_copies(self.tab)
            != self.traffic.organizer.showing_copies(next)
        {
            // The same numeric ID can identify a different message in history.
            self.traffic.notes.index = None;
            for pane in &mut self.panes {
                pane.sync(None, "", 0.);
            }
        }
        if self.tab == Tab::Organizer {
            self.traffic.organizer.saved_query = std::mem::take(&mut self.search);
        }
        if next == Tab::Organizer {
            self.search = std::mem::take(&mut self.traffic.organizer.saved_query);
        } else {
            self.search.clear();
        }
    }
    pub(super) fn sync_organizer_runtime(&mut self) {
        let items = self.project.organizer_items();
        if let Some(suite) = self.suite.as_ref()
            && let Ok(mut store) = suite.organizer.lock()
        {
            store.restore(items.clone());
        }
        self.tools.mcp.sync_project(
            &self.project.scope,
            &self.project.upstream_proxies,
            items,
        );
    }

    pub(super) fn organizer_tools(&self) -> Vec<String> {
        let mut names = TOOLS.map(str::to_owned).to_vec();
        let mut seen = TOOLS
            .map(|n| n.to_ascii_lowercase())
            .into_iter()
            .collect::<HashSet<_>>();
        let extra = self
            .project
            .entries
            .iter()
            .chain(&self.project.organizer_copies)
            .filter_map(|e| e.annotation.as_ref().map(source))
            .chain(
                self.traffic
                    .organizer
                    .groups
                    .tools
                    .iter()
                    .map(String::as_str),
            );
        for name in extra {
            let lower = name.to_ascii_lowercase();
            if seen.insert(lower) {
                names.push(name.to_owned());
            }
        }
        names
    }

    pub(super) fn organizer_rows(&self) -> Vec<usize> {
        let s = &self.traffic.organizer;
        let q_raw = self.search.trim();
        let q_lower = if q_raw.is_ascii() {
            String::new()
        } else {
            q_raw.to_lowercase()
        };
        let q_cmp = if q_raw.is_ascii() { q_raw } else { &q_lower };
        s.entries(Tab::Organizer, &self.project)
            .iter()
            .enumerate()
            .rev()
            .filter_map(|(i, e)| {
                let a = e.annotation.as_ref()?;
                if !collection(a).eq_ignore_ascii_case(s.selected())
                    || !s.groups.matches(a)
                    || (s.scope && !self.project.scope.contains(&e.url))
                {
                    return None;
                }
                if !q_raw.is_empty() {
                    let status_text = e.status.to_string();
                    let fields = [
                        e.url.host_str().unwrap_or_default(),
                        e.url.path(),
                        e.url.query().unwrap_or_default(),
                        &e.method,
                        &status_text,
                        source(a),
                        &a.caption,
                        &a.notes,
                    ];
                    if !fields
                        .iter()
                        .any(|field| contains_ci(field, q_raw, q_cmp))
                    {
                        return None;
                    }
                }
                s.filter.matches(e).then_some(i)
            })
            .collect()
    }

    fn collection_counts(&self) -> IndexMap<&str, (usize, usize)> {
        // Maps collection name -> (total_items, open_items where status is New or In progress).
        let mut names: IndexMap<&str, (usize, usize)> = IndexMap::new();
        names.insert(INBOX, (0, 0));
        for name in &self.project.organizer_collections {
            let trimmed = name.trim();
            if !trimmed.is_empty()
                && !names.keys().any(|k| k.eq_ignore_ascii_case(trimmed))
            {
                names.insert(trimmed, (0, 0));
            }
        }
        for a in self
            .project
            .entries
            .iter()
            .chain(&self.project.organizer_copies)
            .filter_map(|e| e.annotation.as_ref())
        {
            let col = collection(a);
            let canonical = names
                .keys()
                .copied()
                .find(|k| k.eq_ignore_ascii_case(col))
                .unwrap_or(col);
            let slot = names.entry(canonical).or_default();
            slot.0 += 1;
            if matches!(a.status, Review::New | Review::InProgress) {
                slot.1 += 1;
            }
        }
        names
    }

    pub(super) fn export_collection(&self, format: ExportFormat) -> String {
        let selected = self.traffic.organizer.selected();
        let entries: Vec<(&'static str, &Entry)> = self
            .project
            .entries
            .iter()
            .filter(|e| {
                e.annotation
                    .as_ref()
                    .is_some_and(|a| collection(a).eq_ignore_ascii_case(selected))
            })
            .map(|e| ("bookmark", e))
            .chain(
                self.project
                    .organizer_copies
                    .iter()
                    .filter(|e| {
                        e.annotation
                            .as_ref()
                            .is_some_and(|a| collection(a).eq_ignore_ascii_case(selected))
                    })
                    .map(|e| ("copy", e)),
            )
            .collect();
        match format {
            ExportFormat::Json => {
                let rows: Vec<serde_json::Value> = entries
                    .into_iter()
                    .map(|(kind, e)| {
                        let a = e.annotation.as_ref();
                        serde_json::json!({
                            "collection": selected,
                            "source_kind": kind,
                            "method": e.method,
                            "url": e.url.as_str(),
                            "status": e.status,
                            "review_status": a.map(|x| x.status.label()).unwrap_or("New"),
                            "source_tool": a.map(source).unwrap_or("Import"),
                            "caption": a.map(|x| x.caption.as_str()).unwrap_or(""),
                            "notes": a.map(|x| x.notes.as_str()).unwrap_or(""),
                        })
                    })
                    .collect();
                serde_json::to_string_pretty(&rows).unwrap_or_else(|_| "[]".into())
            }
            ExportFormat::Csv => {
                fn esc(v: &str) -> String {
                    if v.contains([',', '"', '\n', '\r']) {
                        format!("\"{}\"", v.replace('"', "\"\""))
                    } else {
                        v.to_owned()
                    }
                }
                let mut out = String::from(
                    "collection,source_kind,method,status,review_status,source_tool,url,caption,notes\n",
                );
                for (kind, e) in entries {
                    let a = e.annotation.as_ref();
                    let _ = writeln!(
                        out,
                        "{},{},{},{},{},{},{},{},{}",
                        esc(selected),
                        kind,
                        esc(&e.method),
                        e.status,
                        esc(a.map(|x| x.status.label()).unwrap_or("New")),
                        esc(a.map(source).unwrap_or("Import")),
                        esc(e.url.as_str()),
                        esc(a.map(|x| x.caption.as_str()).unwrap_or("")),
                        esc(a.map(|x| x.notes.as_str()).unwrap_or("")),
                    );
                }
                out
            }
            ExportFormat::Markdown => {
                let mut out = format!("# Organizer Collection: {selected}\n\n");
                for (kind, e) in entries {
                    let a = e.annotation.as_ref();
                    let review = a.map(|x| x.status.label()).unwrap_or("New");
                    let tool = a.map(source).unwrap_or("Import");
                    let caption = a.map(|x| x.caption.as_str()).unwrap_or("");
                    let notes = a.map(|x| x.notes.as_str()).unwrap_or("");
                    let _ = writeln!(
                        out,
                        "## [{}] {} {} ({})\n- **Kind**: {kind}\n- **Source**: {tool}\n- **Caption**: {caption}\n- **Notes**: {}\n",
                        review,
                        e.method,
                        e.url,
                        e.status,
                        if notes.is_empty() { "-" } else { notes }
                    );
                }
                out
            }
        }
    }

    fn collections(&self) -> IndexMap<&str, usize> {
        self.collection_counts()
            .into_iter()
            .map(|(k, (total, _))| (k, total))
            .collect()
    }
    pub(super) fn organize(&mut self, action: Action) -> Task<M> {
        let t = &mut self.traffic;
        let state = &mut t.organizer;
        match action {
            Action::Copies(copies) => {
                state.copies = copies;
                t.selected = None;
                t.notes.index = None;
                t.offset = 0;
                self.popup = None;
            }
            Action::Open(kind) => {
                state.error.clear();
                self.popup = Some(Popup::Organizer(kind));
                if let Dialog::Item(i) = kind {
                    t.selected = Some(i);
                }
                if matches!(kind, Dialog::New | Dialog::Rename) {
                    state.name = if kind == Dialog::Rename {
                        state.selected().to_owned()
                    } else {
                        String::new()
                    };
                    return operation::focus("collection-name");
                }
            }
            Action::Name(value) => {
                state.name = value;
                state.error.clear();
            }
            Action::Save => {
                let Some(Popup::Organizer(kind @ (Dialog::New | Dialog::Rename))) = self.popup
                else {
                    return Task::none();
                };
                let name = state.name.trim().to_owned();
                let old = state.selected().to_owned();
                if name.is_empty()
                    || name.chars().count() > 120
                    || name.chars().any(char::is_control)
                {
                    state.error = "Enter a collection name of 1 to 120 characters.".into();
                    return Task::none();
                }
                if name.eq_ignore_ascii_case(INBOX) {
                    self.traffic.organizer.error = "Inbox is reserved.".into();
                    return Task::none();
                }
                if kind == Dialog::Rename && old.eq_ignore_ascii_case(INBOX) {
                    return Task::none();
                }
                if kind == Dialog::Rename && old == name {
                    self.popup = None;
                    return Task::none();
                }
                let duplicate = self.collections().keys().any(|existing| {
                    existing.eq_ignore_ascii_case(&name)
                        && !(kind == Dialog::Rename && existing.eq_ignore_ascii_case(&old))
                });
                if duplicate {
                    self.traffic.organizer.error = "That collection already exists.".into();
                    return Task::none();
                }
                if kind == Dialog::Rename {
                    for a in self
                        .project
                        .entries
                        .iter_mut()
                        .chain(&mut self.project.organizer_copies)
                        .filter_map(|e| e.annotation.as_mut())
                    {
                        if collection(a).eq_ignore_ascii_case(&old) {
                            a.collection = name.clone();
                        }
                    }
                    self.project
                        .organizer_collections
                        .retain(|s| !s.eq_ignore_ascii_case(&old));
                }
                self.project.organizer_collections.push(name.clone());
                if kind == Dialog::New {
                    self.traffic.organizer.copies = false;
                }
                self.traffic.notes.index = None;
                self.traffic.organizer.selected = name;
                self.traffic.organizer.search.clear();
                self.traffic.selected = None;
                self.traffic.offset = 0;
                self.popup = None;
                self.mark_dirty();
                self.sync_organizer_runtime();
            }
            Action::DeleteCollection => {
                if self.popup != Some(Popup::Organizer(Dialog::DeleteCollection)) {
                    return Task::none();
                }
                let name = state.selected().to_owned();
                if name.eq_ignore_ascii_case(INBOX) {
                    self.popup = None;
                    return Task::none();
                }
                let has_items = self
                    .project
                    .entries
                    .iter()
                    .chain(&self.project.organizer_copies)
                    .filter_map(|e| e.annotation.as_ref())
                    .any(|a| collection(a).eq_ignore_ascii_case(&name));
                if has_items {
                    self.status = "Move or delete items before removing a collection.".into();
                    self.popup = None;
                    return Task::none();
                }
                let before = self.project.organizer_collections.len();
                self.project
                    .organizer_collections
                    .retain(|c| !c.eq_ignore_ascii_case(&name));
                let removed = self.project.organizer_collections.len() != before;
                state.show(INBOX.into());
                t.notes.index = None;
                t.selected = None;
                t.offset = 0;
                self.popup = None;
                if removed {
                    self.mark_dirty();
                    self.sync_organizer_runtime();
                }
            }
            Action::Choose(name) => {
                let has_bookmarks = self.project.entries.iter().any(|e| {
                    e.annotation
                        .as_ref()
                        .is_some_and(|a| collection(a).eq_ignore_ascii_case(&name))
                });
                let has_copies = self.project.organizer_copies.iter().any(|e| {
                    e.annotation
                        .as_ref()
                        .is_some_and(|a| collection(a).eq_ignore_ascii_case(&name))
                });
                // Preserve current Copies view when target collection also has copies.
                state.copies = match (has_bookmarks, has_copies) {
                    (false, true) => true,
                    (true, false) => false,
                    _ => state.copies && has_copies,
                };
                t.notes.index = None;
                state.selected = name;
                t.selected = None;
                t.offset = 0;
            }
            Action::Search(q) => {
                state.search = q;
                let q = state.search.trim().to_lowercase();
                if !state.selected().to_lowercase().contains(&q) {
                    let first = self
                        .collections()
                        .into_keys()
                        .find(|c| c.to_lowercase().contains(&q))
                        .unwrap_or(INBOX)
                        .to_owned();
                    return self.organize(Action::Choose(first));
                }
            }
            Action::Move(i, name) => {
                let raw_target = if name.trim().is_empty() {
                    INBOX
                } else {
                    name.trim()
                };
                // Normalize to canonical casing of an existing collection when present.
                let target = self
                    .collections()
                    .keys()
                    .copied()
                    .find(|existing| existing.eq_ignore_ascii_case(raw_target))
                    .unwrap_or(raw_target)
                    .to_owned();
                let mut changed = false;
                let mut old_to_remember = None;
                {
                    let entries = if self.traffic.organizer.copies {
                        &mut self.project.organizer_copies
                    } else {
                        &mut self.project.entries
                    };
                    if let Some(a) = entries.get_mut(i).and_then(|e| e.annotation.as_mut())
                        && !collection(a).eq_ignore_ascii_case(&target)
                    {
                        let old = collection(a);
                        if !old.eq_ignore_ascii_case(INBOX) {
                            old_to_remember = Some(old.to_owned());
                        }
                        a.collection = target;
                        changed = true;
                    }
                }
                if let Some(old) = old_to_remember
                    && !self
                        .project
                        .organizer_collections
                        .iter()
                        .any(|n| n.eq_ignore_ascii_case(&old))
                {
                    self.project.organizer_collections.push(old);
                }
                if changed {
                    crate::record_dirty(&mut self.dirty, &mut self.project_revision);
                    self.traffic.selected = None;
                    self.traffic.notes.index = None;
                    self.sync_organizer_runtime();
                }
                self.popup = None;
            }
            Action::Delete(i) => {
                if self.popup != Some(Popup::Organizer(Dialog::Delete(i))) {
                    return Task::none();
                }
                let mut changed = false;
                if state.copies && i < self.project.organizer_copies.len() {
                    self.project.organizer_copies.remove(i);
                    changed = true;
                    t.fields = Default::default();
                    for pane in &mut self.panes {
                        pane.sync(None, "", 0.);
                    }
                    if self.project.organizer_copies.is_empty() {
                        state.copies = false;
                    }
                } else if !state.copies
                    && let Some(e) = self.project.entries.get_mut(i)
                {
                    changed = e.annotation.take().is_some();
                }
                t.notes.index = None;
                t.selected = None;
                self.popup = None;
                if changed {
                    crate::record_dirty(&mut self.dirty, &mut self.project_revision);
                    self.sync_organizer_runtime();
                }
            }
            Action::Export(format) => {
                let data = self.export_collection(format);
                let ext = match format {
                    ExportFormat::Json => "JSON",
                    ExportFormat::Csv => "CSV",
                    ExportFormat::Markdown => "Markdown",
                };
                self.status = format!(
                    "Copied Organizer collection '{}' as {ext}",
                    self.traffic.organizer.selected()
                );
                return iced::clipboard::write(data);
            }
            Action::Clear => {
                if self.popup != Some(Popup::Organizer(Dialog::Clear)) {
                    return Task::none();
                }
                let mut changed = !self.project.organizer_copies.is_empty()
                    || !self.project.organizer_collections.is_empty();
                for e in &mut self.project.entries {
                    changed |= e.annotation.take().is_some();
                }
                self.project.organizer_copies.clear();
                self.project.organizer_collections.clear();
                t.notes.index = None;
                state.show(INBOX.into());
                state.reset_filters();
                t.offset = 0;
                t.selected = None;
                self.search.clear();
                self.popup = None;
                if changed {
                    crate::record_dirty(&mut self.dirty, &mut self.project_revision);
                    self.sync_organizer_runtime();
                }
            }
        }
        Task::none()
    }
    pub(crate) fn organizer_dialog(&self, kind: Dialog) -> View<'_> {
        let state = &self.traffic.organizer;
        match kind{
            Dialog::New|Dialog::Rename=>{
                let mut form=column![label("Collection name"),field("Name",&state.name,|s|send(Action::Name(s))).id("collection-name").on_submit(send(Action::Save))].spacing(10);
                if !state.error.is_empty(){form=form.push(label(&state.error).tone(SEVERITIES[0]));}
                form.push(row![space().width(Fill),btn("Cancel",M::Dismiss),primary(if kind==Dialog::New{"Create"}else{"Rename"},send(Action::Save))].spacing(8)).into()
            }
            Dialog::DeleteCollection => column![
                label(format!("Delete empty collection '{}'?", state.selected())),
                row![
                    space().width(Fill),
                    btn("Cancel", M::Dismiss),
                    primary("Delete collection", send(Action::DeleteCollection))
                ]
                .spacing(8)
            ]
            .spacing(12)
            .into(),
            Dialog::Item(i) => {
                let Some(entry) = state.entries(Tab::Organizer, &self.project).get(i) else {
                    return label("No saved item selected.").into();
                };
                let Some(a) = entry.annotation.as_ref() else {
                    return label("No saved item selected.").into();
                };
                let names = self
                    .collections()
                    .into_keys()
                    .map(str::to_owned)
                    .collect::<Vec<_>>();
                let status_labels: Vec<&'static str> = REVIEW.iter().map(|(s, _)| *s).collect();
                let current_status = status(a.status);
                column![
                    bold("Caption"),
                    field("Caption", &a.caption, move |s| {
                        M::Traffic(E::Annotate(i, super::AnnotationField::Caption, s))
                    }),
                    bold("Status"),
                    pick_list(status_labels, Some(current_status), move |chosen| {
                        let idx = REVIEW
                            .iter()
                            .position(|(label, _)| *label == chosen)
                            .unwrap_or(0);
                        M::Traffic(E::Review(i, idx))
                    })
                    .width(Fill)
                    .text_size(14),
                    bold("Move to collection"),
                    pick_list(names, Some(collection(a).to_owned()), move |s| {
                        send(Action::Move(i, s))
                    })
                    .width(Fill)
                    .text_size(14),
                    hline(),
                    row![
                        btn("Send to Repeater", M::Traffic(E::ToRepeater(i))),
                        btn("Copy URL", M::Copy(entry.url.to_string())),
                    ]
                    .spacing(8),
                    (!state.copies).then(|| btn("Open in Logger", M::Traffic(E::Open(i)))),
                    btn("Delete item", send(Action::Open(Dialog::Delete(i)))),
                    btn("Clear all items", send(Action::Open(Dialog::Clear))),
                ]
                .spacing(10)
                .into()
            }
            Dialog::Delete(i)=>column![
                label(if state.copies { "Delete this Intercept copy and its notes?" } else { "Remove this saved item and its notes? The captured exchange will remain in the project." }),
                row![space().width(Fill),btn("Cancel",M::Dismiss),primary("Delete item",send(Action::Delete(i)))].spacing(8)
            ].spacing(12).into(),
            Dialog::Clear=>column![
                label("Remove bookmarks, Intercept copies and notes from all collections? Captured traffic will remain in the project."),
                row![space().width(Fill),btn("Cancel",M::Dismiss),primary("Clear all items",send(Action::Clear))].spacing(8)
            ].spacing(12).into(),
        }
    }

    pub(super) fn organizer(&self) -> View<'_> {
        let s = &self.traffic.organizer;
        let counts = self.collection_counts();
        let count = counts.get(s.selected()).map_or(0, |&(total, _)| total);
        let q = s.search.trim().to_lowercase();
        let mut list = column![].width(Fill);
        for (name, (total, open)) in counts {
            if !name.eq_ignore_ascii_case(s.selected())
                && !q.is_empty()
                && !name.to_lowercase().contains(&q)
            {
                continue;
            }
            let picked = name.eq_ignore_ascii_case(s.selected());
            let bg = if picked {
                iced::Color::from_rgb8(219, 232, 248)
            } else {
                CLEAR
            };
            let badge_text = if open > 0 && open < total {
                format!("{open}/{total}")
            } else {
                total.to_string()
            };
            let mut item = row![].align_y(Center).spacing(6);
            if name.eq_ignore_ascii_case(INBOX) {
                item = item.push(
                    container(label("INBOX").size(9).color(iced::Color::from_rgb8(32, 108, 184)))
                        .padding([1, 4])
                        .style(|_: &iced::Theme| container::Style {
                            background: Some(iced::Color::from_rgba(0.13, 0.42, 0.72, 0.14).into()),
                            border: iced::Border::default().rounded(4),
                            ..Default::default()
                        }),
                );
            }
            item = item
                .push(
                    container(label(name).wrapping(text::Wrapping::None))
                        .clip(true)
                        .width(Fill),
                )
                .push(
                    container(
                        label(badge_text)
                            .size(10)
                            .color(iced::Color::from_rgb8(100, 110, 126)),
                    )
                    .padding([1, 5])
                    .style(|_: &iced::Theme| container::Style {
                        background: Some(iced::Color::from_rgba(0.45, 0.49, 0.56, 0.13).into()),
                        border: iced::Border::default().rounded(4),
                        ..Default::default()
                    }),
                );
            list = list.push(
                control(item, send(Action::Choose(name.into())), bg)
                    .padding([7, 11])
                    .width(Fill),
            );
        }
        let add = control(
            label("+ New").size(12),
            send(Action::Open(Dialog::New)),
            HEAD,
        )
        .padding([3, 8]);
        let head = column![
            row![title("Collections").size(17), space().width(Fill), add].align_y(Center),
            field("Search collections", &s.search, |q| send(Action::Search(q)))
        ]
        .spacing(10)
        .padding(10);
        let sidebar = paper(column![head, scrollable(list).height(Fill)], BG)
            .height(Fill)
            .width(self.collection_width());
        let mut right = column![].width(Fill).height(Fill);
        if count == 0 {
            let mut hint = column![
                container(empty_art()).center_y(96),
                space().height(18),
                title(if s.selected().eq_ignore_ascii_case(INBOX) {
                    "Organizer inbox is empty"
                } else {
                    "Collection is empty"
                })
                .size(19),
                label("Use Send to Organizer in the message menu to save an item in Inbox.")
                    .width(295),
                link("Open Logger", M::Select(Tab::Logger))
            ]
            .align_x(Center)
            .spacing(12);
            if !s.selected().eq_ignore_ascii_case(INBOX) {
                hint = hint.push(
                    row![
                        btn("Rename collection", send(Action::Open(Dialog::Rename))),
                        btn(
                            "Delete collection",
                            send(Action::Open(Dialog::DeleteCollection)),
                        ),
                    ]
                    .spacing(8),
                );
            }
            right = right.push(container(hint).center(Fill));
        } else {
            let mut heading = row![
                container(title(s.selected()).wrapping(text::Wrapping::None))
                    .clip(true)
                    .width(Fill)
            ]
            .spacing(8)
            .align_y(Center);
            if !s.selected().eq_ignore_ascii_case(INBOX) {
                heading = heading.push(link("Rename", send(Action::Open(Dialog::Rename))));
            }
            heading = heading
                .push(link("JSON", send(Action::Export(ExportFormat::Json))))
                .push(link("CSV", send(Action::Export(ExportFormat::Csv))))
                .push(link("MD", send(Action::Export(ExportFormat::Markdown))));
            if let Some(i) = self.selected(&self.table_rows()) {
                heading = heading.push(btn("Item actions", send(Action::Open(Dialog::Item(i)))));
            }
            let compact = self.height / self.zoom < 680.;
            if compact && self.project.organizer_copies.is_empty() {
                heading = heading.push(tab("Contents", M::Ignore, true));
            }
            right = right.push(paper(container(heading).padding([0, 10]).center_y(37), BG));
            if !self.project.organizer_copies.is_empty() {
                let copies = self
                    .project
                    .organizer_copies
                    .iter()
                    .filter(|e| {
                        e.annotation
                            .as_ref()
                            .is_some_and(|a| collection(a) == s.selected())
                    })
                    .count();
                let tabs = row![
                    tab(
                        format!("Bookmarks ({})", count.saturating_sub(copies)),
                        send(Action::Copies(false)),
                        !s.copies
                    ),
                    tab(
                        format!("Intercept copies ({copies})"),
                        send(Action::Copies(true)),
                        s.copies
                    )
                ]
                .align_y(Center);
                right = right.push(paper(tabs, BG));
            } else if !compact {
                let tabs =
                    row![tab("Contents", M::Ignore, true), space().width(Fill)].align_y(Center);
                right = right.push(paper(tabs, BG));
            }
            right = right.push(hline()).push(self.history());
        }
        row![
            sidebar,
            super::divider(super::Part::Collections, self.collection_width(), false),
            right
        ]
        .height(Fill)
        .into()
    }

    pub(super) fn organizer_notes(&self) -> View<'_> {
        let notes = &self.traffic.notes;
        let Some(i) = notes.index else {
            return space().height(0).into();
        };
        let area = crate::shortcuts::editor(&notes.buffer, move |a| M::Traffic(E::EditNote(i, a)))
            .font(FACE)
            .size(14)
            .height(Fill)
            .id("organizer-notes")
            .placeholder("Add notes");
        column![container(bold("Notes")).padding([2, 6]), area]
            .height(self.notes_height())
            .into()
    }
}
