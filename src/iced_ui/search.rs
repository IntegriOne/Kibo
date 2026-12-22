//! Independent search windows over the recorded request and response archive.
mod engine;
#[cfg(test)]
mod tests;
mod view;

use crate::{
    App, Message as M, Project, View,
    message_view::{self, Layout, Pane},
    settings::Preferences,
    traffic::split,
};
use engine::{Batch, Scan};
use iced::{
    Size, Subscription, Task, keyboard,
    widget::{Id, operation},
    window,
};

const PAGE: usize = 200;
const INITIAL: Size = Size::new(1000., 700.);

#[derive(Clone, Copy, Debug)]
pub enum OptionKey {
    Case,
    Regex,
    Scope,
    Negative,
    Dynamic,
    Location(usize),
}
#[derive(Clone, Debug)]
pub enum Event {
    Term(String),
    Set(OptionKey, bool),
    Go,
    Completed(Batch),
    Failed(u64, &'static str),
    DocumentReady(
        usize,
        u64,
        usize,
        Result<message_view::Prepared, &'static str>,
    ),
    Select(usize),
    Page(usize),
    Resize(bool, Option<f32>),
    Pane(bool, message_view::Action),
    Layout(Layout),
    Show(bool, bool),
    Dismiss,
    Copy(bool, bool),
}
use Event as E;

#[derive(Clone, Copy)]
struct Options {
    case_sensitive: bool,
    regex: bool,
    in_scope: bool,
    negative: bool,
    dynamic: bool,
    // Request headers, response headers, request body, response body.
    locations: [bool; 4],
}
impl Default for Options {
    fn default() -> Self {
        Self {
            case_sensitive: false,
            regex: false,
            in_scope: false,
            negative: false,
            dynamic: false,
            locations: [true; 4],
        }
    }
}

pub struct Window {
    id: window::Id,
    term_id: Id,
    table_id: Id,
    size: Size,
    term: String,
    options: Options,
    generation: u64,
    searched: usize,
    scan: Option<Scan>,
    job: Option<iced::task::Handle>,
    scanned_scope: Option<kibo::core::scope::Scope>,
    error: Option<String>,
    results: Vec<usize>,
    selected: Option<usize>,
    offset: usize,
    panes: [Pane; 2],
    layout: Layout,
    active_response: bool,
    table_height: Option<f32>,
    left_width: Option<f32>,
    popup: Option<(bool, bool)>,
    zebra: bool,
}

impl Window {
    fn new(id: window::Id, prefs: &Preferences, project: &Project) -> Self {
        let mut search = Self {
            id,
            term_id: Id::unique(),
            table_id: Id::unique(),
            size: INITIAL,
            term: String::new(),
            options: Options::default(),
            generation: 0,
            searched: 0,
            scan: None,
            job: None,
            scanned_scope: None,
            error: None,
            results: vec![],
            selected: None,
            offset: 0,
            panes: [Pane::detached(), Pane::detached()],
            layout: Layout::Columns,
            active_response: false,
            table_height: None,
            left_width: None,
            popup: None,
            zebra: prefs.zebra,
        };
        search.configure(prefs, None, project);
        search
    }
    pub fn configure(&mut self, prefs: &Preferences, old: Option<&Preferences>, project: &Project) {
        self.zebra = prefs.zebra;
        for (i, pane) in self.panes.iter_mut().enumerate() {
            pane.configure(i, prefs, old);
        }
        let _ = self.sync(project);
    }
    fn width(&self) -> f32 {
        self.size.width - 20.
    }
    fn widths(&self) -> [f32; 2] {
        if self.layout != Layout::Columns {
            return [self.width(); 2];
        }
        let available = self.width() - split::GAP;
        let left = self
            .left_width
            .unwrap_or(available / 2.)
            .clamp(315., (available - 315.).max(315.));
        [left, available - left]
    }
    fn sync(&mut self, project: &Project) -> Task<M> {
        let entry = self.selected.and_then(|i| project.entries.get(i));
        let widths = self.widths();
        let mut tasks = vec![];
        for (side, pane) in self.panes.iter_mut().enumerate() {
            let (raw, encoding) = entry.map_or(("", Default::default()), |e| {
                (
                    if side == 0 {
                        e.request.as_str()
                    } else {
                        e.response.as_str()
                    },
                    e.http_encoding[side],
                )
            });
            let (changed, task) =
                pane.sync_search_async(self.selected, raw, encoding, widths[side], side, self.id);
            tasks.push(task);
            if changed {
                tasks.push(operation::snap_to(
                    pane.body_id(side == 1),
                    operation::RelativeOffset::START,
                ));
            }
        }
        Task::batch(tasks)
    }
    pub fn resize(&mut self, size: Size, project: &Project) -> Task<M> {
        self.size = size;
        self.sync(project)
    }
    fn reset_rows(&self) -> Task<M> {
        operation::snap_to(self.table_id.clone(), operation::RelativeOffset::START)
    }
    fn reset_criteria(&mut self, project: &Project) -> Task<M> {
        self.job = None;
        self.scan = None;
        self.scanned_scope = None;
        self.generation = self.generation.wrapping_add(1);
        self.searched = 0;
        self.results.clear();
        self.offset = 0;
        self.selected = None;
        self.popup = None;
        self.error = None;
        Task::batch([self.reset_rows(), self.sync(project)])
    }
    fn start(&mut self, project: &Project) -> Task<M> {
        self.job = None;
        self.scanned_scope = Some(project.scope.clone());
        self.generation = self.generation.wrapping_add(1);
        self.searched = project.entries.len();
        self.scan = None;
        self.results.clear();
        self.offset = 0;
        self.selected = None;
        self.popup = None;
        self.error = None;
        if !self.term.is_empty() {
            match Scan::new(&self.term, self.options, project, self.generation) {
                Ok(scan) => self.scan = Some(scan),
                Err(error) => self.error = Some(error),
            }
        }
        Task::batch([
            self.reset_rows(),
            self.sync(project),
            self.next_batch(project),
        ])
    }
    fn refresh(&mut self, project: &Project) -> Task<M> {
        if self.searched > project.entries.len()
            || self.error.is_some()
            || self
                .scanned_scope
                .as_ref()
                .is_none_or(|scope| self.options.in_scope && scope.rules() != project.scope.rules())
        {
            return self.start(project);
        }
        self.generation = self.generation.wrapping_add(1);
        let Ok(mut scan) = Scan::new(&self.term, self.options, project, self.generation) else {
            return self.start(project);
        };
        scan.position = self.searched;
        self.searched = project.entries.len();
        self.scan = Some(scan);
        self.next_batch(project)
    }

    fn next_batch(&mut self, project: &Project) -> Task<M> {
        self.job = None;
        let Some(job) = self.scan.as_ref().and_then(|s| s.job(project)) else {
            self.scan = None;
            return Task::none();
        };
        let id = self.id;
        let generation = self.generation;
        let (task, handle) = Task::perform(crate::workers::run(move || job.run()), move |result| {
            M::SearchWindow(
                id,
                match result {
                    Ok(batch) => E::Completed(batch),
                    Err(error) => E::Failed(generation, error),
                },
            )
        })
        .abortable();
        self.job = Some(handle.abort_on_drop());
        task
    }
    fn refresh_needed(&self, project: &Project) -> bool {
        self.options.dynamic
            && self.error.is_none()
            && !self.term.is_empty()
            && self.scan.is_none()
            && self.searched != project.entries.len()
    }
    fn update(&mut self, event: Event, project: &Project) -> Task<M> {
        match event {
            E::Term(s) => {
                if self.term != s {
                    self.term = s;
                    return self.reset_criteria(project);
                }
            }
            E::Set(key, on) => {
                let option = match key {
                    OptionKey::Case => &mut self.options.case_sensitive,
                    OptionKey::Regex => &mut self.options.regex,
                    OptionKey::Scope => &mut self.options.in_scope,
                    OptionKey::Negative => &mut self.options.negative,
                    OptionKey::Dynamic => &mut self.options.dynamic,
                    OptionKey::Location(i) => &mut self.options.locations[i],
                };
                if *option != on {
                    *option = on;
                    if !matches!(key, OptionKey::Dynamic) {
                        return self.reset_criteria(project);
                    }
                }
            }
            E::Go => return self.start(project),
            E::Failed(generation, error) => {
                if generation == self.generation {
                    self.scan = None;
                    self.error = Some(error.into());
                }
            }
            E::DocumentReady(side, token, columns, result) => {
                if let Some(pane) = self.panes.get_mut(side)
                    && let Err(error) = pane.prepared(token, columns, result)
                {
                    self.error = Some(error.into());
                }
            }
            E::Completed(batch) => {
                if let Some(scan) = &mut self.scan
                    && scan.accept(batch, &mut self.results)
                {
                    return self.next_batch(project);
                }
            }
            E::Select(i) if self.results.binary_search(&i).is_ok() => {
                self.selected = Some(i);
                return self.sync(project);
            }
            E::Select(_) => (),
            E::Page(offset) => {
                self.offset = offset.min(self.results.len().saturating_sub(1) / PAGE * PAGE);
                self.selected = None;
                return Task::batch([self.reset_rows(), self.sync(project)]);
            }
            E::Resize(horizontal, amount) => {
                if horizontal {
                    self.table_height = amount;
                } else {
                    self.left_width = amount;
                }
                return self.sync(project);
            }
            E::Pane(response, action @ message_view::Action::Scroll { .. }) => {
                return self.panes[usize::from(response)].handle(response, action);
            }
            E::Pane(response, action) => {
                self.active_response = response;
                let task = self.panes[usize::from(response)].handle(response, action);
                return Task::batch([task, self.sync(project)]);
            }
            E::Layout(layout) => {
                self.layout = layout;
                return self.sync(project);
            }
            E::Show(response, options) => self.popup = Some((response, options)),
            E::Dismiss => self.popup = None,
            E::Copy(response, selection) => {
                self.popup = None;
                if let Some(i) = self.selected
                    && let Some(entry) = project.entries.get(i)
                {
                    let text = if selection {
                        self.panes[usize::from(response)]
                            .selection()
                            .unwrap_or_default()
                    } else if response {
                        &entry.response
                    } else {
                        &entry.request
                    };
                    return iced::clipboard::write(text.to_owned());
                }
            }
        }
        Task::none()
    }
}

impl App {
    pub(super) fn project_windows(&self) -> impl Iterator<Item = window::Id> + '_ {
        self.comparisons
            .keys()
            .chain(self.searches.keys())
            .chain(self.traffic.frame_windows.keys())
            .chain(self.traffic.site_window.iter().map(|w| &w.id))
            .chain(self.map_windows.keys())
            .chain(self.tools.sequence.windows.keys())
            .chain(self.detached_tasks.keys())
            .copied()
    }
    pub(super) fn open_search(&mut self) -> Task<M> {
        self.popup = None;
        let (id, open) = window::open(window::Settings {
            size: INITIAL,
            min_size: Some(Size::new(840., 540.)),
            position: window::Position::Centered,
            icon: super::icon(),
            exit_on_close_request: false,
            ..Default::default()
        });
        let search = Window::new(id, &self.settings.store.current, &self.project);
        let focus = search.term_id.clone();
        self.searches.insert(id, search);
        open.then(move |_| operation::focus(focus.clone()))
    }
    pub(super) fn search_key(&mut self, id: window::Id, key: keyboard::Event) -> Task<M> {
        let keyboard::Event::KeyPressed {
            ref key,
            modifiers,
            repeat: false,
            ..
        } = key
        else {
            return Task::none();
        };
        let Some(search) = self.searches.get(&id) else {
            return Task::none();
        };
        if matches!(
            key.as_ref(),
            keyboard::Key::Named(keyboard::key::Named::Escape)
        ) {
            if search.popup.is_some() {
                return self.search_event(id, E::Dismiss);
            }
            return self.apply(M::Close(id));
        }
        if search.popup.is_none()
            && !modifiers.command()
            && !modifiers.alt()
            && !search.results.is_empty()
            && matches!(
                key.as_ref(),
                keyboard::Key::Named(
                    keyboard::key::Named::ArrowDown | keyboard::key::Named::ArrowUp
                )
            )
        {
            let down = matches!(
                key.as_ref(),
                keyboard::Key::Named(keyboard::key::Named::ArrowDown)
            );
            let pos = match search
                .selected
                .and_then(|sel| search.results.binary_search(&sel).ok())
            {
                Some(i) if down => (i + 1).min(search.results.len() - 1),
                Some(i) => i.saturating_sub(1),
                None if down => search.offset.min(search.results.len() - 1),
                None => (search.offset + PAGE)
                    .min(search.results.len())
                    .saturating_sub(1),
            };
            let entry_id = search.results[pos];
            let page = pos / PAGE * PAGE;
            if let Some(window) = self.searches.get_mut(&id) {
                window.offset = page;
                window.selected = Some(entry_id);
                return window.sync(&self.project);
            }
            return Task::none();
        }
        if search.popup.is_none()
            && modifiers.command()
            && !modifiers.shift()
            && let keyboard::Key::Character(k) = key.as_ref()
        {
            if k == "s" && search.selected.is_none() {
                return operation::focus(search.term_id.clone())
                    .chain(operation::select_all(search.term_id.clone()));
            }
            if let Some(entry) = search.selected.and_then(|i| self.project.entries.get(i)) {
                let side = crate::shortcuts::side(search.layout, search.active_response);
                match crate::shortcuts::viewer(k, modifiers.alt(), side, &search.panes, entry) {
                    M::Pane(side, action) => return self.search_event(id, E::Pane(side, action)),
                    M::Copy(s) => return iced::clipboard::write(s),
                    _ => {}
                }
            }
        }
        Task::none()
    }
    pub(super) fn search_event(&mut self, id: window::Id, event: Event) -> Task<M> {
        self.searches
            .get_mut(&id)
            .map_or_else(Task::none, |s| s.update(event, &self.project))
    }
    pub(super) fn search_subscription(&self) -> Subscription<M> {
        if self.searches.values().any(|s| s.options.dynamic) {
            iced::time::every(std::time::Duration::from_secs(2)).map(|_| M::RefreshSearch)
        } else {
            Subscription::none()
        }
    }
    pub(super) fn refresh_searches(&mut self) -> Task<M> {
        let project = &self.project;
        Task::batch(
            self.searches
                .values_mut()
                .filter(|s| s.refresh_needed(project))
                .map(|s| s.refresh(project)),
        )
    }
}
