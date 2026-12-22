//! Local site map comparison. Each wizard and result belongs to the current project.
use self::Event as E;
use super::*;
use crate::{
    message_view::{self, Layout, Pane},
    settings::Preferences,
    traffic::split,
};
use Message as M;
use iced::{
    Center, Fill, Size,
    widget::{column, *},
};
use kibo::{
    Entry,
    core::scope::Scope,
    site_diff::{self, Options, State},
};
use std::{path::Path, sync::Arc};

mod result;
use result::Comparison;
#[cfg(test)]
mod tests;
const SIZE: Size = Size::new(1300., 780.);

#[derive(Debug, Clone)]
pub enum Event {
    File(bool),
    Path(String),
    Browse,
    Scoped(bool),
    Option(usize, bool),
    Back,
    Next,
    Loaded(Result<Arc<Maps>, String>),
    Select(usize, usize),
    Sync(bool),
    HideSame(bool),
    Scroll(usize, f32),
    Resize(Option<usize>, Option<f32>),
    Response(usize, bool),
    Pane(usize, message_view::Action),
    Menu(usize, bool),
    Dismiss,
    Copy(usize, bool),
}

pub struct Maps {
    entries: [Arc<Vec<Entry>>; 2],
    rows: Vec<site_diff::Row>,
}
impl std::fmt::Debug for Maps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Maps")
            .field("rows", &self.rows.len())
            .finish()
    }
}
#[derive(Default, Clone)]
struct Source {
    file: bool,
    path: String,
    scoped: bool,
}
impl Source {
    fn read(&self, current: &Arc<Vec<Entry>>) -> kibo::Result<Arc<Vec<Entry>>> {
        if !self.file {
            return Ok(current.clone());
        }
        let path = Path::new(self.path.trim());
        let project = if path.extension().is_some_and(|ext| {
            ext.eq_ignore_ascii_case("osrust") || ext.eq_ignore_ascii_case("bak")
        }) {
            Project::load(path)?
        } else {
            Project::load_capture(path)?
        };
        Ok(Arc::new(project.entries))
    }
}
impl Maps {
    fn load(
        sources: [Source; 2],
        current: Arc<Vec<Entry>>,
        scope: Scope,
        options: Options,
    ) -> Result<Arc<Self>, String> {
        let read = |i: usize| {
            sources[i]
                .read(&current)
                .map_err(|e| format!("Site map {} — {e}", i + 1))
        };
        let a = read(0)?;
        let b = if sources[0].file
            && sources[1].file
            && sources[0].path.trim() == sources[1].path.trim()
        {
            a.clone()
        } else {
            read(1)?
        };
        let masks = sources.each_ref().map(|s| s.scoped.then_some(&scope));
        let mut rows = site_diff::compare_scoped(&a, &b, options, masks);
        // Display map 1 in capture order, followed by newly added rows from map 2.
        rows.sort_by_key(|r| (r.indices[0].is_none(), r.indices[0].or(r.indices[1])));
        Ok(Arc::new(Self {
            entries: [a, b],
            rows,
        }))
    }
    fn entry(&self, row: usize, side: usize) -> Option<&Entry> {
        self.entries[side].get(self.rows.get(row)?.indices[side]?)
    }
}

#[derive(Default)]
pub(super) struct Wizard {
    sources: [Source; 2],
    step: usize,
    options: Options,
    error: String,
    loading: bool,
}
impl Wizard {
    fn view(&self, id: window::Id) -> View<'_> {
        let send = move |action| M::Map(id, action);
        let (heading, summary) = [
            (
                "Site map 1",
                "Choose the first site map. The second map will be compared against it.",
            ),
            (
                "Site map 2",
                "Choose a second map, such as a copy of the same project saved at another time.",
            ),
            (
                "Request matching",
                "Choose which parts of the request must match across the two maps.",
            ),
            (
                "Response comparison",
                "Choose which parts of matching responses to compare.",
            ),
        ][self.step];
        let mut form =
            column![title(heading).size(18), label(summary), space().height(8)].spacing(12);
        if self.step < 2 {
            let s = &self.sources[self.step];
            let source = |name, value| {
                radio(name, value, Some(s.file), move |v| send(E::File(v)))
                    .size(15)
                    .text_size(14)
            };
            form = form
                .push(source("Use current site map", false))
                .push(source(
                    "Load from a Kibo project file or traffic archive",
                    true,
                ))
                .push(
                    row![
                        space().width(16),
                        field("Project, HAR or XML file", &s.path, move |v| send(E::Path(
                            v
                        )))
                        .on_submit(send(E::Next)),
                        btn("Choose file...", send(E::Browse))
                    ]
                    .align_y(Center)
                    .spacing(8),
                )
                .push(space().height(4))
                .push(
                    checkbox(s.scoped)
                        .label("Include in-scope items only")
                        .text_size(14)
                        .size(16)
                        .on_toggle(move |v| send(E::Scoped(v))),
                );
        } else {
            let o = self.options;
            let opt = |name, index, on| {
                checkbox(on)
                    .label(name)
                    .size(16)
                    .text_size(14)
                    .on_toggle(move |v| send(E::Option(index, v)))
            };
            form = if self.step == 2 {
                form.push(checkbox(true).label("URL file path").size(16).text_size(14))
                    .push(opt("HTTP method", 0, o.match_method))
                    .push(opt("Query string", 1, o.match_query))
                    .push(opt("Host", 2, o.match_origin))
            } else {
                form.push(opt("Status code", 3, o.compare_status))
                    .push(opt("Response headers", 4, o.compare_headers))
                    .push(opt("Response body", 5, o.compare_body))
                    .push(space().height(4))
                    .push(opt(
                        "Ignore differences in white space",
                        6,
                        o.ignore_whitespace,
                    ))
            };
        }
        if !self.error.is_empty() {
            form = form.push(label(&self.error).tone(SEVERITIES[0]));
        }
        let mut back = btn("Back", send(E::Back));
        if self.step == 0 || self.loading {
            back = back.on_press_maybe(None);
        }
        let mut next = primary(
            if self.step == 3 { "Compare" } else { "Next" },
            send(E::Next),
        );
        if self.loading {
            next = next.on_press_maybe(None);
        }
        let buttons = row![space().width(Fill), btn("Cancel", M::Close(id)), back, next]
            .spacing(8)
            .align_y(Center);
        let body: View = if self.loading {
            container(label("Comparing saved items…"))
                .center(Fill)
                .into()
        } else {
            scrollable(container(form).padding(24).width(Fill))
                .height(Fill)
                .into()
        };
        column![
            body,
            hline(),
            paper(buttons, BG).padding([10, 16]).width(Fill)
        ]
        .into()
    }

    fn next(&mut self, id: window::Id, project: &Project) -> Task<M> {
        if self.step < 2
            && self.sources[self.step].file
            && self.sources[self.step].path.trim().is_empty()
        {
            self.error = "Choose a project file or traffic archive.".into();
            return Task::none();
        }
        if self.step < 3 {
            self.step += 1;
            return Task::none();
        }
        let sources = self.sources.clone();
        let options = self.options;
        let scope = project.scope.clone();
        // Both sides share one snapshot when they refer to the current map.
        let current = Arc::new(if sources.iter().any(|s| !s.file) {
            project.entries.clone()
        } else {
            Vec::new()
        });
        self.loading = true;
        Task::perform(
            async move {
                crate::workers::run(move || Maps::load(sources, current, scope, options))
                    .await
                    .unwrap_or_else(|_| Err("The comparison could not finish.".into()))
            },
            move |data| M::Map(id, E::Loaded(data)),
        )
    }
    fn update(&mut self, id: window::Id, event: E, project: &Project) -> Task<M> {
        if self.loading {
            return Task::none();
        }
        self.error.clear();
        match event {
            E::Back => self.step = self.step.saturating_sub(1),
            E::Next => return self.next(id, project),
            E::Option(i, value) => {
                let o = &mut self.options;
                let field = match i {
                    0 => &mut o.match_method,
                    1 => &mut o.match_query,
                    2 => &mut o.match_origin,
                    3 => &mut o.compare_status,
                    4 => &mut o.compare_headers,
                    5 => &mut o.compare_body,
                    6 => &mut o.ignore_whitespace,
                    _ => return Task::none(),
                };
                *field = value;
            }
            _ if self.step >= 2 => {}
            E::File(file) => self.sources[self.step].file = file,
            E::Scoped(on) => self.sources[self.step].scoped = on,
            E::Path(path) => {
                self.sources[self.step].file = true;
                self.sources[self.step].path = path;
            }
            E::Browse => {
                if let Some(path) = rfd::FileDialog::new()
                    .set_title("Choose site map")
                    .add_filter(
                        "Kibo project or archive",
                        &["osrust", "bak", "har", "json", "xml"],
                    )
                    .pick_file()
                {
                    self.sources[self.step].file = true;
                    self.sources[self.step].path = path.to_string_lossy().into_owned();
                }
            }
            _ => {}
        }
        Task::none()
    }
}
pub(super) enum Window {
    Wizard(Wizard),
    Result(Box<Comparison>),
}
impl Window {
    pub(super) fn title(&self) -> &'static str {
        match self {
            Self::Wizard(_) => "Compare site maps",
            Self::Result(_) => "Site map comparison",
        }
    }
    pub(super) fn view(&self, id: window::Id) -> View<'_> {
        match self {
            Self::Wizard(w) => w.view(id),
            Self::Result(r) => r.view(id),
        }
    }
    pub(super) fn configure(&mut self, p: &Preferences, old: Option<&Preferences>) {
        if let Self::Result(r) = self {
            r.configure(p, old);
        }
    }
    pub(super) fn resize(&mut self, size: Size) -> Task<M> {
        if let Self::Result(r) = self {
            r.size = size;
            return r.refresh();
        }
        Task::none()
    }
}

impl App {
    fn open_map_window(&mut self, w: Window) -> Task<M> {
        let (size, min) = match w {
            Window::Wizard(_) => (Size::new(640., 400.), Size::new(520., 365.)),
            Window::Result(_) => (SIZE, Size::new(880., 550.)),
        };
        let (id, open) = window::open(window::Settings {
            size,
            min_size: Some(min),
            position: window::Position::Centered,
            icon: crate::icon(),
            exit_on_close_request: false,
            ..Default::default()
        });
        self.map_windows.insert(id, w);
        open.map(|_| M::Ignore)
    }
    pub(super) fn open_map_wizard(&mut self) -> Task<M> {
        self.popup = None;
        self.open_map_window(Window::Wizard(Wizard::default()))
    }
    pub(super) fn map_event(&mut self, id: window::Id, event: E) -> Task<M> {
        match self.map_windows.get_mut(&id) {
            Some(Window::Wizard(w)) => {
                if let E::Loaded(data) = event {
                    if !w.loading {
                        return Task::none();
                    }
                    match data {
                        Err(error) => {
                            w.error = error;
                            w.loading = false;
                        }
                        Ok(data) => {
                            let r = Comparison::new(data, &self.settings.store.current);
                            self.map_windows.remove(&id);
                            return self
                                .open_map_window(Window::Result(Box::new(r)))
                                .chain(window::close(id));
                        }
                    }
                    Task::none()
                } else {
                    w.update(id, event, &self.project)
                }
            }
            Some(Window::Result(r)) => r.update(event),
            None => Task::none(),
        }
    }
    pub(super) fn map_key(&mut self, id: window::Id, event: keyboard::Event) -> Task<M> {
        let keyboard::Event::KeyPressed {
            key,
            modifiers,
            repeat: false,
            ..
        } = event
        else {
            return Task::none();
        };
        use keyboard::{Key, key::Named};
        if let Some(Window::Result(r)) = self.map_windows.get_mut(&id) {
            if key == Key::Named(Named::Escape) && !r.menu_open() {
                return self.apply(M::Close(id));
            }
            return r.key(key, modifiers);
        }
        match key {
            Key::Named(Named::Escape) => self.apply(M::Close(id)),
            Key::Named(Named::Enter) => self.map_event(id, E::Next),
            _ => Task::none(),
        }
    }
}
