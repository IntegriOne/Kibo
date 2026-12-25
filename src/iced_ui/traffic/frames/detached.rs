//! A second WebSockets history view borrows the project's live messages.
use super::*;
use crate::{
    edit_menu::{Command, Menu},
    message_view::Pane,
    widgets::*,
};
use iced::{
    Fill, Size, Task, keyboard,
    widget::{column, *},
    window,
};

pub(crate) struct FrameWindow {
    pub(super) state: State,
    pub(super) frame: Option<FrameIndex>,
    pub(super) exchange: Option<usize>,
    pub(super) scroll_y: f32,
    pub(super) scroll_id: Id,
    pub(super) search: String,
    pub(super) pane: Pane,
    pub(super) row_height: Option<f32>,
    pub(super) popup: Option<Popup>,
    pub(crate) size: Size,
}

impl FrameWindow {
    fn keys(&self, project: &Project) -> Vec<FrameIndex> {
        let rows = self
            .state
            .rows_cached(project, &self.search, self.exchange, false);
        rows.iter().map(|&(_, key)| key).collect()
    }

    pub(super) fn selected(&self, project: &Project) -> Vec<FrameIndex> {
        let keys = self.keys(project);
        let Some(key) = self.state.visible(self.frame, &keys) else {
            return Vec::new();
        };
        if self.state.marked.contains(&key) {
            keys.into_iter()
                .filter(|k| self.state.marked.contains(k))
                .collect()
        } else {
            vec![key]
        }
    }

    pub(super) fn reset_after_delete(&mut self) {
        self.state.invalidate_cache();
        self.state.clear_selection();
        self.state.targets.clear();
        self.frame = None;
        self.popup = None;
        self.scroll_y = 0.;
        self.pane.sync(None, "", self.size.width);
    }

    pub(crate) fn sync(&mut self, project: &Project, zoom: f32) -> Task<M> {
        let width = (self.size.width / zoom - if self.state.details { 274. } else { 0. }).max(200.);
        let key = self.state.visible(self.frame, &self.keys(project));
        if let Some(key) = key
            && let Some(frame) = project.frame(key).filter(|f| f.has_payload())
        {
            if self
                .pane
                .sync_socket(key, &frame.data, frame.encoding, width)
            {
                return operation::snap_to(
                    self.pane.body_id(false),
                    operation::RelativeOffset::START,
                );
            }
        } else {
            self.pane.sync(None, "", width);
        }
        Task::none()
    }

    pub(crate) fn view<'a>(&'a self, app: &'a App, id: window::Id) -> View<'a> {
        let base = app.frame_panel(Some(self));
        let dialog = match self.popup {
            Some(Popup::Frames(kind)) => Some((kind.title(), self.state.dialog(kind))),
            Some(Popup::Editor(menu @ Menu::Frame(key))) if app.project.frame(key).is_some() => {
                Some((
                    "Message",
                    app.edit_menu_with_frames(menu, Some(self.selected(&app.project))),
                ))
            }
            Some(Popup::MessageOptions(_)) => Some(("Message editor", self.pane.settings(false))),
            _ => None,
        };
        let view: View = if let Some((title, content)) = dialog {
            let panel = column![
                row![bold(title), space().width(Fill), link("Close", M::Dismiss)]
                    .align_y(iced::Center),
                hline(),
                content
            ]
            .spacing(9)
            .padding(12)
            .width(
                if matches!(self.popup, Some(Popup::Frames(Dialog::Filter))) {
                    750.
                } else {
                    430.
                },
            );
            let sheet = container(scrollable(paper(panel, WHITE)))
                .max_height((self.size.height / app.zoom - 28.).max(140.));
            stack![
                base,
                opaque(
                    mouse_area(paper(space(), CLEAR).width(Fill).height(Fill)).on_press(M::Dismiss)
                ),
                container(opaque(sheet)).center(Fill)
            ]
            .into()
        } else {
            base
        };
        view.map(move |message| M::FrameWindow(id, Box::new(message)))
    }
}

impl App {
    pub(crate) fn open_frame_window(&mut self) -> Task<M> {
        self.popup = None;
        let size = Size::new(1100., 700.);
        let (id, open) = window::open(window::Settings {
            size,
            min_size: Some(Size::new(800., 480.)),
            position: window::Position::Centered,
            icon: crate::icon(),
            exit_on_close_request: false,
            ..Default::default()
        });
        let mut history = FrameWindow {
            state: State::default(),
            frame: None,
            exchange: None,
            scroll_y: 0.,
            scroll_id: Id::unique(),
            search: String::new(),
            pane: Pane::detached(),
            row_height: None,
            popup: None,
            size,
        };
        history
            .pane
            .configure(0, &self.settings.store.current, None);
        let sync = history.sync(&self.project, self.zoom);
        self.traffic.frame_windows.insert(id, history);
        open.map(|_| M::Ignore).chain(sync)
    }

    pub(crate) fn sync_frame_windows(&mut self) -> Task<M> {
        Task::batch(
            self.traffic
                .frame_windows
                .values_mut()
                .map(|w| w.sync(&self.project, self.zoom)),
        )
    }

    pub(crate) fn frame_window_key(&mut self, id: window::Id, event: keyboard::Event) -> Task<M> {
        let keyboard::Event::KeyPressed { key, modifiers, .. } = event else {
            return Task::none();
        };
        let w = &self.traffic.frame_windows[&id];
        if key == keyboard::Key::Named(keyboard::key::Named::Escape) {
            return if w.popup.is_some() {
                self.frame_window_event(id, M::Dismiss)
            } else {
                self.apply(M::Close(id))
            };
        }
        if !matches!(w.popup, None | Some(Popup::Editor(Menu::Frame(_))))
            || !modifiers.command()
            || modifiers.alt()
            || modifiers.shift()
        {
            return Task::none();
        }
        let Some(key_id) = w.state.visible(w.frame, &w.keys(&self.project)) else {
            return Task::none();
        };
        use crate::message_view::Action as PaneAction;
        let action = match key.as_ref() {
            keyboard::Key::Character("r" | "R") => M::Traffic(E::DraftFrame(key_id)),
            keyboard::Key::Character("c" | "C") => M::Traffic(E::CopyFrame(key_id)),
            keyboard::Key::Character("a" | "A") => M::Pane(false, PaneAction::SelectAll),
            keyboard::Key::Character("s" | "S") => M::Pane(false, PaneAction::FocusSearch),
            keyboard::Key::Character(".") => M::Pane(false, PaneAction::Next(true)),
            keyboard::Key::Character(",") => M::Pane(false, PaneAction::Next(false)),
            _ => return Task::none(),
        };
        self.update(M::FrameWindow(id, Box::new(action)))
    }

    pub(crate) fn frame_window_event(&mut self, id: window::Id, message: M) -> Task<M> {
        let Some(mut w) = self.traffic.frame_windows.remove(&id) else {
            return Task::none();
        };
        let task = self.handle_frame_window(&mut w, message);
        self.traffic.frame_windows.insert(id, w);
        task
    }

    fn handle_frame_window(&mut self, w: &mut FrameWindow, message: M) -> Task<M> {
        match message {
            M::Dismiss => w.popup = None,
            M::Toggle(p @ (Popup::Editor(Menu::Frame(_)) | Popup::MessageOptions(_))) => {
                w.popup = Some(p)
            }
            M::Search(q) => {
                w.state.clear_selection();
                w.search = q;
                w.scroll_y = 0.;
                return operation::snap_to(w.scroll_id.clone(), operation::RelativeOffset::START);
            }
            M::Pane(_, action) => return w.pane.handle(false, action),
            M::Traffic(E::Resize(split::Part::Rows, value)) => w.row_height = value,
            M::Traffic(E::FrameScroll(y)) => w.scroll_y = y,
            M::Traffic(E::Frames(action @ A::Sort(_))) => {
                self.update_frame_history(action, Some(w));
                w.scroll_y = 0.;
                return operation::snap_to(w.scroll_id.clone(), operation::RelativeOffset::START);
            }
            M::Traffic(E::Frames(action)) => self.update_frame_history(action, Some(w)),
            M::Traffic(E::FrameMenu((i, j)) | E::Frame(i, j)) => {
                let key = (i, j);
                let menu = matches!(message, M::Traffic(E::FrameMenu(_)));
                let keys = w.keys(&self.project);
                if keys.contains(&key) {
                    if menu && w.state.marked.contains(&key) {
                        w.frame = Some(key);
                    } else {
                        let modifiers = if menu {
                            keyboard::Modifiers::empty()
                        } else {
                            self.dock.modifiers
                        };
                        w.frame = crate::traffic::select_rows(
                            &keys,
                            key,
                            modifiers,
                            &mut w.state.anchor,
                            &mut w.state.marked,
                        );
                    }
                    w.popup = menu.then_some(Popup::Editor(Menu::Frame(key)));
                }
            }
            M::Traffic(E::ScopeSelection(include)) => {
                let urls = w
                    .selected(&self.project)
                    .into_iter()
                    .map(|(i, _)| {
                        let mut url = self.project.entries[i].url.clone();
                        url.set_query(None);
                        url.set_fragment(None);
                        url
                    })
                    .collect();
                w.popup = None;
                self.apply_scope_urls(urls, include);
            }
            M::Traffic(E::CopyFrame(_)) | M::EditMenu(Command::Save) => {
                let save = matches!(message, M::EditMenu(_));
                w.popup = None;
                let Some(key) = w.state.visible(w.frame, &w.keys(&self.project)) else {
                    return Task::none();
                };
                if let Some(frame) = self.project.frame(key).filter(|f| f.has_payload()) {
                    let text = w.pane.socket_text(key, &frame.data).to_owned();
                    if !save {
                        return iced::clipboard::write(text);
                    }
                    if let Some(path) = crate::outputs::PROXY
                        .dialog()
                        .set_title("Save selected text to file")
                        .save_file()
                        && let Err(error) = kibo::save_local(&path, text.as_bytes())
                    {
                        self.status = format!("Could not save the file: {error}");
                    }
                }
            }
            M::Traffic(E::Intercept(crate::traffic::intercept::Action::ReviewFrames(_)))
            | M::Traffic(E::DraftFrame(_) | E::Open(_) | E::Send(..))
            | M::OpenFrameWindow
            | M::Copy(_)
            | M::Toggle(Popup::Browser)
            | M::File(crate::FileAction::Traffic) => {
                w.popup = None;
                return self.apply(message);
            }
            _ => {}
        }
        Task::none()
    }
}
