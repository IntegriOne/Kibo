//! Run with cargo run --example extension_renderer -- <folder> [more folders].
//! A native, data-only preview. No plugin code or application services are started.
mod interaction;
mod schema;
#[cfg(test)]
mod tests;
mod ui;

use anyhow::{Result, ensure};
use iced::{Subscription, Task};
use interaction::Edit;
use schema::{MAX_PANELS, Manifest};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

fn main() -> iced::Result {
    let paths: Vec<_> = std::env::args_os().skip(1).map(PathBuf::from).collect();
    iced::application(move || App::start(&paths), App::update, App::view)
        .title("Kibo  /  Extension views")
        .default_font(ui::FACE)
        .window_size((1080., 740.))
        .theme(App::theme)
        .subscription(App::subscription)
        .centered()
        .run()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Route {
    generation: u64,
    page: usize,
}

#[derive(Debug, Clone)]
enum Message {
    Pick,
    Picked(u64, Option<PathBuf>),
    Loaded(u64, Result<Option<Box<Panel>>, String>),
    Manage,
    Open(u64),
    Page(Route, usize),
    Edit(Route, String, Edit),
    Reload(u64),
    Remove(u64),
    Watch(bool),
    Tick,
    Theme,
    Resized(f32),
    LinkBlocked,
}

#[derive(Clone, Debug)]
struct Panel {
    manifest: Manifest,
    path: PathBuf,
    bytes: Arc<[u8]>,
    route: Route,
}

impl Panel {
    fn read(path: &Path, old: Option<&[u8]>) -> Result<Option<Box<Self>>> {
        let bytes = schema::read(path)?;
        if Some(bytes.as_slice()) == old {
            return Ok(None);
        }
        let manifest = Manifest::parse(&bytes)?;
        Ok(Some(Box::new(Self {
            path: path.canonicalize()?,
            manifest,
            bytes: bytes.into(),
            route: Route {
                generation: 0,
                page: 0,
            },
        })))
    }
}

#[derive(Default)]
struct App {
    panels: Vec<Panel>,
    active: Option<u64>,
    next: u64,
    pending: Option<Load>,
    notice: String,
    error: Option<String>,
    dark: bool,
    width: f32,
    watch: bool,
}

#[derive(Clone, Copy)]
struct Load {
    ticket: u64,
    replace: Option<u64>,
    automatic: bool,
}

impl App {
    fn start(paths: &[PathBuf]) -> Self {
        let mut app = Self {
            width: 1080.,
            watch: true,
            ..Default::default()
        };
        // Positional folders are explicit requests, never a directory scan.
        let mut errors = Vec::new();
        for path in paths.iter().take(MAX_PANELS) {
            let result = Panel::read(path, None).and_then(|panel| {
                if let Some(panel) = panel {
                    app.install(*panel, None)?;
                }
                Ok(())
            });
            if let Err(e) = result {
                errors.push(format!("{} — {e:#}", path.display()));
            }
        }
        if paths.len() > MAX_PANELS {
            errors.push(format!(
                "Only the first {MAX_PANELS} folders were considered."
            ));
        }
        app.error = (!errors.is_empty()).then(|| errors.join(" · "));
        app.active = app.panels.first().map(|p| p.route.generation);
        if !app.panels.is_empty() {
            app.notice = format!("{} loaded · Local preview", app.panels.len());
        }
        app
    }

    fn current(&self) -> Option<&Panel> {
        self.panels
            .iter()
            .find(|p| Some(p.route.generation) == self.active)
    }

    fn ticket(&mut self) -> u64 {
        self.next = self
            .next
            .checked_add(1)
            .expect("preview ticket space exhausted");
        self.next
    }

    // Build the candidate completely before changing the active registry.
    fn install(&mut self, mut incoming: Panel, replace: Option<u64>) -> Result<()> {
        let m = &incoming.manifest;
        let prior = if let Some(id) = replace {
            let i = self
                .panels
                .iter()
                .position(|p| p.route.generation == id)
                .ok_or_else(|| anyhow::anyhow!("Extension has been removed"))?;
            let old = &self.panels[i];
            ensure!(
                old.path == incoming.path
                    && old.manifest.id == m.id
                    && old.manifest.tab.id == m.tab.id,
                "Folder or extension identity changed. Use Load folder for a different extension."
            );
            let view = &old.manifest.tab.views[old.route.page].id;
            incoming.route.page = m.tab.views.iter().position(|v| v.id == *view).unwrap_or(0);
            Some(i)
        } else {
            ensure!(
                self.panels.len() < MAX_PANELS,
                "Limit of {MAX_PANELS} extensions reached"
            );
            None
        };
        for other in self
            .panels
            .iter()
            .filter(|p| Some(p.route.generation) != replace)
        {
            ensure!(
                other.path != incoming.path,
                "Folder already loaded. Use Reload."
            );
            ensure!(other.manifest.id != m.id, "Extension ID already loaded");
            ensure!(
                other.manifest.tab.title.to_lowercase() != m.tab.title.to_lowercase(),
                "Tab title already in use"
            );
        }
        let id = self.ticket();
        incoming.route.generation = id;
        if let Some(i) = prior {
            let restored = incoming.restore_edits(&self.panels[i]);
            self.notice = format!(
                "{} reloaded · {restored} edits retained",
                incoming.manifest.name
            );
            self.panels[i] = incoming;
            if self.active == replace {
                self.active = Some(id);
            }
        } else {
            self.notice = format!("{} loaded", m.name);
            self.panels.push(incoming);
            self.active = Some(id);
        }
        self.error = None;
        Ok(())
    }

    fn subscription(&self) -> Subscription<Message> {
        let resized = iced::window::resize_events().map(|(_, size)| Message::Resized(size.width));
        if self.watch && self.active.is_some() {
            Subscription::batch([
                resized,
                iced::time::every(Duration::from_secs(1)).map(|_| Message::Tick),
            ])
        } else {
            resized
        }
    }

    fn read_task(&mut self, path: PathBuf, replace: Option<u64>, automatic: bool) -> Task<Message> {
        let last = self
            .panels
            .iter()
            .find(|p| Some(p.route.generation) == replace)
            .map(|p| p.bytes.clone());
        let ticket = self.ticket();
        self.pending = Some(Load {
            ticket,
            replace,
            automatic,
        });
        Task::perform(
            async move {
                tokio::task::spawn_blocking(move || Panel::read(&path, last.as_deref()))
                    .await
                    .map_err(|e| e.to_string())?
                    .map_err(|e| format!("{e:#}"))
            },
            move |result| Message::Loaded(ticket, result),
        )
    }

    fn update(&mut self, message: Message) -> Task<Message> {
        use Message::*;
        let prior = self.current().map(|p| p.route);
        if self.pending.is_some_and(|l| l.automatic)
            && matches!(message, Pick | Reload(_) | Manage | Open(_) | Watch(false))
        {
            self.pending = None;
        }
        match message {
            Pick if self.pending.is_none() => {
                let ticket = self.ticket();
                self.pending = Some(Load {
                    ticket,
                    replace: None,
                    automatic: false,
                });
                return Task::perform(
                    async {
                        rfd::AsyncFileDialog::new()
                            .set_title("Select an extension folder")
                            .pick_folder()
                            .await
                            .map(|f| f.path().to_owned())
                    },
                    move |folder| Picked(ticket, folder),
                );
            }
            Picked(ticket, folder) if self.pending.is_some_and(|l| l.ticket == ticket) => {
                self.pending = None;
                if let Some(path) = folder {
                    return self.read_task(path, None, false);
                }
            }
            Reload(id) if self.pending.is_none() => {
                if let Some(p) = self.panels.iter().find(|p| p.route.generation == id) {
                    return self.read_task(p.path.clone(), Some(id), false);
                }
            }
            Tick if self.pending.is_none() && self.watch => {
                if let Some(p) = self.current() {
                    return self.read_task(p.path.clone(), self.active, true);
                }
            }
            Loaded(ticket, result) => {
                let Some(load) = self.pending.filter(|l| l.ticket == ticket) else {
                    return Task::none();
                };
                self.pending = None;
                if load.automatic && (!self.watch || self.active != load.replace) {
                    return Task::none();
                }
                match result {
                    Ok(Some(panel)) => {
                        if let Err(e) = self.install(*panel, load.replace) {
                            self.error = Some(e.to_string());
                        }
                    }
                    Ok(None) => {
                        if !load.automatic || self.error.is_some() {
                            self.notice = "No changes · Local fields retained".into();
                            self.error = None;
                        }
                    }
                    Err(error) => self.error = Some(error),
                }
            }
            Manage => self.active = None,
            Open(id) if self.panels.iter().any(|p| p.route.generation == id) => {
                self.active = Some(id)
            }
            Page(route, page) => {
                if let Some(p) = self.active_panel_mut(route)
                    && page < p.manifest.tab.views.len()
                {
                    p.route.page = page;
                }
            }
            Edit(route, key, edit) => {
                if let Some(p) = self.active_panel_mut(route) {
                    p.edit(&key, edit);
                }
            }
            Remove(id) => {
                self.panels.retain(|p| p.route.generation != id);
                if self.pending.is_some_and(|l| l.replace == Some(id)) {
                    self.pending = None;
                }
                if self.active == Some(id) {
                    self.active = None;
                }
                self.error = None;
                self.notice = "Removed from this session · Files unchanged".into();
            }
            Watch(enabled) => self.watch = enabled,
            Theme => self.dark = !self.dark,
            Resized(width) => self.width = width,
            LinkBlocked => self.notice = "External links stay closed in this preview.".into(),
            _ => {}
        }
        if prior != self.current().map(|p| p.route) {
            use iced::advanced::widget;
            // Replacing a keyed child at the same index can reuse Iced's focus and scroll state.
            return Task::batch([
                widget::operate(widget::operation::focusable::unfocus()),
                iced::widget::operation::snap_to(
                    "view-body",
                    iced::widget::operation::RelativeOffset::START,
                ),
            ]);
        }
        Task::none()
    }

    fn active_panel_mut(&mut self, route: Route) -> Option<&mut Panel> {
        self.panels
            .iter_mut()
            .find(|p| p.route == route && self.active == Some(route.generation))
    }
}
