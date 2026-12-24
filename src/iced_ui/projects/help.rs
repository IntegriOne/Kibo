//! Help and display actions for the native Rust desktop.
use super::{App, M, Popup, View, recent, settings};
use crate::{FileAction, Tab, resources, widgets::*};
use iced::{
    Center, Fill, Task,
    widget::{column, *},
};
use std::path::Path;
#[cfg(test)]
mod tests;

#[derive(Default)]
pub struct State {
    diagnostics: String,
    typed: String,
    error: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dialog {
    Diagnostics,
    Health,
    Clean,
}

#[derive(Clone, Debug)]
pub enum Event {
    Open(Dialog),
    Confirm(String),
    Clean,
    Guide,
}

pub(crate) fn open(kind: Dialog) -> M {
    M::Help(Event::Open(kind))
}

fn diagnostics(app: &App) -> String {
    let version = env!("CARGO_PKG_VERSION");
    let processors = std::thread::available_parallelism().map_or(1, usize::from);
    let home = kibo::proxy::embedded_browser::home_dir();
    let binary = kibo::proxy::embedded_browser::find_binary(&home);
    let driver = kibo::proxy::embedded_browser::find_driver(&home);
    let browser_line = match (binary, driver) {
        (Some(b), Some(d)) => format!("found ({}, driver: {})", b.display(), d.display()),
        (Some(b), None) => format!("found ({}, driver: not found)", b.display()),
        (None, Some(d)) => format!("not installed (driver: {})", d.display()),
        (None, None) => "not installed".to_string(),
    };
    let mut text = format!(
        "Kibo {version}\nRuntime: Rust / Iced 0.14 / Tiny-Skia\nOperating system: {} ({})\nProcessors: {processors}\n",
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    if let Some((used, total)) = resources::memory() {
        text.push_str(&format!(
            "Memory: {} MiB working set, {} MiB physical\n",
            used >> 20,
            total >> 20
        ));
    }
    text.push_str(&format!(
        "Window: {:.0} × {:.0}\nDisplay scale: {:.0}%\nTheme: {}\nBrowser: {browser_line}",
        app.width,
        app.height,
        app.zoom * 100.,
        if app.settings.store.current.dark {
            "Dark"
        } else {
            "Light"
        }
    ));
    text
}

// The legacy edition uses a different profile. Restrict this action to the two
// Iced files, verifying both before removing either. Never walk a directory.
fn clean_profile(settings: &Path) -> kibo::Result<()> {
    if settings.file_name() != Some(std::ffi::OsStr::new("iced-settings.json")) {
        return Err("Unrecognized settings file.".into());
    }
    let recent = settings.with_file_name("iced-recent.json");
    let mut files = Vec::new();
    for path in [settings, recent.as_path()] {
        match path.symlink_metadata() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
            Ok(m) if !m.is_file() => return Err("Expected a regular preferences file.".into()),
            _ => (),
        }
        if path == settings {
            settings::Store::load(path)?;
        } else {
            let _: Vec<recent::Entry> = serde_json::from_slice(&kibo::read_local(path)?)?;
        }
        files.push(path);
    }
    for file in files {
        std::fs::remove_file(file)?;
    }
    Ok(())
}

impl App {
    fn clean_confirmed(&self) -> bool {
        self.popup == Some(Popup::Help(Dialog::Clean))
            && self.projects.help.typed.trim() == "CLEAN"
            && !self.dirty
            && !self.projects.backup.running
    }

    pub(crate) fn help_event(&mut self, event: Event) -> Task<M> {
        let confirmed = self.clean_confirmed();
        let state = &mut self.projects.help;
        match event {
            Event::Open(dialog) => {
                *state = State::default();
                self.popup = Some(Popup::Help(dialog));
                if dialog == Dialog::Diagnostics {
                    self.projects.help.diagnostics = diagnostics(self);
                }
                if dialog == Dialog::Clean {
                    return operation::focus("clean-confirmation");
                }
            }
            Event::Guide => {
                self.go(Tab::Discover, 0);
                return operation::snap_to_end("discover");
            }
            Event::Confirm(value) if self.popup == Some(Popup::Help(Dialog::Clean)) => {
                state.typed = value;
                state.error.clear();
            }
            Event::Clean if confirmed => {
                let result = settings::Store::path()
                    .ok_or_else(|| "Could not locate the Iced preferences folder.".into())
                    .and_then(|p| clean_profile(&p));
                match result {
                    Ok(()) => {
                        return iced::exit();
                    }
                    Err(e) => {
                        state.error = format!("Could not remove all preferences. {e}");
                        state.typed.clear();
                    }
                }
            }
            _ => (),
        }
        Task::none()
    }

    pub(crate) fn help_view(&self, kind: Dialog) -> View<'_> {
        let state = &self.projects.help;
        let name = match kind {
            Dialog::Diagnostics => "Diagnostics",
            Dialog::Health => "Health check for Kibo's browser",
            Dialog::Clean => "Clean Kibo from computer",
        };
        let mut body = column![
            row![title(name), space().width(Fill), link("×", M::Dismiss)].align_y(Center),
            hline()
        ]
        .width(560)
        .spacing(12);
        match kind {
            Dialog::Diagnostics => {
                body = body
                    .push(
                        paper(
                            scrollable(mono(&state.diagnostics)).height(245).width(Fill),
                            BG,
                        )
                        .padding(8),
                    )
                    .push(
                        row![
                            space().width(Fill),
                            btn("Copy to clipboard", M::Copy(state.diagnostics.clone())),
                            primary("Close", M::Dismiss)
                        ]
                        .spacing(8),
                    );
            }
            Dialog::Health => {
                let home = kibo::proxy::embedded_browser::home_dir();
                let binary = kibo::proxy::embedded_browser::find_binary(&home);
                let driver = kibo::proxy::embedded_browser::find_driver(&home);
                let listener_running = self.settings.running_ports().next().is_some();
                let listeners = self.settings.listener_status();
                let checks = kibo::help_actions::browser_health(
                    binary.as_deref(),
                    driver.as_deref(),
                    listener_running,
                    self.settings.has_ca(),
                );
                let running_sessions = self
                    .os_browser_sessions
                    .iter()
                    .filter(|s| s.running)
                    .count();
                body = body.push(label(format!(
                    "Active profile: {} · Running browser processes: {running_sessions}",
                    self.browser_profile_summary()
                )));
                for check in checks {
                    let detail = if check.name == "Proxy listener running" && listener_running {
                        listeners.clone()
                    } else {
                        check.detail
                    };
                    body = body.push(row![bold(check.name).width(215), label(detail).width(Fill)]);
                }
                let mut actions = row![space().width(Fill)].spacing(8);
                if binary.is_none() && kibo::proxy::browser_installer::supported() {
                    actions = actions.push(btn("Install browser…", M::PromptInstallBrowser));
                }
                actions = actions.push(primary("Close", M::Dismiss));
                body = body.push(actions);
            }
            Dialog::Clean => {
                body=body.push(label("This removes the Rust desktop's saved settings, named configurations and recent project list, then closes Kibo."))
                    .push(label("Project files and backups are kept. This cannot be undone."));
                if self.has_intercept_edits() {
                    body = body.push(bold("Closing Kibo will discard pending Intercept edits. Review them first to keep them."));
                }
                if self.dirty {
                    body = body
                        .push(bold("Save the project before removing your preferences."))
                        .push(
                            row![
                                space().width(Fill),
                                btn("Cancel", M::Dismiss),
                                primary("Save as…", M::File(FileAction::SaveAs))
                            ]
                            .spacing(8),
                        );
                } else if self.projects.backup.running {
                    body = body.push(label("Waiting for the current backup to finish…"));
                } else {
                    let confirm = M::Help(Event::Clean);
                    let ready = self.clean_confirmed();
                    body = body.push(label("Type CLEAN to confirm.")).push(
                        field("CLEAN", &state.typed, |value| {
                            M::Help(Event::Confirm(value))
                        })
                        .id("clean-confirmation")
                        .on_submit_maybe(ready.then_some(confirm.clone())),
                    );
                    if !state.error.is_empty() {
                        body = body.push(label(&state.error).tone(SEVERITIES[0]));
                    }
                    let mut actions = row![space().width(Fill), btn("Cancel", M::Dismiss)]
                        .spacing(8)
                        .align_y(Center);
                    if ready {
                        actions = actions.push(primary("Remove preferences and exit", confirm));
                    }
                    body = body.push(actions);
                }
            }
        }
        body.into()
    }
}
