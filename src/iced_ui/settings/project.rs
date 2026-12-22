//! Portable settings for the current project. Captures, user preferences and
//! machine-local settings are deliberately absent from the file format.
use super::{App, Event, M, Settings, View, matching};
#[cfg(test)]
mod tests;
use crate::widgets::*;
use iced::{
    Center, Fill, Task,
    widget::{column, *},
    window,
};
use kibo::{
    Project, Result,
    core::{HistoryColumn, history_filter::ProxyLogging, scope::Scope},
    proxy::local_listener::{HttpOptions, rust_settings},
    proxy::match_replace_rule::{MatchReplaceRule, MatchRules},
    proxy::proxy_rule::InterceptionSettings,
};
use serde::{Deserialize, Serialize};
use std::{
    future::Future,
    path::{Path, PathBuf},
    sync::Arc,
};

#[derive(Debug, Clone, Copy)]
pub enum Action {
    Save,
    SaveRust,
    Load,
    Restore,
    Select(usize, bool),
    Apply,
    Cancel,
}
fn send(action: Action) -> M {
    M::Settings(Event::ProjectSettings(action))
}

// Workspace deserialization accepts missing fields in old projects. Here a
// missing list must never turn into a request to replace it with defaults.
#[derive(Serialize, Deserialize)]
#[serde(remote = "MatchRules", deny_unknown_fields)]
struct PortableRules {
    http: Vec<MatchReplaceRule>,
    websocket: Vec<MatchReplaceRule>,
    http_in_scope: bool,
    websocket_in_scope: bool,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    version: u8,
    scope: Scope,
    scope_advanced: bool,
    #[serde(with = "PortableRules")]
    match_rules: MatchRules,
    history_columns: Vec<HistoryColumn>,
    proxy_http: Option<HttpOptions>,
    proxy_logging: Option<ProxyLogging>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    proxy_interception: Option<InterceptionSettings>,
    #[serde(skip)]
    rust_interception: rust_settings::InterceptionOptions,
}

impl Snapshot {
    fn from_project(project: &Project) -> Self {
        Self::with_interception(project, project.proxy_interception.clone())
    }

    fn with_interception(
        project: &Project,
        proxy_interception: Option<InterceptionSettings>,
    ) -> Self {
        Self {
            version: if proxy_interception.is_some() { 3 } else { 2 },
            proxy_interception,
            rust_interception: Default::default(),
            proxy_http: Some(project.proxy_http),
            proxy_logging: Some(project.proxy_logging),
            scope: project.scope.clone(),
            scope_advanced: project.scope_advanced,
            match_rules: project.match_rules.clone(),
            history_columns: project.history_columns.clone(),
        }
    }

    fn validate(&self) -> Result<()> {
        match (
            self.version,
            self.proxy_http,
            self.proxy_logging,
            &self.proxy_interception,
        ) {
            (1, None, None, None) | (2, Some(_), Some(_), None) => {}
            (3, Some(_), Some(_), Some(options)) => options.validate()?,
            _ => return Err("Unsupported or incomplete project settings.".into()),
        }
        matching::validate_rules(&self.match_rules)?;
        App::validate_history_columns(&self.history_columns)
    }

    fn save(&self, path: &Path) -> Result<()> {
        self.validate()?;
        kibo::save_local(path, &serde_json::to_vec_pretty(self)?)
    }

    fn read(path: &Path) -> Result<Self> {
        let bytes = kibo::read_local(path)?;
        if bytes.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'[') {
            return Err("Use Load project scope to merge a scope-only file.".into());
        }
        let data: Self = serde_json::from_slice(&bytes)?;
        data.validate()?;
        if data.version >= 2 {
            // A portable import must not silently default missing options.
            let json: serde_json::Value = serde_json::from_slice(&bytes)?;
            if json["proxy_http"] != serde_json::to_value(data.proxy_http)? {
                return Err("Unknown or incomplete Proxy HTTP settings.".into());
            }
            if data.version == 3
                && json["proxy_interception"] != serde_json::to_value(&data.proxy_interception)?
            {
                return Err("Unknown or incomplete Intercept settings.".into());
            }
        }
        Ok(data)
    }

    fn apply(
        self,
        app: &mut App,
        [
            target,
            http_rules,
            ws_rules,
            columns,
            http,
            logging,
            request,
            response,
            ws,
        ]: [bool; 9],
    ) -> bool {
        let mut changed = false;
        if target
            && (app.project.scope.rules() != self.scope.rules()
                || app.project.scope_advanced != self.scope_advanced)
        {
            app.project.scope = self.scope;
            app.project.scope_advanced = self.scope_advanced;
            app.reset_scope_editor();
            changed = true;
        }
        let current = &mut app.project.match_rules;
        let replace_http = http_rules
            && (current.http != self.match_rules.http
                || current.http_in_scope != self.match_rules.http_in_scope);
        let replace_ws = ws_rules
            && (current.websocket != self.match_rules.websocket
                || current.websocket_in_scope != self.match_rules.websocket_in_scope);
        if replace_http {
            current.http = self.match_rules.http;
            current.http_in_scope = self.match_rules.http_in_scope;
        }
        if replace_ws {
            current.websocket = self.match_rules.websocket;
            current.websocket_in_scope = self.match_rules.websocket_in_scope;
        }
        if replace_http || replace_ws {
            app.settings.reset_match_view();
            changed = true;
        }
        if columns && app.project.history_columns != self.history_columns {
            app.project.history_columns = self.history_columns;
            app.restore_history_columns();
            if matches!(app.popup, Some(crate::Popup::CustomColumn)) {
                app.popup = None;
            }
            changed = true;
        }
        if http
            && let Some(options) = self.proxy_http
            && app.project.proxy_http != options
        {
            app.project.proxy_http = options;
            app.settings.set_listener_http(options);
            changed = true;
        }
        if logging
            && let Some(mode) = self.proxy_logging
            && app.project.proxy_logging != mode
        {
            app.apply_proxy_logging(mode);
            changed = true;
        }
        let sections = [request, response, ws];
        if sections.contains(&true) {
            let current = app.settings.current_interception();
            let mut next = current.clone();
            if let Some(options) = self.proxy_interception {
                next.replace_sections(options, sections);
            } else {
                self.rust_interception.apply(&mut next, sections);
            }
            if next != current {
                app.project.proxy_interception = Some(next);
                app.settings.restore_interception(&app.project);
                changed = true;
            }
        }
        if changed {
            app.settings.sync_proxy_runtime(&app.project);
            app.settings
                .sync_local_intercept(app.traffic.intercept.enabled, &app.project);
        }
        app.mark_dirty_if(changed);
        changed
    }
}

#[derive(Clone)]
pub(crate) struct Dialog {
    owner: window::Id,
    data: Snapshot,
    source: Option<String>,
    selected: [bool; 9],
    available: [bool; 9],
}

impl std::fmt::Debug for Dialog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProjectSettingsDialog")
            .finish_non_exhaustive()
    }
}

pub(crate) type LoadResult = std::result::Result<Option<Arc<Dialog>>, String>;

impl Dialog {
    fn new(
        owner: window::Id,
        data: Snapshot,
        source: Option<String>,
        [scope, rules, columns]: [bool; 3],
    ) -> Self {
        let [requests, responses, ws] = if data.proxy_interception.is_some() {
            [true; 3]
        } else {
            data.rust_interception.sections()
        };
        let available = [
            scope,
            rules,
            rules,
            columns,
            data.proxy_http.is_some(),
            data.proxy_logging.is_some(),
            requests,
            responses,
            ws,
        ];
        Self {
            owner,
            data,
            source,
            selected: available,
            available,
        }
    }

    fn read(owner: window::Id, path: &Path, project: &Project) -> Result<Self> {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        if path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("properties"))
        {
            let imported = rust_settings::read(&kibo::read_local(path)?, project)?;
            let mut data = Snapshot::from_project(&Project::default());
            data.proxy_http = imported.http;
            data.proxy_logging = imported.logging;
            data.rust_interception = imported.interception;
            let has_rules = imported.rules.is_some();
            if let Some(rules) = imported.rules {
                matching::validate_rules(&rules)?;
                data.match_rules = rules;
            }
            let summary = if has_rules {
                format!("{name} · Rust Proxy rules")
            } else {
                format!(
                    "{name} · {} supported · {} skipped",
                    imported.loaded, imported.skipped
                )
            };
            let mut dialog = Self::new(owner, data, Some(summary), [false, has_rules, false]);
            // An empty source list should not silently clear saved rules.
            if has_rules {
                let incoming = &dialog.data.match_rules;
                dialog.selected[1] =
                    !incoming.http.is_empty() || project.match_rules.http.is_empty();
                dialog.selected[2] =
                    !incoming.websocket.is_empty() || project.match_rules.websocket.is_empty();
            }
            Ok(dialog)
        } else {
            let mut dialog = Self::new(
                owner,
                Snapshot::read(path)?,
                Some(name.into_owned()),
                [true; 3],
            );
            if let (Some(incoming), Some(current)) =
                (&dialog.data.proxy_interception, &project.proxy_interception)
            {
                for side in 0..2 {
                    dialog.selected[6 + side] =
                        !incoming.rules[side].is_empty() || current.rules[side].is_empty();
                }
            }
            Ok(dialog)
        }
    }
}

impl Settings {
    pub(crate) fn project_settings_open(&self, id: window::Id) -> bool {
        self.project_dialog
            .as_ref()
            .is_some_and(|dialog| dialog.owner == id)
    }

    pub(crate) fn close_project_settings(&mut self) {
        self.project_dialog = None;
    }
}

fn totals(
    scope: &Scope,
    advanced: bool,
    rules: &MatchRules,
    columns: usize,
    http: Option<HttpOptions>,
    logging: Option<ProxyLogging>,
    interception: &InterceptionSettings,
) -> [String; 9] {
    let count = scope.rules().len();
    let mode = if advanced { "Advanced" } else { "Normal" };
    let summary = |list: &[MatchReplaceRule], scoped: bool| {
        let enabled = list.iter().filter(|r| r.enabled).count();
        let scope = if scoped { "in scope" } else { "all" };
        format!("{enabled}/{} active · {scope}", list.len())
    };
    let review = |side: usize| {
        let rules = &interception.rules[side];
        let enabled = rules.iter().filter(|r| r.enabled).count();
        let state = if interception.enabled[side] {
            "On"
        } else {
            "Off"
        };
        format!("{state} · {enabled}/{} rules", rules.len())
    };
    let ws = interception.websocket_review;
    let directions = match (ws.client_to_server, ws.server_to_client) {
        (true, true) => "Both directions",
        (true, false) => "To server",
        (false, true) => "To client",
        (false, false) => "Off",
    };
    [
        format!(
            "{count} {} · {mode}",
            if count == 1 { "rule" } else { "rules" }
        ),
        summary(&rules.http, rules.http_in_scope),
        summary(&rules.websocket, rules.websocket_in_scope),
        format!(
            "{columns} {}",
            if columns == 1 { "column" } else { "columns" }
        ),
        http.map(|h| {
            format!(
                "{} · {}s / {}s / {}s",
                if h.http10_requests {
                    "HTTP/1.0"
                } else {
                    "HTTP/1.1"
                },
                h.timeouts.connect,
                h.timeouts.normal,
                h.timeouts.open_ended
            )
        })
        .unwrap_or_default(),
        logging.map(|mode| mode.to_string()).unwrap_or_default(),
        review(0),
        review(1),
        format!(
            "{directions} · {}",
            if ws.in_scope_only { "in scope" } else { "all" }
        ),
    ]
}

fn http_changes(before: HttpOptions, after: HttpOptions) -> String {
    let mut changes = Vec::new();
    for (name, old, new) in [
        (
            "HTTP/1.0 requests",
            before.http10_requests,
            after.http10_requests,
        ),
        (
            "HTTP/1.0 responses",
            before.http10_responses,
            after.http10_responses,
        ),
        (
            "Close requests",
            before.close_requests,
            after.close_requests,
        ),
        (
            "Close responses",
            before.close_responses,
            after.close_responses,
        ),
        (
            "Proxy-* header stripping",
            before.strip_proxy_headers,
            after.strip_proxy_headers,
        ),
        ("Keep-alive", before.keep_alive, after.keep_alive),
        ("Event streaming", before.stream_events, after.stream_events),
        (
            "WebSocket extension removal",
            before.strip_ws_extensions,
            after.strip_ws_extensions,
        ),
        (
            "Local status page",
            !before.disable_web_interface,
            !after.disable_web_interface,
        ),
        (
            "Browser error details",
            !before.suppress_errors,
            !after.suppress_errors,
        ),
        (
            "Encoding filter",
            before.filter_accept_encoding,
            after.filter_accept_encoding,
        ),
        (
            "Request decompression",
            before.unpack_requests,
            after.unpack_requests,
        ),
        (
            "Response decompression",
            before.unpack_responses,
            after.unpack_responses,
        ),
    ] {
        if old != new {
            changes.push(format!("{name} {}", if new { "on" } else { "off" }));
        }
    }
    changes.join(" · ")
}

impl App {
    pub(crate) fn project_overlay<'a>(&'a self, id: window::Id, base: View<'a>) -> View<'a> {
        let Some(dialog) = self
            .settings
            .project_dialog
            .as_ref()
            .filter(|d| d.owner == id)
        else {
            return base;
        };
        let d = &dialog.data;
        let caption = if dialog.source.is_none() {
            "Restore project defaults"
        } else {
            "Load project settings"
        };
        let mut body = column![
            row![
                title(caption),
                space().width(Fill),
                link("×", send(Action::Cancel))
            ]
            .align_y(Center),
            hline(),
        ]
        .spacing(12);
        if let Some(name) = &dialog.source {
            body = body.push(label(format!("File  {name}")).wrapping(text::Wrapping::None));
        }
        let p = &self.project;
        let active = self.settings.current_interception();
        let mut rust_options;
        let preview = if let Some(incoming) = &d.proxy_interception {
            incoming
        } else {
            rust_options = active.clone();
            d.rust_interception.apply(&mut rust_options, [true; 3]);
            &rust_options
        };
        let current = totals(
            &p.scope,
            p.scope_advanced,
            &p.match_rules,
            p.history_columns.len(),
            Some(p.proxy_http),
            Some(p.proxy_logging),
            &active,
        );
        let incoming = totals(
            &d.scope,
            d.scope_advanced,
            &d.match_rules,
            d.history_columns.len(),
            d.proxy_http,
            d.proxy_logging,
            preview,
        );
        let mut rows = column![header(&[
            ("Replace", 11),
            ("Current", 10),
            (
                if dialog.source.is_none() {
                    "Defaults"
                } else {
                    "From file"
                },
                10
            )
        ])];
        for (i, name) in [
            "Target scope",
            "HTTP match and replace",
            "WebSocket match and replace",
            "HTTP history columns",
            "Proxy HTTP & WebSocket",
            "Proxy history logging",
            "Request interception",
            "Response interception",
            "WebSocket interception",
        ]
        .into_iter()
        .enumerate()
        {
            if !dialog.available[i] {
                continue;
            }
            rows = rows
                .push(
                    row![
                        container(
                            checkbox(dialog.selected[i])
                                .label(name)
                                .on_toggle(move |on| send(Action::Select(i, on)))
                        )
                        .padding([0, 5])
                        .width(iced::Length::FillPortion(11)),
                        vline(),
                        cell(current[i].clone(), 10, 32),
                        vline(),
                        cell(incoming[i].clone(), 10, 32),
                    ]
                    .height(32)
                    .align_y(Center),
                )
                .push(hline());
        }
        body = body
            .push(label("Choose which settings to replace in this project."))
            .push(rows);
        if (dialog.selected[1] && d.match_rules.http.is_empty() && !p.match_rules.http.is_empty())
            || (dialog.selected[2]
                && d.match_rules.websocket.is_empty()
                && !p.match_rules.websocket.is_empty())
            || (0..2).any(|side| {
                dialog.selected[6 + side]
                    && preview.rules[side].is_empty()
                    && !active.rules[side].is_empty()
            })
        {
            body = body.push(label(
                "An empty rule list is selected. Applying it clears its current rules.",
            ));
        }
        if d.rust_interception.sections().contains(&true) {
            body = body.push(label(
                "Rust properties options leave the current Intercept rule lists unchanged.",
            ));
        }
        for (section, name, old, new) in [
            (
                6,
                "Fix request newlines",
                active.fix_newlines,
                preview.fix_newlines,
            ),
            (
                6,
                "Update request Content-Length",
                active.update_length,
                preview.update_length,
            ),
            (
                7,
                "Update response Content-Length",
                active.update_response_length,
                preview.update_response_length,
            ),
        ] {
            if dialog.selected[section] && old != new {
                body = body.push(label(format!(
                    "{name} will turn {}.",
                    if new { "on" } else { "off" }
                )));
            }
        }
        if dialog.available[4] {
            body = body.push(label(
                "HTTP times show connect, normal and open-ended timeouts in seconds.",
            ));
            if dialog.selected[4]
                && let Some(next) = d.proxy_http
            {
                let changes = http_changes(p.proxy_http, next);
                if !changes.is_empty() {
                    body = body.push(label(changes));
                }
            }
        }
        let action = if dialog.source.is_none() {
            "Restore defaults"
        } else {
            "Load settings"
        };
        let apply = if dialog.selected.contains(&true) {
            primary(action, send(Action::Apply))
        } else {
            button(bold(action)).padding([6, 16])
        };
        let body = body
            .push(label(
                "Traffic, notes, drafts and user preferences will stay unchanged.",
            ))
            .push(
                row![
                    space().width(Fill),
                    btn("Cancel", send(Action::Cancel)),
                    apply
                ]
                .spacing(8)
                .align_y(Center),
            );
        let panel = paper(
            paper(scrollable(body).width(Fill), WHITE)
                .padding(18)
                .width(730),
            LINE,
        )
        .padding(1);
        stack![
            base,
            opaque(
                container(opaque(panel))
                    .center(Fill)
                    .style(|_| container::background(iced::Color::BLACK.scale_alpha(0.16)))
            )
        ]
        .into()
    }
}

impl App {
    pub(crate) fn project_notice(&mut self, message: String) {
        self.status.clone_from(&message);
        self.settings.notice = message;
    }

    fn load_project_settings(
        &mut self,
        owner: window::Id,
        pick: impl Future<Output = Option<PathBuf>> + Send + 'static,
    ) -> Task<M> {
        use crate::files::ProjectFilePhase;
        if self.project_file_phase != ProjectFilePhase::Idle {
            return Task::none();
        }
        self.project_file_phase = ProjectFilePhase::LoadingSettings;
        let current = Project {
            proxy_interception: Some(self.settings.current_interception()),
            proxy_http: self.project.proxy_http,
            proxy_logging: self.project.proxy_logging,
            match_rules: self.project.match_rules.clone(),
            ..Project::default()
        };
        Task::perform(
            async move {
                let Some(path) = pick.await else {
                    return Ok(None);
                };
                kibo::core::resource_pool::spawn_blocking_managed(
                    kibo::core::resource_pool::ThreadClass::Io,
                    "ui-project-settings-read",
                    move || {
                    Dialog::read(owner, &path, &current)
                        .map(|dialog| Some(Arc::new(dialog)))
                        .map_err(|err| err.to_string())
                })
                .await
                .map_err(|err| err.to_string())?
            },
            M::ProjectSettingsLoaded,
        )
    }

    pub(crate) fn project_settings_loaded(&mut self, result: LoadResult) {
        use crate::files::ProjectFilePhase;
        if self.project_file_phase != ProjectFilePhase::LoadingSettings {
            return;
        }
        self.project_file_phase = ProjectFilePhase::Idle;
        match result {
            Ok(Some(dialog)) => self.settings.project_dialog = Some(Arc::unwrap_or_clone(dialog)),
            Ok(None) => {}
            Err(err) => self.project_notice(format!("Could not load project settings. {err}")),
        }
    }

    fn export_project_settings(
        &self,
        properties: bool,
        pick: impl Future<Output = Option<PathBuf>> + Send + 'static,
    ) -> Task<M> {
        let snapshot =
            Snapshot::with_interception(&self.project, Some(self.settings.current_interception()));
        Task::future(async move {
            let path = pick.await?;
            let result = kibo::core::resource_pool::spawn_blocking_managed(
                kibo::core::resource_pool::ThreadClass::Io,
                "ui-project-settings-save",
                move || {
                if properties {
                    let proxy = Project {
                        proxy_interception: snapshot.proxy_interception,
                        proxy_http: snapshot.proxy_http.unwrap_or_default(),
                        proxy_logging: snapshot.proxy_logging.unwrap_or_default(),
                        ..Project::default()
                    };
                    rust_settings::export(&proxy)
                        .and_then(|text| kibo::save_local(&path, text.as_bytes()))
                } else {
                    snapshot.save(&path)
                }
                .map_err(|err| err.to_string())
            })
            .await
            .map_err(|err| err.to_string())
            .and_then(|result| result);
            Some(match result {
                Ok(()) if properties => {
                    "Saved Rust Proxy options. Use JSON to include Intercept rule lists.".into()
                }
                Ok(()) => "Project settings saved.".into(),
                Err(err) if properties => format!("Could not save Proxy settings. {err}"),
                Err(err) => format!("Could not save project settings. {err}"),
            })
        })
        .then(|notice| {
            notice.map_or_else(Task::none, |notice| {
                Task::done(M::ProjectSettingsSaved(notice))
            })
        })
    }

    pub(super) fn project_settings_action(&mut self, action: Action, from_menu: bool) -> Task<M> {
        use self::Action::*;
        match action {
            Save | SaveRust => {
                let properties = matches!(action, SaveRust);
                return self.export_project_settings(properties, async move {
                    let dialog = rfd::AsyncFileDialog::new();
                    let dialog = if properties {
                        dialog
                            .add_filter("Rust Proxy settings", &["properties"])
                            .set_file_name("kibo-proxy-settings.properties")
                    } else {
                        dialog
                            .add_filter("Project settings", &["json"])
                            .set_file_name("kibo-project-settings.json")
                    };
                    dialog.save_file().await.map(|file| file.path().to_owned())
                });
            }
            Load | Restore => {
                let owner = if from_menu {
                    self.main_window
                } else {
                    self.settings.id.unwrap_or(self.main_window)
                };
                let dialog = if matches!(action, Restore) {
                    Dialog::new(
                        owner,
                        Snapshot::from_project(&Project {
                            proxy_interception: Some(InterceptionSettings::default()),
                            ..Project::default()
                        }),
                        None,
                        [true; 3],
                    )
                } else {
                    return self.load_project_settings(owner, async {
                        rfd::AsyncFileDialog::new()
                            .add_filter("Project settings", &["json", "properties"])
                            .pick_file()
                            .await
                            .map(|file| file.path().to_owned())
                    });
                };
                self.settings.project_dialog = Some(dialog);
            }
            Select(index, on) => {
                if let Some(dialog) = &mut self.settings.project_dialog
                    && dialog.available.get(index) == Some(&true)
                    && let Some(field) = dialog.selected.get_mut(index)
                {
                    *field = on;
                }
            }
            Apply => {
                if let Some(dialog) = self.settings.project_dialog.take() {
                    // Complete queued records under their original scope and logging policy.
                    let pending = self.collect_listener_history();
                    let changed = dialog.data.apply(self, dialog.selected);
                    let message = if !changed {
                        "Project settings unchanged."
                    } else if dialog.source.is_none() {
                        "Selected project defaults restored."
                    } else {
                        "Selected project settings loaded."
                    };
                    self.project_notice(message.into());
                    return pending;
                }
            }
            Cancel => self.settings.close_project_settings(),
        }
        Task::none()
    }
}
