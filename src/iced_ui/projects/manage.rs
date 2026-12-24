//! Project menu actions. A copy never becomes the active document.
use super::*;
use crate::{FileAction, widgets::*};
#[cfg(test)]
mod tests;
use iced::{
    Fill,
    widget::{column, *},
};

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Options {
    scoped: bool,
    history: bool,
    frames: bool,
    notes: bool,
    findings: bool,
    drafts: bool,
    utilities: bool,
    interactions: bool,
}
impl Default for Options {
    fn default() -> Self {
        Self {
            scoped: false,
            history: true,
            frames: true,
            notes: true,
            findings: true,
            drafts: true,
            utilities: true,
            interactions: true,
        }
    }
}

impl Options {
    pub(super) fn backup(p: &Project, scoped: bool) -> Project {
        Self {
            scoped,
            ..Self::default()
        }
        .snapshot(p)
    }

    fn includes(&self, p: &Project, e: &kibo::Entry) -> bool {
        self.history && (!self.scoped || p.scope.contains(&e.url))
    }

    /// Frame annotations use capture positions, so remap both the data and its keys.
    fn snapshot(&self, p: &Project) -> Project {
        let mut result = Project {
            scope: p.scope.clone(),
            scope_advanced: p.scope_advanced,
            match_rules: p.match_rules.clone(),
            response_modifiers: p.response_modifiers,
            tls_passthrough: p.tls_passthrough.clone(),
            tls_passthrough_auto_add: p.tls_passthrough_auto_add,
            upstream_proxies: p.upstream_proxies.clone(),
            dns: p.dns.clone(),
            history_columns: p.history_columns.clone(),
            proxy_history: p.proxy_history.clone(),
            proxy_logging: p.proxy_logging,
            proxy_http: p.proxy_http,
            proxy_interception: p.proxy_interception.clone(),
            websocket_history: p.websocket_history.clone(),
            websocket_filter_off: p.websocket_filter_off,
            ..Default::default()
        };
        for (i, entry) in p
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| self.includes(p, e))
        {
            let mut saved = entry.clone();
            if !self.frames {
                saved.frames.clear();
            }
            if !self.notes {
                saved.annotation = None;
                saved.highlight = None;
            }
            if self.frames
                && self.notes
                && let Some(reviews) = p.frame_reviews.get(&i)
            {
                result
                    .frame_reviews
                    .insert(result.entries.len(), reviews.clone());
            }
            result.entries.push(saved);
        }
        if !self.scoped {
            if self.notes && self.history {
                result
                    .organizer_collections
                    .clone_from(&p.organizer_collections);
                result.organizer_copies.clone_from(&p.organizer_copies);
            }
            if self.history {
                result.intruder_tabs.clone_from(&p.intruder_tabs);
                result.intruder_counter = p.intruder_counter;
                result.intruder_results.clone_from(&p.intruder_results);
                result.tasks.clone_from(&p.tasks);
                result.task_counter = p.task_counter;
            }
            if self.findings {
                result.issues.clone_from(&p.issues);
                result.header_audit.clone_from(&p.header_audit);
            }
            if self.drafts {
                result.drafts.clone_from(&p.drafts);
                result.draft_info.clone_from(&p.draft_info);
                result.draft_counter = p.draft_counter;
                if !self.history {
                    for tab in &mut result.draft_info {
                        let source = tab.source.take();
                        if !tab.websocket && tab.target_origin.is_none() {
                            // Preserve the destination, not the omitted exchange or its path.
                            tab.target_origin = source
                                .and_then(|i| p.entries.get(i))
                                .filter(|entry| matches!(entry.url.scheme(), "http" | "https"))
                                .map(kibo::Entry::origin);
                        }
                    }
                }
            }
            if self.utilities {
                result.comparer_items.clone_from(&p.comparer_items);
                result.decoder_input.clone_from(&p.decoder_input);
                result.decoder_hex = p.decoder_hex;
                result.decoder_chain.clone_from(&p.decoder_chain);
            }
            if self.interactions {
                result.interactions.clone_from(&p.interactions);
            }
        }
        result
    }
    fn write(&self, p: &Project, path: &Path) -> kibo::Result<()> {
        if *self == Self::default() {
            p.create(path)
        } else {
            self.snapshot(p).create(path)
        }
    }
}

#[derive(Default)]
pub(super) struct Dialog {
    options: Options,
    name: String,
    error: String,
}

#[derive(Debug, Clone)]
pub enum Action {
    Change(Options),
    Choose,
    Name(String),
    Rename,
}
use self::Action as A;
fn send(action: A) -> M {
    M::Project(E::Manage(action))
}

impl State {
    fn new_name(&self) -> kibo::Result<PathBuf> {
        let path = self
            .current
            .as_ref()
            .ok_or("Save the project before renaming it.")?;
        let name = self.manage.name.trim();
        if name.is_empty()
            || matches!(name, "." | "..")
            || name.contains(['/', '\\', ':', '*', '?', '"', '<', '>', '|'])
            || name.chars().any(char::is_control)
            || name.ends_with('.')
        {
            return Err("Enter a file name without a directory or special characters.".into());
        }
        let mut target = path.with_file_name(name);
        if !target
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("osrust"))
        {
            target = path.with_file_name(format!("{name}.osrust"));
        }
        Ok(target)
    }

    fn copy_dialog(&self) -> Option<PathBuf> {
        let mut dlg = crate::outputs::PROJECTS
            .dialog()
            .set_title("Save a new plaintext project copy")
            .add_filter("Kibo", &["osrust"]);
        if let Some(path) = &self.current
            && let Some(parent) = path.parent()
        {
            dlg = dlg.set_directory(parent);
        }
        let stem = self
            .current
            .as_ref()
            .and_then(|p| p.file_stem())
            .and_then(|n| n.to_str())
            .unwrap_or("workspace");
        let mut file = dlg
            .set_file_name(format!("{stem}-copy.osrust"))
            .save_file()?;
        if file.extension().is_none() {
            file.set_extension("osrust");
        }
        Some(file)
    }
}

impl App {
    pub(crate) fn begin_manage(&mut self) -> Task<M> {
        self.projects.manage = Dialog::default();
        if self.popup == Some(Popup::RenameProject) && self.projects.current.is_some() {
            self.projects.manage.name = self.name.clone();
            return operation::focus("project-rename");
        }
        Task::none()
    }

    fn rename_project(&mut self) -> kibo::Result<()> {
        let target = self.projects.new_name()?;
        let current = self
            .projects
            .current
            .as_ref()
            .ok_or("No current project file.")?;
        if &target == current {
            return Ok(());
        }
        if target.try_exists()? {
            return Err("A file with this name already exists.".into());
        }
        if !current.symlink_metadata()?.is_file() {
            return Err("The current project is not a regular file.".into());
        }
        // Both paths are in the same directory. A hard link never overwrites a
        // competing file, even if it appeared after the existence check.
        std::fs::hard_link(current, &target)?;
        std::fs::remove_file(current)
            .map_err(|e| format!("Both names still exist. Could not remove the old name. {e}"))?;
        self.name = target
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        self.projects.record(&target);
        self.status = "Project renamed".into();
        Ok(())
    }

    pub(super) fn manage_project(&mut self, action: Action) -> Task<M> {
        let result = match (self.popup, action) {
            (Some(Popup::RenameProject), A::Name(s)) => {
                self.projects.manage.name = s;
                self.projects.manage.error.clear();
                return Task::none();
            }
            (Some(Popup::RenameProject), A::Rename) => self.rename_project(),
            (Some(Popup::CopyProject), A::Change(value)) => {
                self.projects.manage.options = value;
                self.projects.manage.error.clear();
                return Task::none();
            }
            (Some(Popup::CopyProject), A::Choose) => {
                let Some(file) = self.projects.copy_dialog() else {
                    return Task::none();
                };
                if file.exists() {
                    Err("Choose a new file name for the copy.".into())
                } else {
                    self.projects
                        .manage
                        .options
                        .write(&self.project, &file)
                        .map(|()| {
                            self.status = format!("Saved copy to {}", file.display());
                        })
                }
            }
            _ => return Task::none(),
        };
        match result {
            Ok(()) => self.popup = None,
            Err(e) => {
                self.projects.manage.error = e.to_string();
                self.events.record(Activity::FileActionFailed);
            }
        }
        Task::none()
    }

    pub(crate) fn project_options(&self, popup: Popup) -> View<'_> {
        let dialog = &self.projects.manage;
        let options = dialog.options;
        let mut form = column![].spacing(9);
        let (button, action) = if popup == Popup::RenameProject {
            if self.projects.current.is_none() {
                return column![
                    label("Save this session to a project file before renaming it."),
                    row![
                        space().width(Fill),
                        btn("Cancel", M::Dismiss),
                        primary("Save as...", M::File(FileAction::SaveAs))
                    ]
                    .spacing(8)
                ]
                .spacing(15)
                .into();
            }
            form = form.push(label("New project name:")).push(
                field("Name", &dialog.name, |s| send(A::Name(s)))
                    .id("project-rename")
                    .on_submit(send(A::Rename)),
            );
            ("Rename", A::Rename)
        } else {
            let check =
                |name: &'static str, enabled: bool, field: fn(&mut Options) -> &mut bool| {
                    let mut values = options;
                    let checked = enabled && *field(&mut values);
                    let mut c = checkbox(checked).label(name).size(16).text_size(14);
                    if enabled {
                        c = c.on_toggle(move |v| {
                            let mut values = options;
                            *field(&mut values) = v;
                            send(A::Change(values))
                        });
                    }
                    c
                };
            let count = self
                .project
                .entries
                .iter()
                .filter(|e| options.includes(&self.project, e))
                .count();
            form=form.push(label("Select the contents of the copy."))
                .push(check("Save in-scope items only",true,|o|&mut o.scoped))
                .push(bold(format!("History from these tools ({count} exchanges)")))
                .push(check("Imported HTTP history",true,|o|&mut o.history))
                .push(check("WebSocket messages",options.history,|o|&mut o.frames))
                .push(check("Organizer notes, highlights and message annotations",options.history,|o|&mut o.notes))
                .push(hline())
                .push(check("Findings and dashboard observations",!options.scoped,|o|&mut o.findings))
                .push(check("Repeater drafts",!options.scoped,|o|&mut o.drafts))
                .push(check("Decoder input and Comparer items",!options.scoped,|o|&mut o.utilities))
                .push(check("Imported Collaborator interactions",!options.scoped,|o|&mut o.interactions))
                .push(label("Copies include scope rules. Scoped copies omit data without a reliable exchange link. Saved messages may contain sensitive data.").size(13));
            ("Choose file...", A::Choose)
        };
        if !dialog.error.is_empty() {
            form = form.push(label(&dialog.error).tone(SEVERITIES[0]));
        }
        form.push(
            row![
                space().width(Fill),
                btn("Cancel", M::Dismiss),
                primary(button, send(action))
            ]
            .spacing(8),
        )
        .into()
    }
}
