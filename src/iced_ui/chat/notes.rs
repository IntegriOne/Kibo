//! Shared notes are separate from chat logs. Opening the notes page never sends them to a provider.
use super::*;
use crate::{View, widgets::*};
use iced::{
    Fill,
    widget::{checkbox, column, row, scrollable},
};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Scope {
    #[default]
    Notes,
    User,
    Shared,
}

#[derive(Default, Clone, Serialize, Deserialize)]
pub(crate) struct Notes {
    disabled: bool,
    items: Vec<String>,
}
#[derive(Default)]
pub(super) struct Editor {
    scope: Scope,
    data: Option<Notes>,
    draft: String,
    editing: Option<usize>,
    pending: Option<Arc<()>>,
    error: Option<&'static str>,
}
#[derive(Clone)]
pub(crate) enum Event {
    Open(Scope),
    Change(String),
    Edit(usize),
    Add,
    Remove(usize),
    Insert(usize),
    Enable(bool),
    Loaded(Arc<()>, Result<Notes, &'static str>),
}
fn evt(e: Event) -> M {
    msg(Action::Notes(e))
}
const IO_ERROR: &str = "Could not read or save notes. The existing file has been preserved.";
const LIMIT: usize = 1024 * 1024;
fn store(path: PathBuf, update: Option<Notes>) -> Result<Notes, &'static str> {
    if let Some(mut notes) = update {
        let mut text = String::from("# Kibo notes\n");
        if notes.disabled {
            text.push_str("<!-- disabled -->\n");
        }
        for note in &mut notes.items {
            if note.contains('\r') {
                *note = note.replace("\r\n", "\n").replace('\r', "\n");
            }
            if library::sensitive(note) {
                return Err(IO_ERROR);
            }
            text.push_str("- ");
            text.push_str(&note.replace('\n', "\n  "));
            text.push('\n');
        }
        if text.len() > LIMIT {
            return Err("Notes exceed 1 MiB.");
        }
        home::atomic(&path, text.as_bytes()).map_err(|_| IO_ERROR)?;
        return Ok(notes);
    }
    if !path.try_exists().map_err(|_| IO_ERROR)? {
        return Ok(Notes::default());
    }
    let text = home::read_text(&path, LIMIT).map_err(|_| IO_ERROR)?;
    let text = crate::platform::plain_text(&text);
    let mut lines = text.lines();
    if !matches!(lines.next(), Some("# Kibo notes" | "# Open Suite notes")) {
        return Err(IO_ERROR);
    }
    let mut notes = Notes::default();
    for line in lines {
        if line == "<!-- disabled -->" {
            notes.disabled = true;
        } else if let Some(value) = line.strip_prefix("- ") {
            notes.items.push(value.into());
        } else if let Some(part) = line.strip_prefix("  ") {
            let item = notes.items.last_mut().ok_or(IO_ERROR)?;
            item.push('\n');
            item.push_str(part);
        } else {
            return Err(IO_ERROR);
        }
    }
    if notes.items.iter().any(|item| library::sensitive(item)) {
        return Err(IO_ERROR);
    }
    Ok(notes)
}

fn memory_path(base: &home::Home, scope: Scope) -> PathBuf {
    match scope {
        Scope::Notes => base.agents.join("memory/NOTES.md"),
        Scope::User => base.agents.join("memory/USER.md"),
        Scope::Shared => base.agents.join("memory/MEMORY.md"),
    }
}

fn migrate_user(base: &home::Home) -> Result<(), &'static str> {
    let old = base.legacy.with_file_name("user.notes.json");
    let path = memory_path(base, Scope::User);
    if !path.try_exists().map_err(|_| IO_ERROR)? && old.try_exists().map_err(|_| IO_ERROR)? {
        let data = home::read_text(&old, LIMIT).map_err(|_| IO_ERROR)?;
        store(
            path,
            Some(serde_json::from_str(&data).map_err(|_| IO_ERROR)?),
        )?;
    }
    Ok(())
}

pub(super) fn migrate(
    base: &home::Home,
    sources: &[home::LegacySource],
) -> Result<(), &'static str> {
    migrate_user(base)?;
    let marker = base.agents.join("memory/.global-notes-v1");
    if marker.try_exists().map_err(|_| IO_ERROR)? {
        return Ok(());
    }
    let path = memory_path(base, Scope::Notes);
    let mut merged = store(path.clone(), None)?;
    let mut changed = false;
    for source in sources {
        let markdown = source.project.join("memory/MEMORY.md");
        let old = source.legacy.with_extension("notes.json");
        let notes: Notes = if markdown.try_exists().map_err(|_| IO_ERROR)? {
            store(markdown, None)?
        } else if old.try_exists().map_err(|_| IO_ERROR)? {
            serde_json::from_str(&home::read_text(&old, LIMIT).map_err(|_| IO_ERROR)?)
                .map_err(|_| IO_ERROR)?
        } else {
            continue;
        };
        changed |= notes.disabled && !merged.disabled;
        merged.disabled |= notes.disabled;
        for item in notes.items {
            if !merged.items.contains(&item) {
                merged.items.push(item);
                changed = true;
            }
        }
    }
    if changed {
        store(path, Some(merged))?;
    }
    home::atomic(&marker, b"1").map_err(|_| IO_ERROR)
}

pub(super) fn read_notes_sync(home: &home::Home, scope: Scope) -> Result<Notes, &'static str> {
    home.prepare().map_err(|_| IO_ERROR)?;
    if scope == Scope::User {
        migrate_user(home)?;
    }
    store(memory_path(home, scope), None)
}

pub(super) fn prompt_memory_section(home: &home::Home) -> String {
    let mut sections = Vec::new();
    for (scope, label) in [
        (Scope::User, "User profile (USER.md)"),
        (Scope::Shared, "Shared memory (MEMORY.md)"),
        // Personal notes are inserted by the user, never implicitly sent across chats.
    ] {
        let Ok(notes) = read_notes_sync(home, scope) else {
            continue;
        };
        if notes.disabled || notes.items.is_empty() {
            continue;
        }
        let mut block = format!("### {label}\n");
        for item in notes.items.iter().take(20) {
            if !library::sensitive(item) {
                block.push_str("- ");
                block.push_str(item);
                block.push('\n');
            }
        }
        sections.push(block);
    }
    sections.join("\n")
}

impl State {
    pub(super) fn notes_event(&mut self, e: Event, project: Option<&std::path::Path>) -> Task<M> {
        let editor = &mut self.notes;
        let s = &mut self.sessions[self.index];
        if let Event::Loaded(id, result) = e {
            if editor.pending.as_ref().is_some_and(|p| Arc::ptr_eq(&id, p)) {
                editor.pending = None;
                match result {
                    Ok(notes) => {
                        editor.data = Some(notes);
                        editor.draft.clear();
                        editor.editing = None;
                        editor.error = None;
                    }
                    Err(e) => editor.error = Some(e),
                }
            }
            return Task::none();
        }
        if editor.pending.is_some() {
            return Task::none();
        }
        let write = if let Event::Open(scope) = e {
            self.page = Page::Notes;
            *editor = Editor {
                scope,
                ..Default::default()
            };
            None
        } else {
            let Some(notes) = &editor.data else {
                return Task::none();
            };
            match e {
                Event::Change(text) => {
                    editor.draft = text.chars().take(2048).collect();
                    return Task::none();
                }
                Event::Edit(i) if !notes.disabled && i < notes.items.len() => {
                    editor.editing = Some(i);
                    editor.draft = notes.items[i].clone();
                    return Task::none();
                }
                Event::Insert(i)
                    if !notes.disabled && i < notes.items.len() && s.pending.is_none() =>
                {
                    s.append(&notes.items[i]);
                    self.page = Page::Chat;
                    return Task::none();
                }
                _ => {}
            }
            let mut next = notes.clone();
            match e {
                Event::Remove(i) if i < next.items.len() => {
                    next.items.remove(i);
                }
                Event::Enable(enabled) => next.disabled = !enabled,
                Event::Add if !next.disabled => {
                    let text = editor.draft.trim();
                    if text.is_empty() || library::sensitive(text) || s.contains_key(text) {
                        editor.error = Some("Enter a non-sensitive note.");
                        return Task::none();
                    }
                    if let Some(i) = editor.editing {
                        if let Some(item) = next.items.get_mut(i) {
                            *item = text.to_owned()
                        }
                    } else if !next.items.iter().any(|item| item == text) {
                        next.items.push(text.to_owned());
                    }
                }
                _ => return Task::none(),
            }
            Some(next)
        };
        let Some(base) = self
            .storage
            .home
            .clone()
            .or_else(|| home::Home::for_project(project))
        else {
            editor.error = Some(IO_ERROR);
            return Task::none();
        };
        let path = memory_path(&base, editor.scope);
        let token = Arc::new(());
        editor.pending = Some(token.clone());
        Task::perform(
            crate::workers::run(move || {
                base.prepare().map_err(|_| IO_ERROR)?;
                migrate_user(&base)?;
                store(path, write)
            }),
            move |result| evt(Event::Loaded(token.clone(), result.and_then(|r| r))),
        )
    }
}
pub(super) fn scope_tabs(current: Option<Scope>) -> View<'static> {
    let mut tabs = row![].spacing(4);
    for (scope, name) in [
        (Scope::Notes, "Global notes"),
        (Scope::User, "User notes"),
        (Scope::Shared, "Shared memory"),
    ] {
        let selected = current == Some(scope);
        let caption = if selected {
            bold(name).tone(ACCENT)
        } else {
            label(name)
        };
        tabs = tabs.push(
            control(
                caption.size(13),
                evt(Event::Open(scope)),
                if selected { SELECTED } else { HEAD },
            )
            .padding([6, 8]),
        );
    }
    tabs.wrap().into()
}

impl Editor {
    pub(super) fn view(&self) -> View<'_> {
        let mut body =
            column![
            btn("Back to library", msg(Action::Page(Page::Library))),
            title(match self.scope {
                Scope::Notes => "Notes for all chats",
                Scope::User => "User preferences",
                Scope::Shared => "Notes for all projects",
            }).size(20),
            scope_tabs(Some(self.scope)),
            label(if self.scope == Scope::Notes {
                "Saved on this device. Insert a note into a draft to share it with your provider."
            } else {
                "When enabled, these preferences are included in agent chats on this device."
            })
                .size(13).tone(super::view::MUTED),
        ]
            .spacing(10);
        if let Some(error) = self.error {
            body = body.push(label(error))
        }
        if self.pending.is_some() {
            body = body.push(label("Working..."))
        } else if let Some(notes) = &self.data {
            body = body.push(
                checkbox(!notes.disabled)
                    .label("Enable notes")
                    .on_toggle(|v| evt(Event::Enable(v))),
            );
            if !notes.disabled {
                body = body
                    .push(
                        field("Write a note", &self.draft, |v| evt(Event::Change(v)))
                            .on_submit(evt(Event::Add)),
                    )
                    .push(btn(
                        if self.editing.is_some() {
                            "Save changes"
                        } else {
                            "Add note"
                        },
                        evt(Event::Add),
                    ));
                for (i, item) in notes.items.iter().enumerate() {
                    let controls = row![
                        btn("Insert", evt(Event::Insert(i))),
                        btn("Edit", evt(Event::Edit(i))),
                        btn("Delete", evt(Event::Remove(i)))
                    ]
                    .spacing(6);
                    body = body.push(super::view::panel(
                        column![label(item).size(14).line_height(1.45), controls].spacing(8),
                    ));
                }
            }
        }
        scrollable(body.width(Fill)).height(Fill).into()
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notes_round_trip_mixed_endings_and_literal_escapes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notes été.md");
        std::fs::write(
            &path,
            "\u{feff}# Open Suite notes\r\n- C:\\temp\\new\r  café\n",
        )
        .unwrap();
        let mut notes = store(path.clone(), None).unwrap();
        assert_eq!(notes.items, ["C:\\temp\\new\ncafé"]);
        notes.items.push("one\r\ntwo\rthree".into());
        let saved = store(path.clone(), Some(notes)).unwrap();
        assert_eq!(saved.items[1], "one\ntwo\nthree");
        assert_eq!(store(path, None).unwrap().items, saved.items);
    }

    #[test]
    fn independent_note_files_preserve_corrupt_data() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.md");
        store(
            path.clone(),
            Some(Notes {
                items: vec!["Notes".into()],
                disabled: false,
            }),
        )
        .unwrap();
        assert_eq!(store(path.clone(), None).unwrap().items, ["Notes"]);
        assert!(
            store(dir.path().join("b.md"), None)
                .unwrap()
                .items
                .is_empty()
        );
        std::fs::write(&path, b"{").unwrap();
        assert!(store(path.clone(), None).is_err());
        assert_eq!(std::fs::read(path).unwrap(), b"{");
    }
}
