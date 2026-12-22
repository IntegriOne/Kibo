//! Stage only edited archive rows. The working editors survive cancellation and I/O errors.
use super::*;
use crate::files::SaveEvent;
use iced::widget::column;
use kibo::proxy::archive_queue::{CopyOptions, EditedCopies};
use std::collections::HashSet;

#[derive(Clone, Copy, Debug)]
pub(crate) enum Export {
    Item,
    Links,
    FrameSelection,
}

impl Queue {
    pub(super) fn stage_copy(
        &self,
        id: usize,
        entry: &kibo::Entry,
        options: CopyOptions,
    ) -> Option<kibo::Entry> {
        options.edited_copy_encoded(
            entry,
            self.draft(id, false)
                .filter(|_| self.changed_http(id, entry, false))
                .map(str::to_owned),
            self.draft(id, true)
                .filter(|_| self.changed_http(id, entry, true))
                .map(str::to_owned),
            self.encodings(id, entry),
        )
    }
}

impl App {
    // Snapshot before opening the picker. The selected row can expire or be
    // replaced while the native file dialog is open.
    pub(crate) fn save_intercept_text_with(
        &self,
        target: Target,
        pick: impl std::future::Future<Output = Option<std::path::PathBuf>> + Send + 'static,
    ) -> Task<M> {
        let Some(bytes) = self.intercept_text_bytes(target) else {
            return Task::none();
        };
        Self::write_editor_export_with("text", pick, move |path| kibo::save_local(path, &bytes))
    }

    pub(super) fn save_live_item(&self, id: u64) -> Task<M> {
        let Some(item) = self.traffic.intercept.live().filter(|item| item.id == id) else {
            return Task::none();
        };
        let Some(current) = self.intercept_bytes(Target::Local(id), false) else {
            return Task::none();
        };
        let (name, request, response) = match item.websocket_frame() {
            Some(WebSocketFrameKind::Binary) => ("websocket-message.bin", current, Vec::new()),
            Some(WebSocketFrameKind::Text) => ("websocket-message.txt", current, Vec::new()),
            None if item.response => (
                "item.txt",
                item.entry.http_encoding[0]
                    .bytes(&item.entry.request)
                    .into_owned(),
                current,
            ),
            None => ("item.txt", current, Vec::new()),
        };
        Self::write_editor_export_with("item", Self::pick_editor_item(name), move |path| {
            kibo::repeater::export_recorded_bytes(path, &request, &response)
        })
    }

    // The file export is a snapshot of the displayed archive copy. It neither
    // formats the message nor commits it to project history.
    fn intercept_item_parts(&self) -> Option<(&str, &str)> {
        if !self.intercept_page() {
            return None;
        }
        let q = &self.traffic.intercept;
        if let Some(row) = q.current_frame() {
            return Some((row.message.text(), ""));
        }
        let id = q.current()?;
        let entry = self.project.entries.get(id)?;
        let request = q.draft(id, false).unwrap_or(&entry.request);
        let response = q.draft(id, true).unwrap_or(&entry.response);
        (!request.is_empty() || !response.is_empty()).then_some((request, response))
    }

    pub(crate) fn intercept_export_action(&self, export: Export) -> Option<M> {
        if !self.intercept_page() {
            return None;
        }
        if let Some(item) = self.traffic.intercept.live() {
            return match export {
                Export::Links => self.traffic.intercept.live_links_command(),
                Export::Item => Some(send(A::LiveSaveItem(item.id))),
                Export::FrameSelection => None,
            };
        }
        let (_, response) = self.intercept_item_parts()?;
        if matches!(export, Export::Links) && response.is_empty() {
            return None;
        }
        if matches!(export, Export::FrameSelection) {
            let row = self.traffic.intercept.current_frame()?;
            if row.editor.is_some() || row.hex.is_some() {
                return None;
            }
        }
        Some(send(A::Export(
            export,
            self.traffic.intercept.pending.revision(),
        )))
    }

    pub(crate) fn intercept_item_actions(&self) -> impl Iterator<Item = (&'static str, M)> + '_ {
        [
            ("Copy links in response", Export::Links),
            ("Save selected text to file", Export::FrameSelection),
            ("Save item", Export::Item),
        ]
        .into_iter()
        .filter_map(|(label, export)| Some((label, self.intercept_export_action(export)?)))
        .chain(
            self.compare_saved_action()
                .map(|cmd| ("Compare with saved copy", cmd)),
        )
        .chain(
            self.traffic
                .intercept
                .live_comparisons()
                .filter(|_| self.intercept_page()),
        )
        .chain(
            self.traffic
                .intercept
                .organizer_command()
                .filter(|_| self.intercept_page())
                .map(|cmd| ("Send to Organizer", cmd)),
        )
        .chain(
            self.traffic
                .intercept
                .site_map_command()
                .filter(|_| self.intercept_page())
                .map(|cmd| ("Add to site map", cmd)),
        )
        .chain(
            self.traffic
                .intercept
                .record_issue_command()
                .filter(|_| self.intercept_page())
                .map(|cmd| ("Record an issue", cmd)),
        )
    }

    pub(super) fn export_intercept_item(&mut self, export: Export, revision: u64) -> Task<M> {
        if self.traffic.intercept.pending.revision() != revision {
            return Task::none();
        }
        self.popup = None;
        let Some(parts) = self.intercept_item_parts() else {
            return Task::none();
        };
        match export {
            Export::FrameSelection => {
                let Some(target @ Target::Frame(_)) = self.traffic.intercept.tool_target() else {
                    return Task::none();
                };
                self.save_intercept_text_with(target, Self::pick_editor_selection())
            }
            Export::Item => {
                if let Some(row) = self.traffic.intercept.current_frame() {
                    let encoding = row.message.encoding();
                    let name = if row.message.frame.opcode == 1 && encoding.is_utf8() {
                        "websocket-message.txt"
                    } else {
                        "websocket-message.bin"
                    };
                    let text = row.message.text().to_owned();
                    return Self::write_editor_export_with(
                        "WebSocket message",
                        Self::pick_editor_item(name),
                        move |path| {
                            kibo::repeater::export_recorded_bytes(path, &encoding.bytes(&text), &[])
                        },
                    );
                }
                let q = &self.traffic.intercept;
                let Some(id) = q.current() else {
                    return Task::none();
                };
                let [request, response] = q.encodings(id, &self.project.entries[id]);
                let request = request.bytes(parts.0).into_owned();
                let response = response.bytes(parts.1).into_owned();
                Self::write_editor_export_with(
                    "item",
                    Self::pick_editor_item("item.txt"),
                    move |path| kibo::repeater::export_recorded_bytes(path, &request, &response),
                )
            }
            Export::Links => {
                let Some(url) = self.intercept_copy_url().filter(|_| !parts.1.is_empty()) else {
                    return Task::none();
                };
                Self::copy_response_links(url, parts.1)
            }
        }
    }

    // Prefer the first edited row in the visible queue, even for interleaved protocols.
    pub(super) fn pending_intercept_edits(&self) -> impl Iterator<Item = (Item, bool)> + '_ {
        let q = &self.traffic.intercept;
        q.pending.rows().iter().copied().filter_map(|item| {
            let response = match item {
                Item::Http(id) => {
                    let entry = self.project.entries.get(id)?;
                    [false, true]
                        .into_iter()
                        .find(|&side| q.changed_http(id, entry, side))?
                }
                Item::Frame(id) if q.saved.get(&id)?.message.edited() => false,
                Item::Frame(_) => return None,
            };
            Some((item, response))
        })
    }

    pub(crate) fn stage_intercept_edits(&self) -> EditedCopies {
        let q = &self.traffic.intercept;
        let options = self.settings.copy_options();
        let mut copies = EditedCopies::default();
        for (item, _) in self.pending_intercept_edits() {
            match item {
                Item::Http(id) => {
                    if self.pending_archive_side(id).is_some() {
                        continue;
                    }
                    let copy = q.stage_copy(id, &self.project.entries[id], options);
                    // A formatting preference can turn an edit back into the original.
                    // Leave the row available for review if no copy reached the snapshot.
                    let Some(entry) = copy else { continue };
                    copies.http.push((id, entry));
                }
                Item::Frame(id) => {
                    if q.saved[&id].pending_hex() {
                        continue;
                    }
                    let (text, info) = q.saved[&id].message.clone().into_draft();
                    copies.frames.push((id, text, info));
                }
            }
        }
        copies
    }

    pub(crate) fn commit_intercept_edits(&mut self, copies: EditedCopies) {
        let first = self.project.entries.len();
        let first_draft = self.project.drafts.is_empty() && !copies.frames.is_empty();
        let saved: HashSet<_> = copies
            .http
            .iter()
            .map(|(id, _)| Item::Http(*id))
            .chain(copies.frames.iter().map(|(id, _, _)| Item::Frame(*id)))
            .collect();
        copies.apply(&mut self.project);
        let q = &mut self.traffic.intercept;
        q.pending.finish_saved(&saved);
        q.edits
            .retain(|&(id, _), _| !saved.contains(&Item::Http(id)));
        q.saved.retain(|&id, _| !saved.contains(&Item::Frame(id)));
        q.search.invalidate();
        if first < self.project.entries.len() {
            self.reset_issue_selection();
            self.archive_added(first..self.project.entries.len());
            self.traffic.inspect = None;
        }
        if first_draft {
            self.load_draft(0);
        }
    }

    pub(super) fn intercept_save_dialog(&self) -> View<'_> {
        let choice = |include| M::ProjectSave(SaveEvent::IncludeEdits(include));
        if let Some(target) = self.pending_archive_input() {
            let message = match target {
                Target::Http(id, false) => format!("Request #{}", id + 1),
                Target::Http(id, true) => format!("Response #{}", id + 1),
                Target::Frame(_) => "A WebSocket message".to_owned(),
                Target::Local(_) => unreachable!("only archive copies can be saved"),
            };
            return column![
                title("Review an unfinished Intercept edit"),
                label(format!("{message} has an unapplied edit. Apply or cancel it, then save the project again to include edited copies.")),
                label("Project only saves the project and leaves all Intercept drafts in memory."),
                row![btn("Cancel", M::Dismiss), space().width(Fill), btn("Project only", choice(false)),
                    primary("Review edit", choice(true))].spacing(8)
            ].width(435).spacing(12).into();
        }
        let mut http = 0;
        let mut frames = 0;
        for (item, _) in self.pending_intercept_edits() {
            match item {
                Item::Http(_) => http += 1,
                Item::Frame(_) => frames += 1,
            }
        }
        column![
            title("Include edits to archived Intercept messages?"),
            label(format!("Edited HTTP exchanges  {http}     WebSocket messages  {frames}")),
            label("Include edits to save HTTP copies in history and WebSocket drafts in Repeater. Saved rows leave the review queue. Original messages are kept."),
            label("Choose Project only to keep pending edits in memory without writing them to the file."),
            (self.live_intercept_edit_count() > 0).then(|| label(
                "Live drafts stay in Intercept with either choice. Right-click a draft and choose Save item to keep a separate copy."
            )),
            row![btn("Cancel", M::Dismiss), space().width(Fill), btn("Project only",choice(false)),
                primary("Include edits",choice(true))].spacing(8)
        ].width(435).spacing(12).into()
    }
}
