//! Clipboard and undo commands on Intercept drafts. Recordings stay unchanged.
use super::*;
use crate::traffic::Event as E;

impl App {
    pub(super) fn live_edit_command(&mut self, id: u64, cmd: Command) -> Task<M> {
        use Command::*;
        let queue = &self.traffic.intercept;
        if !self.intercept_page() || queue.live().is_none_or(|held| held.id != id) {
            return Task::none();
        }
        match cmd {
            SaveItem => self.traffic_event(E::Intercept(
                crate::traffic::intercept::Action::LiveSaveItem(id),
            )),
            Save => self.save_intercept_text_with(Target::Local(id), Self::pick_editor_selection()),
            Copy | Pretty => {
                let M::Copy(text) = queue.live_shortcut("c", matches!(cmd, Pretty)) else {
                    return Task::none();
                };
                iced::clipboard::write(text)
            }
            SelectAll => {
                let action = queue.live_shortcut("a", false);
                let editing = queue.live_editor(id).is_some();
                let task = self.update(action);
                if editing {
                    task.chain(operation::focus("intercept-copy"))
                } else {
                    task
                }
            }
            Cut | Paste | InsertFile | History(_) | EncodeTyping | Convert(_) | Request(_) => {
                let Some(key) = queue
                    .editor_key()
                    .filter(|key| key.target == Target::Local(id))
                else {
                    return Task::none();
                };
                self.intercept_edit_command(key, cmd)
            }
            _ => Task::none(),
        }
    }

    pub(super) fn intercept_edit_command(&mut self, key: InterceptEditor, cmd: Command) -> Task<M> {
        use Command::*;
        if !self.intercept_page() {
            return Task::none();
        }
        if matches!(
            cmd,
            Cut | Paste | PasteAddress | InsertFile | History(_) | Convert(_) | Request(_)
        ) && self.traffic.intercept.editor_key() == Some(key)
            && let Some(task) = self.review_active_field()
        {
            return task;
        }
        let Some((editor, raw)) = self.traffic.intercept.copy_content(key) else {
            return Task::none();
        };
        let cursor = editor.cursor();
        match cmd {
            Request(change) => {
                if self.traffic.intercept.http_editor_key() != Some((key, false)) {
                    return Task::none();
                }
                let result = change
                    .apply(raw)
                    .map_err(String::from)
                    .and_then(|next| self.traffic.intercept.set_http_copy(key, next));
                if let Err(reason) = result {
                    self.status = reason.into();
                }
            }
            Cut => {
                let Some(value) = editor_selection(editor) else {
                    return Task::none();
                };
                let edit =
                    self.traffic_event(E::Intercept(key.target.input(Action::Edit(Edit::Delete))));
                return Task::batch([
                    edit,
                    iced::clipboard::write(value),
                    operation::focus("intercept-copy"),
                ]);
            }
            SelectAll => {
                return self
                    .traffic_event(E::Intercept(key.target.input(Action::SelectAll)))
                    .chain(operation::focus("intercept-copy"));
            }
            History(command) => {
                return self
                    .traffic_event(E::Intercept(key.target.command(command)))
                    .chain(operation::focus("intercept-copy"));
            }
            Paste | PasteAddress | InsertFile => {
                let as_request = matches!(cmd, PasteAddress);
                if as_request && !matches!(key.target, Target::Http(_, false)) {
                    return Task::none();
                }
                let charset = if matches!(cmd, InsertFile) {
                    self.intercept_paste_charset(key.target, raw, cursor)
                } else {
                    None
                };
                let id = Id::unique();
                self.traffic.intercept.pending_paste = Some(id.clone());
                let done = move |result| {
                    M::EditMenu(InterceptPaste {
                        key,
                        id: id.clone(),
                        cursor,
                        as_request,
                        result,
                    })
                };
                if matches!(cmd, Paste | PasteAddress) {
                    return iced::clipboard::read().map(move |text| done(text.map(Ok)));
                }
                let picker = async {
                    rfd::AsyncFileDialog::new()
                        .set_title("Paste text from file")
                        .pick_file()
                        .await
                        .map(|file| file.path().to_owned())
                };
                return Task::perform(read_editor_file(picker, charset), done);
            }
            EncodeTyping => self.traffic.intercept.toggle_copy_typing(key),
            Convert((name, transform)) => {
                let Some(value) = editor_selection(editor) else {
                    return Task::none();
                };
                let Some(replacement) = transform(&value) else {
                    self.status = format!("{name} failed. Check the selected text.");
                    return Task::none();
                };
                self.traffic
                    .intercept
                    .replace_editor_selection(key, cursor, &value, replacement);
            }
            _ => return Task::none(),
        }
        operation::focus("intercept-copy")
    }

    pub(super) fn finish_intercept_paste(
        &mut self,
        key: InterceptEditor,
        id: Id,
        cursor: text_editor::Cursor,
        as_request: bool,
        result: Option<Result<String, String>>,
    ) -> Task<M> {
        if !self.intercept_page() || self.popup.is_some() {
            return Task::none();
        }
        let queue = &mut self.traffic.intercept;
        if queue
            .pending_paste
            .take_if(|pending| *pending == id)
            .is_none()
            || !queue
                .copy_content(key)
                .is_some_and(|(editor, _)| editor.cursor() == cursor)
        {
            return Task::none();
        }
        if let Some(task) = self.review_active_field() {
            return task;
        }
        let queue = &mut self.traffic.intercept;
        if as_request {
            let Target::Http(_, false) = key.target else {
                return Task::none();
            };
            if let Some((mut request, origin)) = result
                .and_then(Result::ok)
                .and_then(|value| kibo::repeater::request_from_address(&value))
            {
                // Saved copies have no separate origin field in their undo state.
                // Store an absolute target so saving the copy retains the pasted origin.
                request.insert_str("GET ".len(), &origin);
                if let Err(reason) = queue.set_http_copy(key, request) {
                    self.status = reason.into();
                }
            } else {
                self.status = "The clipboard does not hold a host or an HTTP(S) URL.".into();
            }
            return operation::focus("intercept-copy");
        }
        match result {
            Some(Ok(value)) if !value.is_empty() => {
                let paste = Action::Edit(Edit::Paste(value.into()));
                return self
                    .traffic_event(E::Intercept(key.target.input(paste)))
                    .chain(operation::focus("intercept-copy"));
            }
            Some(Err(error)) => self.status = format!("Could not read the file: {error}"),
            _ => {}
        }
        operation::focus("intercept-copy")
    }
}
