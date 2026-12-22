//! Resolve the current message when a local tool is invoked. Keep clipboard
//! selection and document rendering separate from byte-preserving transfers.
use super::*;
use crate::{edit_menu::Menu as EditorMenu, traffic::Destination};

impl Queue {
    pub(super) fn live_comparisons(&self) -> impl Iterator<Item = (&'static str, M)> {
        let live = self.live().filter(|item| item.is_pending());
        let intercepted =
            live.filter(|item| item.before_rules().is_some() && self.live_change(item).is_some());
        let request = live.filter(|item| item.has_request_comparison());
        intercepted
            .map(|item| {
                (
                    "Compare with intercepted message",
                    send(A::CompareIntercepted(item.id)),
                )
            })
            .into_iter()
            .chain(request.map(|item| {
                (
                    "Compare request with original",
                    send(A::CompareRelatedRequest(item.id)),
                )
            }))
    }

    pub(super) fn http_target(&self) -> Option<(Target, u64)> {
        let InterceptEditor { target, revision } = self.tool_key()?;
        match target {
            Target::Frame(_) => return None,
            Target::Local(_) => {
                let held = self.live()?;
                if !held.is_pending() || held.websocket_frame().is_some() {
                    return None;
                }
            }
            _ => {}
        }
        Some((target, revision))
    }

    pub(crate) fn organizer_command(&self) -> Option<M> {
        let (target, revision) = self.http_target()?;
        Some(send(A::Organize(target, revision)))
    }

    pub(crate) fn compare_side_command(&self, response: bool) -> Option<M> {
        let (target, revision) = self.http_target()?;
        if let Target::Local(_) = target {
            let item = self.live()?;
            if !item.is_pending() || (response && !item.response) {
                return None;
            }
        }
        Some(send(A::CompareSide {
            target,
            revision,
            response,
        }))
    }

    pub(crate) fn site_map_command(&self) -> Option<M> {
        let (target, revision) = self.http_target()?;
        Some(send(A::AddToSiteMap(target, revision)))
    }

    pub(crate) fn intruder_command(&self) -> M {
        let Some((target, revision)) = self.http_target() else {
            return M::Ignore;
        };
        send(A::ToIntruder(target, revision))
    }

    pub(crate) fn tool_target(&self) -> Option<Target> {
        if let Some(item) = self.live() {
            return Some(Target::Local(item.id));
        }
        match self.pending.current()? {
            Item::Frame(id) => Some(Target::Frame(id)),
            Item::Http(id) => Some(Target::Http(id, self.pending.is_response(id))),
        }
    }
}

impl App {
    // Whole-exchange snapshots need both sides, even when the editor is
    // showing a preview and the unfinished form is parked on the other side.
    pub(super) fn review_snapshot_field(&mut self, action: &A) -> Option<Task<M>> {
        if !self.intercept_page() {
            return None;
        }
        let queue = &self.traffic.intercept;
        let (target, revision) = match *action {
            A::Organize(target, revision)
            | A::AddToSiteMap(target, revision)
            | A::Issue(manual_issue::Event::Open(target, revision)) => (target, revision),
            A::Export(Export::Item | Export::Links, revision) if queue.live().is_none() => {
                (queue.tool_target()?, revision)
            }
            _ => return None,
        };
        if queue.tool_key() != Some(InterceptEditor { target, revision }) {
            return None;
        }
        match target {
            Target::Http(id, _) => {
                let side = self.pending_archive_side(id)?;
                Some(self.review_archive_input(Target::Http(id, side)))
            }
            Target::Frame(_) if self.archive_input_pending(target) => {
                Some(self.review_archive_input(target))
            }
            Target::Local(id) => self.review_pending_field(id),
            _ => None,
        }
    }

    // The response pane also sends the request. A newer queue selection
    // must never turn a delayed shortcut into a copy of another exchange.
    pub(super) fn archive_request_draft(&mut self, id: usize, revision: u64) -> Task<M> {
        let queue = &self.traffic.intercept;
        if !self.intercept_page()
            || queue.current() != Some(id)
            || queue.pending.revision() != revision
        {
            return Task::none();
        }
        if self.archive_input_pending(Target::Http(id, false)) {
            return self.review_archive_input(Target::Http(id, false));
        }
        let Some(entry) = self.project.entries.get(id) else {
            return Task::none();
        };
        let request = queue.draft(id, false);
        let origin = request.and_then(|raw| {
            let summary = HttpSummary::new(entry, Some(raw), None);
            (summary.url.origin() != entry.url.origin())
                .then(|| summary.url.origin().ascii_serialization())
        });
        let (text, encoding) = queue
            .http_encoding(id, entry, false)
            .editor_copy(request.unwrap_or(&entry.request));
        self.receive_http_draft(text, encoding, Some(id), origin);
        operation::focus("draft-editor")
    }

    pub(super) fn send_intercept_side(
        &mut self,
        target: Target,
        revision: u64,
        response: bool,
    ) -> Task<M> {
        let queue = &self.traffic.intercept;
        if !self.intercept_page() || queue.http_target() != Some((target, revision)) {
            return Task::none();
        }
        // A paused response owns its related request. Never resolve that
        // request via the history selection or another row with the same URL.
        let bytes = match target {
            Target::Http(id, _) => {
                if self.archive_input_pending(Target::Http(id, response)) {
                    return self.review_archive_input(Target::Http(id, response));
                }
                self.saved_http_bytes(id, response, false)
            }
            Target::Local(id) => {
                let Some(item) = queue
                    .live()
                    .filter(|item| item.is_pending() && item.websocket_frame().is_none())
                else {
                    return Task::none();
                };
                if item.response == response {
                    if let Some(task) = self.review_pending_field(id) {
                        return task;
                    }
                    self.intercept_bytes(target, false)
                } else if !response {
                    Some(item.entry.recorded_http_bytes(false).into_owned())
                } else {
                    None
                }
            }
            _ => return Task::none(),
        };
        let Some(bytes) = bytes.filter(|data| !data.is_empty()) else {
            self.status = "No message is available on that side of the exchange.".into();
            return Task::none();
        };
        self.send_tool_bytes(bytes, Destination::Comparer(None))
    }

    pub(super) fn intercept_snapshot(&self, target: Target, revision: u64) -> Option<kibo::Entry> {
        let queue = &self.traffic.intercept;
        if !self.intercept_page() || queue.http_target() != Some((target, revision)) {
            return None;
        }
        let snapshot = match target {
            Target::Http(id, _) => {
                let entry = self.project.entries.get(id)?;
                let request = queue.draft(id, false);
                let reply = queue.draft(id, true);
                HttpSummary::new(entry, request, reply).snapshot(
                    request.unwrap_or(&entry.request),
                    reply.unwrap_or(&entry.response),
                    queue.encodings(id, entry),
                )
            }
            Target::Local(id) => {
                let item = queue
                    .live()
                    .filter(|item| item.websocket_frame().is_none())?;
                let mut encodings = item.entry.http_encoding;
                let side = usize::from(item.response);
                let original;
                let current = if let Some(draft) = queue.live_edits.get(&id) {
                    encodings[side] = draft.encoding;
                    draft.raw.as_str()
                } else {
                    original = item.live_text();
                    &original
                };
                let (request, response) = if item.response {
                    (item.entry.request.as_str(), current)
                } else {
                    (current, "")
                };
                queue
                    .live_summary(item)
                    .snapshot(request, response, encodings)
            }
            _ => return None,
        };
        (!snapshot.request.is_empty()).then_some(snapshot)
    }

    pub(super) fn add_intercept_to_site_map(&mut self, target: Target, revision: u64) -> Task<M> {
        self.popup = None;
        let Some(entry) = self.intercept_snapshot(target, revision) else {
            self.status = "The selected HTTP request is no longer available.".into();
            return Task::none();
        };
        self.record_site_map_item(entry)
    }

    pub(super) fn organize_intercept(&mut self, target: Target, revision: u64) {
        self.popup = None;
        let Some(mut copy) = self.intercept_snapshot(target, revision) else {
            self.status = "The selected HTTP request is no longer available.".into();
            return;
        };
        copy.annotation = Some(crate::traffic::organizer::bookmark(Tab::Proxy));
        self.project.organizer_copies.push(copy);
        self.traffic.organizer.show_inbox_copies();
        self.mark_dirty();
        self.status = "Saved a copy in Organizer · Inbox · Intercept copies.".into();
    }

    pub(crate) fn tool_command(&self, menu: EditorMenu, dest: Destination) -> M {
        if self.intercept_page() && !matches!(dest, Destination::Copy) {
            let queue = &self.traffic.intercept;
            match menu {
                EditorMenu::Archive(key, _) if queue.editor_key() == Some(key) => {
                    return send(A::Transfer(key, dest));
                }
                EditorMenu::Saved(side) => {
                    return queue
                        .tool_key()
                        .filter(|key| matches!(key.target, Target::Http(_, shown) if side == shown))
                        .map_or(M::Ignore, |key| send(A::Transfer(key, dest)));
                }
                EditorMenu::Archive(..) => return M::Ignore,
                _ => {}
            }
        }
        M::Traffic(E::Send(menu, dest))
    }

    pub(crate) fn tool_bytes(&self, menu: EditorMenu) -> Option<Vec<u8>> {
        let queue = &self.traffic.intercept;
        let bytes = match menu {
            EditorMenu::Frame(key) => {
                let frame = self.project.frame(key).filter(|f| f.has_payload())?;
                Some(frame.encoding.bytes(&frame.data).into_owned())
            }
            EditorMenu::Archive(key, _) => {
                queue.copy_content(key)?;
                self.intercept_bytes(key.target, false)
            }
            EditorMenu::Draft if !self.socket_tab() => {
                let (request, _) = self.editor_item_parts(menu)?;
                Some(
                    self.request_encoding(self.draft)
                        .bytes(request)
                        .into_owned(),
                )
            }
            EditorMenu::Saved(side) => {
                if self.intercept_page() {
                    self.saved_http_bytes(self.message_selection()?, side, false)
                } else {
                    let (text, encoding) = self.displayed_http(side)?;
                    Some(encoding.bytes(text).into_owned())
                }
            }
            _ => self.menu_text(menu, true).map(String::into_bytes),
        }?;
        (!bytes.is_empty()).then_some(bytes)
    }

    fn saved_http_bytes(&self, id: usize, side: bool, original: bool) -> Option<Vec<u8>> {
        let entry = self.project.entries.get(id)?;
        let queue = &self.traffic.intercept;
        if original && let Some((text, encoding)) = entry.original_http(side) {
            return Some(encoding.bytes(text).into_owned());
        }
        if !original && let Some(text) = queue.draft(id, side) {
            return Some(
                queue
                    .http_encoding(id, entry, side)
                    .bytes(text)
                    .into_owned(),
            );
        }
        Some(entry.recorded_http_bytes(side).into_owned())
    }

    pub(super) fn intercept_bytes(&self, target: Target, original: bool) -> Option<Vec<u8>> {
        let queue = &self.traffic.intercept;
        if !self.intercept_page() || queue.tool_target() != Some(target) {
            return None;
        }
        match target {
            Target::Http(id, side) => self.saved_http_bytes(id, side, original),
            Target::Frame(id) => {
                let message = &queue.saved.get(&id)?.message;
                Some(if original {
                    message
                        .frame
                        .encoding
                        .bytes(&message.frame.data)
                        .into_owned()
                } else {
                    message.payload().into_owned()
                })
            }
            Target::Local(id) => {
                let item = queue.live()?;
                if !original && let Some(draft) = queue.live_edits.get(&id) {
                    return Some(draft.encoding.bytes(&draft.raw).into_owned());
                }
                if original && let Some((text, encoding)) = item.before_rules() {
                    return Some(encoding.bytes(text).into_owned());
                }
                Some(item.intercepted_bytes()?.into_owned())
            }
        }
    }

    // A Latin-1 view is a reversible mapping of the original bytes. Applying
    // the declared body charset again would encode those bytes twice.
    fn intercept_file_charset(&self, target: Target) -> Option<String> {
        let queue = &self.traffic.intercept;
        let draft = match target {
            Target::Http(id, side) => queue.edits.get(&(id, side)),
            Target::Local(id) => queue.live_edits.get(&id),
            Target::Frame(_) => None,
        };
        if let Some(charset) = draft
            .filter(|draft| !draft.preview && draft.hex.is_none())
            .and_then(|draft| draft.decoded.as_ref())
            .and_then(|decoded| decoded.charset.as_ref())
        {
            return Some(charset.label().to_owned());
        }
        let (encoding, raw) = match target {
            Target::Http(id, response) => {
                let entry = self.project.entries.get(id)?;
                let original = if response {
                    &entry.response
                } else {
                    &entry.request
                };
                (
                    queue.http_encoding(id, entry, response),
                    queue.draft(id, response).unwrap_or(original),
                )
            }
            Target::Frame(id) => {
                let message = &queue.saved.get(&id)?.message;
                return (message.encoding() == PayloadEncoding::Latin1)
                    .then(|| "ISO-8859-1".into());
            }
            Target::Local(id) => {
                let item = queue
                    .live()
                    .filter(|item| item.id == id && item.websocket_frame().is_none())?;
                let entry = &item.entry;
                let original = if item.response {
                    &entry.response
                } else {
                    &entry.request
                };
                (
                    draft.map_or(entry.http_encoding[usize::from(item.response)], |d| {
                        d.encoding
                    }),
                    queue.live_draft(id).unwrap_or(original),
                )
            }
        };
        crate::edit_menu::http_editor_charset(raw, encoding)
    }

    fn intercept_header_encoding(&self, target: Target) -> Option<PayloadEncoding> {
        let queue = &self.traffic.intercept;
        match target {
            Target::Http(id, side) => {
                Some(queue.http_encoding(id, self.project.entries.get(id)?, side))
            }
            Target::Local(id) => {
                let item = queue
                    .live()
                    .filter(|h| h.id == id && h.websocket_frame().is_none())?;
                Some(queue.live_edits.get(&id).map_or(
                    item.entry.http_encoding[usize::from(item.response)],
                    |draft| draft.encoding,
                ))
            }
            Target::Frame(_) => None,
        }
    }

    pub(crate) fn intercept_paste_charset(
        &self,
        target: Target,
        display: &str,
        cursor: text_editor::Cursor,
    ) -> Option<String> {
        if let Some(encoding) = self.intercept_header_encoding(target) {
            let rows = message_view::sections(display).0.lines().count();
            let end = cursor.selection.unwrap_or(cursor.position);
            if cursor.position.line.max(end.line) < rows {
                return (encoding == PayloadEncoding::Latin1).then(|| "ISO-8859-1".into());
            }
        }
        self.intercept_file_charset(target)
    }

    pub(crate) fn intercept_text_bytes(&self, target: Target) -> Option<Vec<u8>> {
        let queue = &self.traffic.intercept;
        if !self.intercept_page() || queue.tool_target() != Some(target) {
            return None;
        }
        let header_encoding = self.intercept_header_encoding(target);
        let selection;
        let (head, body, decoded_charset) = if let Some(key) = queue.editor_key() {
            let (editor, display) = queue.copy_content(key)?;
            let Some(text) = crate::edit_menu::editor_selection(editor) else {
                return self.intercept_bytes(target, false);
            };
            if text == display {
                return self.intercept_bytes(target, false);
            }
            selection = text;
            let header_len = if header_encoding.is_some() {
                let cursor = editor.cursor();
                let first = cursor
                    .position
                    .line
                    .min(cursor.selection.unwrap_or(cursor.position).line);
                let rows = message_view::sections(display).0.lines().count();
                message_view::header_prefix_len(&selection, rows.saturating_sub(first))
            } else {
                0
            };
            let (head, body) = selection.split_at(header_len);
            (head, body, None)
        } else {
            let pane = match target {
                Target::Local(_) => queue.live_pane()?,
                Target::Frame(_) => &self.panes[0],
                Target::Http(_, side) => &self.panes[usize::from(side)],
            };
            let Some((head, body)) = pane.intercept_file_selection() else {
                return self.intercept_bytes(target, false);
            };
            (head, body, pane.decoded_charset())
        };
        let charset = decoded_charset
            .map(str::to_owned)
            .or_else(|| self.intercept_file_charset(target));
        Some(kibo::script::api::messages::encode_http_selection(
            head,
            body,
            header_encoding.unwrap_or(PayloadEncoding::Utf8),
            charset.as_deref(),
        ))
    }

    pub(crate) fn compare_intercept_edit(&self) -> Option<M> {
        if !self.intercept_page() {
            return None;
        }
        let queue = &self.traffic.intercept;
        let key = queue.tool_key()?;
        let changed = match key.target {
            Target::Http(id, side) => {
                let entry = self.project.entries.get(id)?;
                entry.original_http(side).is_some() || queue.changed_http(id, entry, side)
            }
            Target::Frame(id) => queue.saved.get(&id)?.message.edited(),
            Target::Local(id) => {
                let item = queue
                    .live()
                    .filter(|item| item.id == id && item.is_pending())?;
                item.before_rules().is_some() || queue.live_change(item).is_some()
            }
        };
        changed.then(|| send(A::CompareOriginal(key)))
    }

    fn edited_saved_http(&self) -> Option<(usize, bool)> {
        let queue = &self.traffic.intercept;
        let Target::Http(id, side) = queue.tool_target()? else {
            return None;
        };
        let entry = self.project.entries.get(id)?;
        entry.original_http(side)?;
        (self.intercept_page() && queue.changed_http(id, entry, side)).then_some((id, side))
    }

    pub(super) fn compare_saved_action(&self) -> Option<M> {
        self.edited_saved_http()?;
        Some(send(A::CompareSaved(
            self.traffic.intercept.pending.revision(),
        )))
    }

    pub(super) fn compare_saved_intercept(&mut self, revision: u64) -> Task<M> {
        if self.traffic.intercept.pending.revision() != revision {
            return Task::none();
        }
        let Some((id, side)) = self.edited_saved_http() else {
            return Task::none();
        };
        if self.archive_input_pending(Target::Http(id, side)) {
            return self.review_archive_input(Target::Http(id, side));
        }
        let Some(current) = self.saved_http_bytes(id, side, false) else {
            return Task::none();
        };
        let entry = &self.project.entries[id];
        let saved = entry.recorded_http_bytes(side).into_owned();
        self.compare_intercept_bytes(saved, current, "saved copy")
    }

    pub(super) fn compare_intercepted(&mut self, id: u64) -> Task<M> {
        let queue = &self.traffic.intercept;
        let Some(item) = queue
            .live()
            .filter(|item| item.id == id && item.is_pending())
        else {
            return Task::none();
        };
        let Some(current) = self.intercept_bytes(Target::Local(id), false) else {
            return Task::none();
        };
        let Some(before) = item.intercepted_bytes() else {
            return Task::none();
        };
        self.compare_intercept_bytes(before.into_owned(), current, "intercepted message")
    }

    pub(super) fn compare_related_request(&mut self, id: u64) -> Task<M> {
        let Some(item) = self.traffic.intercept.live().filter(|item| {
            self.intercept_page()
                && item.id == id
                && item.is_pending()
                && item.has_request_comparison()
        }) else {
            return Task::none();
        };
        let Some([original, sent]) = item.entry.http_versions(false) else {
            return Task::none();
        };
        self.compare_intercept_bytes(original.into_owned(), sent.into_owned(), "original request")
    }

    pub(super) fn transfer_intercept(
        &mut self,
        key: InterceptEditor,
        dest: Option<Destination>,
    ) -> Task<M> {
        let queue = &self.traffic.intercept;
        if !self.intercept_page() || queue.tool_key() != Some(key) {
            return Task::none();
        }
        let target = key.target;
        match target {
            Target::Local(id) => {
                if queue.live().is_none_or(|item| !item.is_pending()) {
                    return Task::none();
                }
                if let Some(task) = self.review_pending_field(id) {
                    return task;
                }
            }
            _ if self.archive_input_pending(target) => return self.review_archive_input(target),
            _ => {}
        }
        let Some(current) = self.intercept_bytes(target, false) else {
            return Task::none();
        };
        if let Some(dest) = dest {
            return self.send_tool_bytes(current, dest);
        }
        let Some(original) = self.intercept_bytes(target, true) else {
            return Task::none();
        };
        self.compare_intercept_bytes(original, current, "original")
    }

    pub(super) fn transfer_intercept_to_intruder(
        &mut self,
        target: Target,
        revision: u64,
    ) -> Task<M> {
        let queue = &self.traffic.intercept;
        if !self.intercept_page() || queue.http_target() != Some((target, revision)) {
            return Task::none();
        }
        let pair = match target {
            Target::Local(id) => {
                if let Some(task) = self.review_pending_field(id) {
                    return task;
                }
                let Some(item) = self
                    .traffic
                    .intercept
                    .live()
                    .filter(|item| item.id == id && item.is_pending())
                else {
                    return Task::none();
                };
                let service = item.entry.origin();
                let raw = if !item.response {
                    self.intercept_bytes(target, false)
                        .unwrap_or_else(|| item.entry.request.as_bytes().to_vec())
                } else {
                    item.entry.request.as_bytes().to_vec()
                };
                Some((service, raw))
            }
            Target::Http(id, _) => {
                if self.archive_input_pending(target) {
                    return self.review_archive_input(target);
                }
                self.project.entries.get(id).and_then(|entry| {
                    let raw = self.saved_http_bytes(id, false, false)?;
                    Some((entry.origin(), raw))
                })
            }
            Target::Frame(_) => None,
        };
        let Some((origin, raw)) = pair else {
            return Task::none();
        };
        let service = origin
            .parse::<kibo::core::http_service::HttpService>()
            .unwrap_or_else(|_| kibo::core::http_service::HttpService::new("", 80, false));
        let request =
            String::from_utf8(raw).unwrap_or_else(|e| kibo::core::bytes::latin1(e.as_bytes()));
        let append = self.settings.store.current.intruder_auto_place_append;
        self.popup = None;
        self.tools
            .workspace
            .open_request(&service, &request, append);
        self.mark_dirty();
        self.go(Tab::Intruder, 0);
        Task::none()
    }

    fn compare_intercept_bytes(
        &mut self,
        original: Vec<u8>,
        current: Vec<u8>,
        source: &str,
    ) -> Task<M> {
        self.popup = None;
        if current == original {
            self.status = format!("The message matches the {source}.");
            return Task::none();
        }
        self.go(Tab::Comparer, 0);
        let left = self.add_comparison_item(original, Some(0));
        let right = self.add_comparison_item(current, Some(1));
        self.status = format!("Comparer A contains the {source}. B contains the current version.");
        Task::batch([left, right])
    }
}
