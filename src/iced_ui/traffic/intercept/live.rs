use super::*;
use iced::widget::column;
use kibo::dashboard::activity::{Activity, EventLog};
use kibo::proxy::local_listener::{CaptureOutcome, InterceptOutcome};

#[derive(Clone, Copy)]
pub(super) struct EditSize {
    total: usize,
    body: usize,
}

impl Queue {
    pub(in crate::traffic) fn configure_live(
        &mut self,
        prefs: &settings::Preferences,
        old: Option<&settings::Preferences>,
    ) {
        let response = self
            .live()
            .is_some_and(|item| item.response && item.websocket_frame().is_none());
        if let Some(pane) = &mut self.live_http_pane {
            pane.configure(usize::from(response), prefs, old);
        }
        if let Some(pane) = &mut self.live_frame_pane {
            pane.configure(0, prefs, old);
        }
    }

    pub(super) fn live_pane(&self) -> Option<&message_view::Pane> {
        if self.live()?.websocket_frame().is_some() {
            self.live_frame_pane.as_ref()
        } else {
            self.live_http_pane.as_ref()
        }
    }

    fn live_pane_mut(&mut self) -> Option<&mut message_view::Pane> {
        if self.live()?.websocket_frame().is_some() {
            self.live_frame_pane.as_mut()
        } else {
            self.live_http_pane.as_mut()
        }
    }

    pub(crate) fn live(&self) -> Option<&Held> {
        self.held
            .iter()
            .find(|held| Some(held.id) == self.selected_live)
            .or_else(|| self.held.first())
    }

    pub(crate) fn live_draft(&self, id: u64) -> Option<&str> {
        self.live_edits.get(&id).map(|d| d.raw.as_str())
    }

    fn edited_payload(&self, item: &Held) -> Option<Vec<u8>> {
        if item.edits_copy_only() {
            return None;
        }
        self.live_change(item)?;
        let text = self.live_draft(item.id)?;
        Some(if item.websocket_frame().is_some() {
            text.as_bytes().to_vec()
        } else {
            kibo::core::bytes::bytes(text)
        })
    }

    // A held message is immutable for its ID. Compare once per revision,
    // without retaining a second copy of the original bytes in the editor.
    pub(super) fn live_change(&self, item: &Held) -> Option<EditSize> {
        let draft = self.live_edits.get(&item.id)?;
        *draft.live_change.get_or_init(|| {
            if item.matches_text(&draft.raw) {
                return None;
            }
            let total = draft.encoding.byte_len(&draft.raw);
            let body = if item.websocket_frame().is_some() {
                total
            } else {
                let (headers, _) = message_view::sections(&draft.raw);
                total.saturating_sub(draft.encoding.byte_len(headers))
            };
            Some(EditSize { total, body })
        })
    }

    pub(super) fn live_summary<'a>(&'a self, item: &'a Held) -> HttpSummary<'a> {
        let text = self
            .live_draft(item.id)
            .filter(|_| item.websocket_frame().is_none());
        if item.response {
            HttpSummary::new(&item.entry, None, text)
        } else {
            HttpSummary::new(&item.entry, text, None)
        }
    }

    pub(super) fn live_url(&self, item: &Held) -> String {
        if item.websocket_frame().is_some() {
            websocket_url(&item.entry.url)
        } else {
            self.live_summary(item).url.to_string()
        }
    }

    fn open_live_draft(&mut self, item: &Held, prefs: &settings::Preferences) -> &mut Draft {
        self.live_edits.entry(item.id).or_insert_with(|| {
            if item.websocket_frame().is_some() {
                Draft::websocket(item.live_text())
            } else {
                Draft::new(
                    item.live_text(),
                    item.entry.http_encoding[usize::from(item.response)],
                    &prefs.body_charset,
                )
            }
        })
    }

    fn open_live_editor(&mut self, item: &Held, prefs: &settings::Preferences) {
        let opening = !self.live_edits.contains_key(&item.id);
        self.open_live_draft(item, prefs).preview = false;
        if opening && prefs.auto_scroll && !self.search.query.is_empty() {
            self.sync_search(prefs);
            if let Some(draft) = self.live_edits.get_mut(&item.id) {
                self.search.scroll_new_editor(&mut draft.editor);
            }
        }
    }

    pub(super) fn frame_text(&self, id: u64) -> Option<&str> {
        self.live_draft(id).or_else(|| {
            self.live_frame_text
                .as_ref()
                .filter(|(key, _)| *key == id)
                .map(|(_, text)| text.as_str())
        })
    }

    pub(crate) fn live_editor(&self, id: u64) -> Option<&text_editor::Content> {
        self.live_edits
            .get(&id)
            .filter(|d| !d.preview)
            .map(|d| &d.editor)
    }

    pub(crate) fn finish_project_captures(&mut self, events: &mut EventLog) {
        for mut capture in self.captures.drain(..) {
            events.record(Activity::ResponseCapture {
                request_id: capture.request_id,
                outcome: capture.poll().unwrap_or(CaptureOutcome::ProjectChanged),
            });
        }
    }

    pub(super) fn refresh_held(
        &mut self,
        settings: &settings::Settings,
        events: &mut EventLog,
        status: &mut String,
        active_field: Option<(u64, usize)>,
    ) -> bool {
        // The server can fail without adding a response row. Consume these
        // results even when the pending queue is otherwise unchanged.
        self.captures.retain_mut(|capture| {
            let Some(outcome) = capture.poll() else {
                return true;
            };
            let event = Activity::ResponseCapture {
                request_id: capture.request_id,
                outcome,
            };
            events.record(event);
            *status = event.to_string();
            false
        });
        // Take the queue snapshot after reading completion notifications so
        // an announced response can be selected in this same render.
        let (next, rejected) = settings.poll_held(&self.held);
        if rejected > 0 {
            let event = Activity::InterceptQueueFull(rejected);
            events.record(event);
            *status = event.to_string();
        }
        let Some(next) = next else { return false };
        let ids: BTreeSet<u64> = next.iter().map(|h| h.id).collect();
        // Inspect the old snapshots before dropping drafts. Only counts leave
        // this queue, even if a connection disappears during an edit.
        let (mut timeouts, mut timed_edits) = (0, 0);
        let (mut cancelled, mut cancelled_edits) = (0, 0);
        let mut skipped = 0;
        for item in self.held.iter().filter(|item| !ids.contains(&item.id)) {
            let edited = || {
                usize::from(
                    self.pending_field(item.id, active_field).is_some()
                        || self.live_change(item).is_some(),
                )
            };
            match item.outcome() {
                Some(InterceptOutcome::TimedOut) => {
                    timeouts += 1;
                    timed_edits += edited();
                }
                Some(InterceptOutcome::Cancelled) => {
                    cancelled += 1;
                    cancelled_edits += edited();
                }
                Some(InterceptOutcome::ReleasedOriginal) => skipped += edited(),
                _ => {}
            }
        }
        for event in [
            (skipped > 0).then_some(Activity::InterceptEditsSkipped(skipped)),
            (cancelled > 0).then_some(Activity::InterceptCancelled {
                messages: cancelled,
                edited: cancelled_edits,
            }),
            (timeouts > 0).then_some(Activity::InterceptTimeout {
                messages: timeouts,
                edited: timed_edits,
            }),
        ]
        .into_iter()
        .flatten()
        {
            events.record(event);
            *status = event.to_string();
        }
        self.queued_bytes = next.iter().map(|item| item.queued_bytes).sum();
        self.held = next;
        self.live_edits.retain(|id, _| ids.contains(id));
        self.select_live(self.selected_live);
        true
    }

    fn has_capture(&self, request_id: u64, response_id: u64) -> bool {
        // Listener snapshots are ordered by their monotonically increasing ID.
        let Ok(index) = self.held.binary_search_by_key(&response_id, |item| item.id) else {
            return false;
        };
        let response = &self.held[index];
        response.captured_for() == Some(request_id) && response.is_pending()
    }

    pub(super) fn select_live(&mut self, id: Option<u64>) {
        let selected = self
            .held
            .iter()
            .find(|item| Some(item.id) == id)
            .or_else(|| self.held.first());
        let next = selected.map(|item| item.id);
        if self.selected_live != next {
            // Like the original implementation's two MessageEditors, keep independent view settings.
            // Only the selected row needs a rendered document and selection.
            for pane in [&mut self.live_http_pane, &mut self.live_frame_pane]
                .into_iter()
                .flatten()
            {
                pane.clear_preview();
            }
            self.live_frame_text = None;
            self.live_note = None;
            self.pending_paste = None;
            self.selected_live = next;
        }
        self.search
            .switch_live(selected.map(|item| item.websocket_frame().is_some()));
    }

    pub(super) fn live_navigation(&self, key: iced::keyboard::key::Named) -> Option<M> {
        let index = self
            .held
            .iter()
            .position(|h| Some(h.id) == self.selected_live)?;
        let next = self.table.destination(key, index, self.held.len())?;
        Some(send(A::LiveNavigate(self.held[next].id)))
    }

    // Resolve target IDs while building the command. A listener tick may change
    // the visible queue before Iced delivers it.
    pub(crate) fn command(&self, action: Action) -> M {
        let Some(item) = self.live() else {
            if self.pending.current().is_some()
                && matches!(action, A::Forward | A::ForwardAll | A::Drop | A::DropAll)
            {
                return send(A::ArchiveDecision {
                    revision: self.pending.revision(),
                    forward: matches!(action, A::Forward | A::ForwardAll),
                    all: matches!(action, A::ForwardAll | A::DropAll),
                });
            }
            if self.current_frame().is_some() {
                return M::Ignore;
            }
            if matches!(action, A::ShowResponse) {
                return match self.pending.current() {
                    Some(Item::Http(id)) if !self.pending.is_response(id) => {
                        send(A::ReviewOtherSide(self.pending.revision()))
                    }
                    _ => M::Ignore,
                };
            }
            return send(action);
        };
        let decision = match action {
            A::Forward | A::ForwardAll => Decision::Forward,
            A::Drop | A::DropAll => Decision::Drop,
            A::ShowResponse if !item.response && item.websocket_frame().is_none() => {
                Decision::ForwardAndPauseResponse
            }
            _ => return M::Ignore,
        };
        if matches!(action, A::ForwardAll | A::DropAll) {
            let ids = self.held.iter().map(|held| held.id).collect();
            send(A::LiveBatch(ids, decision))
        } else if item.is_pending() {
            send(A::LiveDecide(item.id, decision))
        } else {
            M::Ignore
        }
    }

    pub(crate) fn live_shortcut(&self, key: &str, alt: bool) -> M {
        let Some(item) = self.live() else {
            return M::Ignore;
        };
        if let Some(editor) = self.live_editor(item.id) {
            return match (key, alt) {
                ("c", false) => M::Copy(
                    crate::edit_menu::editor_selection(editor).unwrap_or_else(|| editor.text()),
                ),
                ("c", true) => M::Copy(message_view::pretty(
                    self.live_text(item.id).unwrap_or_default(),
                )),
                ("a", false) => send(A::LiveInput(item.id, text_editor::Action::SelectAll)),
                ("s", false) => Target::Local(item.id).event(message_view::Action::FocusSearch),
                ("." | ",", false) => {
                    Target::Local(item.id).event(message_view::Action::Next(key == "."))
                }
                _ => M::Ignore,
            };
        }
        let Some(pane) = self.live_pane() else {
            return M::Ignore;
        };
        let action = if item.websocket_frame().is_some() {
            crate::shortcuts::pane_text_command(
                key,
                alt,
                false,
                pane,
                self.frame_text(item.id).unwrap_or_default(),
            )
        } else if let Some(raw) = self.live_draft(item.id) {
            crate::shortcuts::pane_text_command(key, alt, item.response, pane, raw)
        } else {
            crate::shortcuts::pane_command(key, alt, item.response, pane, &item.entry)
        };
        live_message(item.id, action)
    }

    pub(crate) fn live_selection(&self) -> Option<(u64, &str)> {
        let item = self.live()?;
        let (id, text) = self.live_pane()?.inspector_selection()?;
        (id == item.id as usize && !text.is_empty()).then_some((item.id, text))
    }

    pub(super) fn exclusion_menu(&self, id: u64) -> View<'_> {
        use intercept_exclusion::{Kind, applies, label as rule_label};
        let Some((service, request)) = self
            .live()
            .filter(|h| h.id == id)
            .and_then(Held::exclusion_context)
        else {
            return btn("Close", M::Dismiss).into();
        };
        let mut choices = column![
            title("Don't intercept requests"),
            label("Choose a rule to forward this request and skip future matching requests across proxy listeners. Response rules and history logging stay unchanged."),
        ].spacing(9).width(400);
        if let Some(item) = self.live().filter(|item| self.live_change(item).is_some()) {
            choices = choices.push(
                label(if item.edits_copy_only() {
                    "This forwards the original request. Use Save item to keep your edited copy."
                } else {
                    "The rule uses the original request. The edited request will be forwarded."
                })
                .tone(ACCENT),
            );
        }
        for kind in Kind::ALL {
            if !applies(kind, Some(&request)) {
                continue;
            }
            let mut name = rule_label(kind, Some(&service), Some(&request));
            if kind == Kind::Directory && intercept_exclusion::directory(Some(&request)) == "/" {
                name.push_str(" (all paths)");
            }
            choices = choices
                .push(control(label(name), send(A::LiveExclude(id, kind)), HEAD).width(Fill));
        }
        scrollable(choices.push(link("Cancel", M::Dismiss)))
            .width(415)
            .height(iced::Length::Shrink)
            .into()
    }

    pub(super) fn live_options(&self) -> View<'_> {
        match (self.live_pane(), self.live()) {
            (Some(pane), Some(item)) => pane
                .intercept_settings(item.response && item.websocket_frame().is_none())
                .map(move |m| live_message(item.id, m)),
            _ => btn("Close", M::Dismiss).into(),
        }
    }

    pub(super) fn live_links_command(&self) -> Option<M> {
        let item = self.live()?;
        (item.response && item.websocket_frame().is_none()).then(|| send(A::LiveCopyLinks(item.id)))
    }

    pub(super) fn live_context(
        &self,
        id: u64,
        keys: &crate::shortcuts::Bindings,
        pending_field: bool,
    ) -> View<'_> {
        use crate::edit_menu::Command as Edit;
        let Some(item) = self
            .live()
            .filter(|item| item.id == id && item.is_pending())
        else {
            return btn("Message no longer pending", M::Dismiss).into();
        };
        let Some(message_key) = self.tool_key() else {
            return btn("Close", M::Dismiss).into();
        };
        let option = |name: &'static str, action| {
            control(label(name), action, CLEAR)
                .width(Fill)
                .padding([4, 9])
        };
        let mut items = column![].spacing(2);
        if item.websocket_frame().is_none() && !item.response {
            let hint = if pending_field {
                "Apply or cancel the pending Inspector edit before capturing the response."
            } else if item.edits_copy_only() {
                "Forward the original request and pause its response. Edits stay in the copy."
            } else if self.live_change(item).is_some() {
                "Forward the edited request and pause its response"
            } else {
                "Forward this request and pause its response"
            };
            items = items
                .push(tooltip(
                    option("Capture response", self.command(A::ShowResponse)),
                    paper(
                        label(keys.hint(
                            "Forward intercepted request and intercept the response",
                            hint,
                        )),
                        HEAD,
                    )
                    .padding(5),
                    tooltip::Position::Bottom,
                ))
                .push(hline());
        }
        if pending_field {
            items = items.push(option(
                "Show pending Inspector edit",
                send(A::LiveReviewField(id)),
            ));
        }
        if item.is_editable() {
            if self.live_editor(id).is_some() {
                items = items.push(option("Preview", send(A::LivePreview(id))));
            } else {
                let name = if item.edits_copy_only() {
                    "Edit copy"
                } else if item.websocket_frame().is_some() {
                    "Edit message"
                } else if item.response {
                    "Edit response"
                } else {
                    "Edit request"
                };
                items = items.push(option(name, send(A::LiveEdit(id))));
            }
            if self.live_change(item).is_some() {
                items = items.push(option("Revert changes", send(A::LiveRevert(id))));
            }
        }
        let edit = |name, cmd| option(name, M::EditMenu(cmd));
        items = items.push(hline());
        if let Some(editor) = self.live_editor(id)
            && let Some(key) = self.editor_key()
        {
            let cursor = editor.cursor();
            let selected = cursor
                .selection
                .is_some_and(|anchor| anchor != cursor.position);
            if self.http_editor_key() == Some((key, false)) {
                use crate::edit_menu::{Menu as EditorMenu, Page};
                use kibo::core::body_encoding::RequestChange;
                let body_menu = M::Toggle(Popup::Editor(EditorMenu::Archive(key, Page::Body)));
                let has_body = self
                    .live_text(id)
                    .is_some_and(|text| !message_view::sections(text).1.is_empty());
                items = items
                    .push(edit(
                        "Change request method",
                        Edit::Request(RequestChange::Method),
                    ))
                    .push(
                        option("Change body encoding    ›", M::Ignore)
                            .on_press_maybe(has_body.then_some(body_menu)),
                    )
                    .push(hline());
            }
            items = items
                .push(row![
                    edit("Undo", Edit::History(Command::Undo)),
                    edit("Redo", Edit::History(Command::Redo)),
                ])
                .push(row![
                    selected.then(|| edit("Cut", Edit::Cut)),
                    edit("Copy", Edit::Copy),
                    edit("Paste", Edit::Paste),
                ])
                .push(edit("Paste text from file", Edit::InsertFile))
                .push(edit("Delete line", Edit::History(Command::DeleteLine)))
                .push(crate::edit_menu::intercept_conversions(
                    key,
                    self.encode_copy_typing(key),
                    selected,
                ));
        } else {
            items = items.push(edit("Copy", Edit::Copy));
        }
        items = items
            .push(edit("Copy prettified", Edit::Pretty))
            .push(option("Copy URL", M::Copy(self.live_url(item))))
            .push(
                (item.websocket_frame().is_none())
                    .then(|| option("Copy as curl command (bash)", send(A::LiveCopyCurl(id)))),
            )
            .push(
                self.live_links_command()
                    .map(|cmd| option("Copy links in response", cmd)),
            )
            .push(
                (item.websocket_frame().is_none() && item.response).then(|| {
                    option(
                        "Open response in browser",
                        send(A::LiveOpenResponseInBrowser(id)),
                    )
                }),
            )
            .push(edit("Save selected text to file", Edit::Save))
            .push(option("Save item", send(A::LiveSaveItem(id))))
            .push(edit("Select all", Edit::SelectAll))
            .push(hline());
        if item.websocket_frame().is_none() {
            items = items
                .push(
                    self.site_map_command()
                        .map(|cmd| option("Add to site map", cmd)),
                )
                .push(
                    self.record_issue_command()
                        .map(|cmd| option("Record an issue", cmd)),
                )
                .push(
                    self.organizer_command()
                        .map(|cmd| option("Send to Organizer", cmd)),
                );
        }
        items = items.push(
            control(
                label(keys.hint("Send to Repeater", "Send to Repeater")),
                send(A::LiveDraft(id)),
                CLEAR,
            )
            .width(Fill)
            .padding([4, 9]),
        );
        if item.websocket_frame().is_none() {
            items = items.push(
                control(
                    label(keys.hint("Send to Intruder", "Send to Intruder")),
                    self.intruder_command(),
                    CLEAR,
                )
                .width(Fill)
                .padding([4, 9]),
            );
        }
        if item.before_rules().is_some() || self.live_change(item).is_some() {
            items = items.push(option(
                "Compare with original",
                send(A::CompareOriginal(message_key)),
            ));
        }
        for (name, command) in self.live_comparisons() {
            items = items.push(option(name, command));
        }
        let transfer = |dest| send(A::Transfer(message_key, dest));
        if item.response && item.websocket_frame().is_none() {
            items = items.push(
                self.compare_side_command(false)
                    .map(|command| option("Send request to Comparer", command)),
            );
        }
        items
            .push(option(
                "Send to Comparer",
                transfer(crate::traffic::Destination::Comparer(None)),
            ))
            .push(option(
                "Send to Decoder",
                transfer(crate::traffic::Destination::Decoder),
            ))
            .push(option("Notes", send(A::LiveNotes(id))))
            .push(option("More actions    ›", menu(Menu::More)))
            .width(236)
            .into()
    }
}

fn live_message(id: u64, message: M) -> M {
    match message {
        M::Pane(_, action) => send(A::LivePane(id, action)),
        M::Toggle(Popup::MessageOptions(_)) => menu(Menu::LiveOptions),
        M::Toggle(
            Popup::Message(_)
            | Popup::Editor(crate::edit_menu::Menu::Saved(_))
            | Popup::Intercept(Menu::More),
        ) => send(A::LiveContext(id)),
        other => other,
    }
}

impl App {
    pub(crate) fn capture_link(&self, event: Activity) -> Option<View<'static>> {
        let Activity::ResponseCapture {
            request_id,
            outcome: CaptureOutcome::Held(response_id),
        } = event
        else {
            return None;
        };
        self.traffic
            .intercept
            .has_capture(request_id, response_id)
            .then(|| {
                link(
                    "Show response",
                    send(A::ReviewCapture {
                        request_id,
                        response_id,
                    }),
                )
                .into()
            })
    }

    pub(super) fn review_capture(&mut self, request_id: u64, response_id: u64) {
        // The row may have expired or been released since Iced rendered the log.
        if !self.traffic.intercept.has_capture(request_id, response_id) {
            self.status = format!("Response #{response_id} is no longer held.");
            return;
        }
        self.go(Tab::Proxy, 0);
        let queue = &mut self.traffic.intercept;
        queue.select_live(Some(response_id));
        queue.table.reveal();
        self.status = format!("Showing response #{response_id} for request #{request_id}.");
    }

    pub(crate) fn sync_live_intercept(&mut self) -> Task<M> {
        self.sync_notes(None);
        let (width, _) = self.message_layout();
        let q = &mut self.traffic.intercept;
        let Some(item) = q.live().cloned() else {
            self.sync_inspector_fields(None);
            return Task::none();
        };
        if q.live_note.as_ref().map(|(id, _)| *id) != Some(item.id) {
            q.live_note = Some((item.id, text_editor::Content::with_text(&item.note())));
        }
        if let Some(kind) = item.websocket_frame() {
            if q.live_frame_text
                .as_ref()
                .is_none_or(|(id, _)| *id != item.id)
            {
                let text = match kind {
                    WebSocketFrameKind::Text => item.live_text(),
                    WebSocketFrameKind::Binary => {
                        use base64::{Engine, engine::general_purpose::STANDARD};
                        STANDARD.encode(item.raw_bytes.as_deref().unwrap_or_default())
                    }
                };
                q.live_frame_text = Some((item.id, text));
            }
        } else {
            q.live_frame_text = None;
            // Open only the selected real proxied request. Local summaries and
            // WebSocket upgrades stay in preview mode until the user chooses Edit copy.
            if !item.response
                && item.is_editable()
                && !item.edits_copy_only()
                && !q.live_edits.contains_key(&item.id)
            {
                q.open_live_editor(&item, &self.settings.store.current);
            }
        }
        // The first render must inspect the same decoded draft the user sees.
        self.sync_inspector_fields(None);
        let q = &mut self.traffic.intercept;
        q.sync_search(&self.settings.store.current);
        let response = item.response && item.websocket_frame().is_none();
        let slot = if item.websocket_frame().is_some() {
            &mut q.live_frame_pane
        } else {
            &mut q.live_http_pane
        };
        let pane = slot.get_or_insert_with(|| {
            let mut pane = message_view::Pane::detached();
            pane.configure(usize::from(response), &self.settings.store.current, None);
            pane
        });
        pane.set_response(response);
        let draft = q.live_edits.get(&item.id);
        if draft.is_some_and(|d| !d.preview) {
            // The next preview can have new text under the same message ID.
            pane.clear_preview();
            return Task::none();
        }
        if pane.query != q.search.query {
            pane.query.clone_from(&q.search.query);
        }
        let (changed, task) = if let Some((_, original)) = &q.live_frame_text {
            use kibo::websocket::PayloadEncoding;
            let encoding = if item.websocket_frame() == Some(WebSocketFrameKind::Binary) {
                PayloadEncoding::Base64
            } else {
                PayloadEncoding::Utf8
            };
            let raw = draft.map_or(original.as_str(), |d| d.raw.as_str());
            pane.sync_frame_copy_async(item.id as usize, raw, encoding, width.max(180.), 3)
        } else {
            let original = if response {
                &item.entry.response
            } else {
                &item.entry.request
            };
            let text = draft.map_or(original.as_str(), |d| d.raw.as_str());
            pane.sync_history(
                item.id as usize,
                text,
                draft.map_or(item.entry.http_encoding[usize::from(response)], |d| {
                    d.encoding
                }),
                message_view::HttpSource::Intercept,
                width.max(180.),
                2,
            )
        };
        if changed {
            return Task::batch([task, pane.restore_scroll(response)]);
        }
        task
    }

    pub(crate) fn prepared_live_pane(
        &mut self,
        target: usize,
        token: u64,
        columns: usize,
        result: Result<message_view::Prepared, &'static str>,
    ) -> Result<(), &'static str> {
        let pane = match target {
            2 => self.traffic.intercept.live_http_pane.as_mut(),
            3 => self.traffic.intercept.live_frame_pane.as_mut(),
            _ => None,
        };
        if let Some(pane) = pane {
            pane.prepared(token, columns, result)?;
        }
        Ok(())
    }

    pub(crate) fn refresh_live_intercept(&mut self) -> bool {
        self.traffic.intercept.refresh_held(
            &self.settings,
            &mut self.events,
            &mut self.status,
            self.traffic.fields.pending_live_field(),
        )
    }

    pub(super) fn live_action(&mut self, action: &Action) -> Option<Task<M>> {
        let on_page = self.intercept_page();
        let notes_visible = on_page && self.traffic.notes.open && !self.inspector_closed();
        let q = &mut self.traffic.intercept;
        let item = q.live()?.clone();
        let http = item.websocket_frame().is_none();
        let (count, decision, edited) = match action {
            A::LiveExclude(id, kind) if http && item.id == *id && !item.response => {
                self.status = self.settings.exclude_request(
                    &item,
                    *kind,
                    q.edited_payload(&item),
                    &mut self.events,
                );
                if self.project.proxy_interception.is_some() {
                    let changed = self.settings.capture_interception(&mut self.project);
                    self.mark_dirty_if(changed);
                }
                self.refresh_live_intercept();
                self.popup = None;
                return Some(Task::none());
            }
            A::LiveNote(id, action) => {
                if item.id == *id && notes_visible {
                    if let Some((active, content)) = &mut q.live_note
                        && active == id
                    {
                        content.perform(action.clone());
                        if action.is_edit() {
                            item.set_note(content.text());
                        }
                    }
                }
                return Some(Task::none());
            }
            A::LiveColor(id, color) => {
                if item.id == *id && notes_visible {
                    item.set_highlight(*color);
                }
                return Some(Task::none());
            }
            A::LiveCopyLinks(id) if on_page && item.id == *id && http && item.response => {
                self.popup = None;
                let response = q.live_text(*id).unwrap_or(&item.entry.response);
                return Some(Self::copy_response_links(q.live_url(&item), response));
            }
            A::LiveCopyCurl(id) if on_page && item.id == *id && http => {
                self.popup = None;
                let raw = if !item.response {
                    q.live_draft(*id).map_or_else(
                        || {
                            item.entry.http_encoding[0]
                                .bytes(&item.entry.request)
                                .into_owned()
                        },
                        |draft| item.entry.http_encoding[0].bytes(draft).into_owned(),
                    )
                } else {
                    item.entry.http_encoding[0]
                        .bytes(&item.entry.request)
                        .into_owned()
                };
                let url = q.live_url(&item);
                let cmd = kibo::core::http_message::HttpMessage::new(raw).to_curl(&url);
                self.status = "Copied curl command.".into();
                return Some(iced::clipboard::write(cmd));
            }
            A::LiveOpenResponseInBrowser(id)
                if on_page && item.id == *id && http && item.response =>
            {
                let raw = q.live_draft(*id).map_or_else(
                    || {
                        item.entry.http_encoding[1]
                            .bytes(&item.entry.response)
                            .into_owned()
                    },
                    |draft| item.entry.http_encoding[1].bytes(draft).into_owned(),
                );
                let url = Some(q.live_url(&item));
                self.stage_show_response(url, raw);
                return Some(Task::none());
            }
            A::LiveDraft(id) => {
                if !on_page || item.id != *id || !item.is_pending() {
                    return Some(Task::none());
                }
                if http {
                    let (text, encoding) = q
                        .live_edits
                        .get(id)
                        .filter(|_| !item.response)
                        .map(|d| d.encoding.editor_copy(&d.raw))
                        .unwrap_or_else(|| {
                            item.entry.http_encoding[0].editor_copy(&item.entry.request)
                        });
                    let origin = item.entry.origin();
                    self.receive_http_draft(text, encoding, None, Some(origin));
                } else if let Some(copy) = item.websocket_copy(q.live_draft(*id)) {
                    self.save_socket_copy(copy, true);
                    self.status =
                        "Copied WebSocket message to a disconnected Repeater draft.".into();
                } else {
                    self.status = "This WebSocket message has no recorded payload.".into();
                    return Some(Task::none());
                }
                return Some(operation::focus("draft-editor"));
            }
            A::LiveEdit(id) if item.id == *id && item.is_editable() => {
                if q.live_editor(*id).is_none() {
                    q.search.invalidate();
                }
                q.open_live_editor(&item, &self.settings.store.current);
                self.popup = None;
                return Some(operation::focus("intercept-copy"));
            }
            A::LivePreview(id) if item.id == *id => {
                if let Some(draft) = q.live_edits.get_mut(id) {
                    draft.preview = true;
                }
                self.popup = None;
                return Some(self.sync_live_intercept());
            }
            A::LiveInput(id, event) if item.id == *id => {
                let encode = if http { q.encode_http } else { q.encode_frame };
                if let Some(draft) = q.live_edits.get_mut(id)
                    && !draft.preview
                {
                    if draft.input(editor::typed(event.clone(), encode)) {
                        q.search.invalidate();
                    }
                }
                return Some(Task::none());
            }
            A::LiveKey(id, key) if item.id == *id => {
                if let Some(draft) = q.live_edits.get_mut(id)
                    && !draft.preview
                {
                    if draft.command(*key) {
                        q.search.invalidate();
                    }
                }
                return Some(Task::none());
            }
            A::LiveRevert(id) if item.id == *id => {
                if let Some(previous) = q.live_edits.remove(id) {
                    let draft = q.open_live_draft(&item, &self.settings.store.current);
                    // Reverting must not revive a command from the original version.
                    draft.revision = previous.revision.wrapping_add(1);
                    draft.preview = previous.preview;
                    draft.pretty = previous.pretty;
                    q.search.invalidate();
                }
                if let Some(pane) = q.live_pane_mut() {
                    pane.clear_preview();
                }
                self.popup = None;
                return Some(self.sync_live_intercept());
            }
            A::LiveSelect(id) | A::LiveNavigate(id) | A::LiveContext(id) => {
                if let Some(index) = q.held.iter().position(|h| h.id == *id) {
                    q.select_live(Some(*id));
                    self.popup = matches!(action, A::LiveContext(_))
                        .then_some(Popup::Intercept(Menu::LiveContext(*id)));
                    if matches!(action, A::LiveNavigate(_)) {
                        q.table.navigate(index);
                        return Some(self.sync_intercept_table());
                    }
                }
                return Some(Task::none());
            }
            A::LiveNotes(id) if item.id == *id => {
                self.traffic.inspector_open = Some(true);
                self.traffic.notes.open = true;
                self.popup = None;
                return Some(operation::focus("live-intercept-note"));
            }
            A::LivePane(id, change) if item.id == *id => {
                let response = http && item.response;
                if let message_view::Action::Find(query) = change {
                    q.search.query.clone_from(query);
                    q.search.invalidate();
                }
                return Some(
                    q.live_pane_mut()
                        .map_or_else(Task::none, |pane| pane.handle(response, change.clone())),
                );
            }
            // InterceptQueue.resolveAll in the original implementation releases the original messages,
            // even if just one row was present when the command was created.
            A::LiveBatch(ids, decision @ (Decision::Forward | Decision::Drop)) => {
                let count = self.settings.resolve_local_intercept(ids, *decision);
                (count, *decision, false)
            }
            A::LiveDecide(id, decision) if *id == item.id => {
                let bytes = if *decision == Decision::Drop {
                    None
                } else {
                    q.edited_payload(&item)
                };
                let edited = bytes.is_some();
                let resolved = if *decision == Decision::ForwardAndPauseResponse {
                    if let Some(capture) = self.settings.capture_response(*id, bytes) {
                        q.captures.push(capture);
                        true
                    } else {
                        false
                    }
                } else {
                    self.settings
                        .resolve_local_intercept_edited(*id, *decision, bytes)
                };
                (usize::from(resolved), *decision, edited)
            }
            A::Toggle
            | A::DismissLoggingNotice
            | A::LoadHistory
            | A::LoadSelected
            | A::Restore
            | A::RemoveSelected
            | A::Clear => return None,
            _ => return Some(Task::none()),
        };

        self.popup = None;
        self.status = if count == 0 {
            "Operation already finished".into()
        } else if matches!(action, A::LiveBatch(_, Decision::Forward)) {
            format!(
                "Forwarded {count} original message{} without edits.",
                if count == 1 { "" } else { "s" }
            )
        } else if decision == Decision::ForwardAndPauseResponse {
            let kind = if edited { "edited request" } else { "request" };
            format!("Forwarded {kind} #{}. Waiting for its response.", item.id)
        } else {
            let action = if decision == Decision::Drop {
                "Dropped"
            } else if edited {
                "Forwarded (edited)"
            } else {
                "Forwarded"
            };
            format!("{action} {count} operation(s)")
        };
        self.refresh_live_intercept();
        Some(Task::none())
    }

    pub(in crate::traffic) fn live_notes_panel(&self) -> Option<View<'_>> {
        use kibo::core::history_filter::ProxyLogging;
        let q = &self.traffic.intercept;
        let item = q.live()?;
        let (id, content) = q.live_note.as_ref()?;
        let id = *id;
        if id != item.id {
            return None;
        }
        let ws = item.websocket_frame().is_some();
        let hint = match self.project.proxy_logging {
            ProxyLogging::Off => "History logging is off. Notes are temporary.",
            ProxyLogging::InScope if !self.project.scope.contains(&item.entry.url) => {
                "Outside the logging scope. Notes are temporary."
            }
            _ if ws => {
                "Notes and highlights are saved only if this message enters WebSocket history."
            }
            _ => "Notes follow the exchange into HTTP history and Organizer.",
        };
        let editor = crate::shortcuts::editor(content, move |a| send(A::LiveNote(id, a)))
            .font(FACE)
            .size(14)
            .height(Fill)
            .id("live-intercept-note")
            .placeholder(if ws {
                "Add notes to this WebSocket message"
            } else {
                "Add notes to this exchange"
            });
        Some(
            paper(
                column![
                    row![
                        bold(if ws { "WebSocket notes" } else { "Notes" }),
                        space().width(Fill),
                        link("Close", M::Traffic(E::Notes(false)))
                    ]
                    .align_y(Center),
                    hline(),
                    crate::traffic::highlight::choices_with_width(item.highlight(), 20., |mark| {
                        send(A::LiveColor(id, mark))
                    }),
                    editor,
                    label(hint).size(12),
                ]
                .spacing(6)
                .padding(8),
                BG,
            )
            .width(Fill)
            .height(Fill)
            .into(),
        )
    }

    pub(super) fn live_intercept_view<'a>(
        &'a self,
        body: Column<'a, M>,
        current: &'a Held,
        width: f32,
    ) -> View<'a> {
        let q = &self.traffic.intercept;
        let cols = table::columns(width, q.column_widths);
        let count = q.held.len();
        let height = self.intercept_table_height(count);
        let current_edited = q.live_change(current).is_some();
        let active_field = self.traffic.fields.pending_live_field();
        let rows = table::rows(q.table.visible(count, height), count, height, |index| {
            let item = &q.held[index];
            let changed = q.live_change(item);
            let kind = if item.websocket_frame().is_some() {
                RowKind::WebSocketFrame
            } else if item.is_websocket_upgrade() {
                RowKind::WebSocketUpgrade
            } else if item.is_event_stream() {
                RowKind::EventStream
            } else {
                RowKind::Http
            };
            let length = match (changed, item.message_length()) {
                (Some(size), _) => size.total.to_string(),
                (None, Some(bytes)) => bytes.to_string(),
                (None, None) => format!("{} shown", item.displayed_length()),
            };
            mouse_area(intercept_row(
                &cols,
                QueueMessage {
                    time: &item.entry.time,
                    summary: q.live_summary(item),
                    response: item.response,
                    request_id: if item.response {
                        item.captured_for()
                    } else {
                        Some(item.id)
                    },
                    length,
                    kind,
                    edited: changed.is_some() || q.pending_field(item.id, active_field).is_some(),
                },
                item.id == current.id,
                item.highlight(),
                send(A::LiveSelect(item.id)),
            ))
            .on_right_press(send(A::LiveContext(item.id)))
            .into()
        });
        let panel = body
            .push(
                q.table
                    .navigation(count, height, |i| send(A::LiveNavigate(q.held[i].id))),
            )
            .push(hline())
            .push(table::column_header(cols))
            .push(rows)
            .push(divider(Part::Intercept, height, false));

        let id = current.id;
        let (pane_width, inspector) = self.message_layout();

        if let Some(kind) = current.websocket_frame() {
            let kind_label = match kind {
                WebSocketFrameKind::Text => "WebSocket text frame",
                WebSocketFrameKind::Binary => "WebSocket binary frame",
            };
            let url = websocket_url(&current.entry.url);
            let draft = q.live_edits.get(&id);
            let bytes = draft
                .map(|d| d.raw.len() as u64)
                .or(current.length)
                .unwrap_or_default();
            let size = match current.seconds_remaining(std::time::Instant::now()) {
                Some(left) => format!("{bytes} bytes · {left} s left"),
                None => format!("{bytes} bytes"),
            };
            let mut bar = row![
                title(kind_label),
                (pane_width > 600.).then(|| label(frame_direction(current.response)).tone(ACCENT)),
                (pane_width > 460.).then(|| label(size).size(12)),
                space().width(Fill),
            ]
            .spacing(10)
            .align_y(Center)
            .padding([5, 9]);
            if current.is_editable() {
                if draft.is_some_and(|d| !d.preview) {
                    bar = bar.push(btn("Preview", send(A::LivePreview(id))));
                } else {
                    bar = bar.push(btn("Edit", send(A::LiveEdit(id))));
                }
                if current_edited {
                    bar = bar.push(btn("Revert", send(A::LiveRevert(id))));
                }
            }
            if pane_width > 530. {
                bar = bar.push(link("Copy URL", M::Copy(url)));
            }
            let content: View = if let Some(d) = draft.filter(|d| !d.preview) {
                self.intercept_editor(&d.editor, None, false, Target::Local(id), pane_width)
            } else if let Some(pane) = &q.live_frame_pane {
                pane.view(
                    false,
                    pane_width.max(180.),
                    message_view::Layout::Columns,
                    false,
                    self.height / self.zoom < 680.,
                )
                .map(move |m| live_message(id, m))
            } else {
                space().height(Fill).into()
            };
            let message = column![
                bar,
                hline(),
                (kind == WebSocketFrameKind::Binary).then(|| {
                    label("Read only. Raw shows Base64. Hex shows the original bytes.").size(12)
                }),
                content
            ]
            .width(Fill)
            .height(Fill);
            return panel
                .push(self.intercept_inspector(message.into(), inspector.is_none()))
                .into();
        }

        let Some(pane) = &q.live_http_pane else {
            return panel.into();
        };
        let target = Target::Local(id);
        let preview = |has_draft: bool| {
            pane.view(
                current.response,
                pane_width.max(180.),
                message_view::Layout::Columns,
                false,
                self.height / self.zoom < 680.,
            )
            .map(move |message| match message {
                M::Pane(_, message_view::Action::Mode(mode)) if has_draft => {
                    send(A::HttpMode(target, mode))
                }
                other => live_message(id, other),
            })
        };
        let content: View<'_> = if let Some(draft) = q.live_edits.get(&id) {
            let side = if current.response {
                "Response"
            } else {
                "Request"
            };
            let mode = if draft.preview {
                "Read-only preview"
            } else if current.edits_copy_only() {
                "Local copy"
            } else {
                "Live intercept"
            };
            let mut bar = row![
                title(side),
                (pane_width > 440.).then(|| label(mode).tone(ACCENT)),
                space().width(Fill),
                if draft.preview {
                    btn(
                        if current.edits_copy_only() {
                            "Edit copy"
                        } else {
                            "Edit"
                        },
                        send(A::LiveEdit(id)),
                    )
                } else {
                    btn("Preview", send(A::LivePreview(id)))
                },
            ]
            .spacing(8)
            .align_y(Center)
            .padding([5, 9]);
            if current_edited {
                bar = bar.push(btn("Revert", send(A::LiveRevert(id))));
            }
            let body_view = if draft.preview {
                preview(true)
            } else {
                self.http_editor(draft, target, current.response, pane_width)
            };
            let pending = q.pending_field(id, active_field).is_some();
            column![
                bar,
                current.edits_copy_only().then(|| container(
                    label(
                        "Forward uses the original message. Use Save item to keep your edited copy."
                    )
                    .size(12)
                    .tone(ACCENT)
                )
                .padding([3, 9])),
                pending.then(|| container(
                    row![
                        label("Pending field edit. Apply or cancel it in Inspector.")
                            .size(12)
                            .tone(ORANGE),
                        link("Show edit", send(A::LiveReviewField(id))),
                    ]
                    .spacing(8)
                    .align_y(Center)
                )
                .padding([3, 9])),
                hline(),
                body_view
            ]
            .width(Fill)
            .height(Fill)
            .into()
        } else {
            preview(false)
        };
        panel
            .push(self.intercept_inspector(content, inspector.is_none()))
            .into()
    }

    pub(in crate::traffic) fn live_inspector_status<'a>(&'a self, item: &'a Held) -> View<'a> {
        let entry = &item.entry;
        let wait = match item.seconds_remaining(std::time::Instant::now()) {
            Some(seconds) => format!("{seconds} s left"),
            None => "No queue timeout".into(),
        };
        let listener = format!(
            "Listener {} · {wait}",
            entry.listener_port.unwrap_or_default()
        );
        if let Some(kind) = item.websocket_frame() {
            let url = websocket_url(&entry.url);
            let opcode = match kind {
                WebSocketFrameKind::Binary => "Binary · Opcode 2",
                WebSocketFrameKind::Text => "Text · Opcode 1",
            };
            let edited = self.traffic.intercept.live_change(item);
            return column![
                bold("WebSocket message held"),
                label(frame_direction(item.response)),
                label(opcode),
                label(listener),
                label(url.clone()),
                item.length
                    .map(|len| label(format!("Original length  {len} bytes"))),
                edited.map(|size| label(format!("Draft length  {} bytes", size.total))),
                link("Copy URL", M::Copy(url)),
                link("Notes", send(A::LiveNotes(item.id))),
            ]
            .spacing(6)
            .padding(8)
            .width(Fill)
            .into();
        }
        let status = if !item.response {
            "Request held"
        } else if item.request_was_held() {
            "Response held · Request was intercepted"
        } else {
            "Response held · Request was not intercepted"
        };
        let queue = &self.traffic.intercept;
        let saved = queue.pending.rows().len();
        let url = queue.live_url(item);
        let edited = queue.live_change(item);
        let editing = queue.live_editor(item.id).is_some();
        column![
            bold(status),
            item.captured_for().map(|request_id| {
                label(format!("Response #{} for request #{request_id}", item.id)).tone(ACCENT)
            }),
            label(listener),
            item.has_request_comparison().then(|| {
                link("Compare request with original", send(A::CompareRelatedRequest(item.id)))
            }),
            label(url.clone()),
            label(match (item.message_length(), item.length) {
                (Some(total), Some(body)) => format!("Original  {total} bytes total · {body} body bytes"),
                (Some(total), None) => format!("Original  {total} bytes total"),
                (None, _) if item.is_event_stream() => {
                    format!("{} header bytes shown · Stream length unknown", item.displayed_length())
                }
                (None, Some(body)) => {
                    format!("Summary  {} bytes shown · {body} body bytes reported", item.displayed_length())
                }
                (None, None) => format!("Summary  {} bytes shown · Full length unknown", item.displayed_length()),
            })
            .size(12),
            edited.map(|size| {
                label(format!("Draft  {} bytes total · {} body bytes", size.total, size.body)).size(12)
            }),
            link("Copy URL", M::Copy(url)),
            label(match (item.is_websocket_upgrade(), item.response) {
                (true, false) => "WebSocket opening. Forward contacts the target server. Drop cancels before connecting.",
                (true, true) if entry.status == 101 => "WebSocket accepted. Forward opens the connection. Drop closes it before any frames are delivered.",
                (true, true) => "WebSocket opening failed. Forward returns the HTTP status. Drop returns 403.",
                (false, true) if item.is_event_stream() => "Server-sent events. Forward starts the stream. Drop closes it and returns 403.",
                (false, _) if item.edits_copy_only() => "Local service summary. Forward uses the original message.",
                (false, _) if editing => "Pretty and Raw edit the same text. Hex shows the current bytes.",
                (false, true) => "Live response held. Click Edit to modify headers or body before forwarding to the client.",
                (false, false) => "Live request held. Click Edit to modify method, headers, or body before forwarding to the server.",
            })
            .size(12),
            (saved > 0).then(|| label(format!("{saved} saved items waiting"))),
        ]
        .spacing(6)
        .padding(8)
        .width(Fill)
        .into()
    }
}
