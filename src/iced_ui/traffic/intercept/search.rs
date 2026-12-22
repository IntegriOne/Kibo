//! Search the focused editor's current text. An edit invalidates byte offsets,
//! while cursor motion and unrelated UI updates leave the selection alone.
use super::*;
use iced::widget::column;
use message_view::{Action as PaneAction, Matches, SearchBar};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Target {
    Http(usize, bool),
    Frame(usize),
    Local(u64),
}

impl Target {
    pub(super) fn event(self, action: PaneAction) -> M {
        send(A::Search(self, action))
    }
}

#[derive(Default)]
pub(super) struct Search {
    pub(super) query: String,
    // The legacy panel has separate HTTP and WebSocket editors. Only keep the
    // text of an inactive search, never a second copy of a message or its hits.
    live_frame: Option<bool>,
    parked: [String; 2],
    // Saved WebSocket previews reuse the request pane. Keep the two terms
    // separate even when a live arrival temporarily hides the saved editor.
    frame_preview: bool,
    inactive_query: String,
    saved_editor: Option<usize>,
    indexed: Option<(Target, bool, bool, bool)>,
    pub(super) matches: Matches,
    pub(super) starts: Vec<usize>,
}

impl Search {
    pub(super) fn switch_live(&mut self, frame: Option<bool>) {
        if self.live_frame == frame {
            return;
        }
        // Put the current term back, temporarily restoring the archive term.
        if let Some(previous) = self.live_frame {
            std::mem::swap(&mut self.query, &mut self.parked[usize::from(previous)]);
        }
        if let Some(next) = frame {
            std::mem::swap(&mut self.query, &mut self.parked[usize::from(next)]);
        }
        self.live_frame = frame;
        self.matches = Matches::default();
        self.starts.clear();
        self.invalidate();
    }

    // A new editor starts at the top. Scroll it once without moving its
    // insertion point or turning the match into a replaceable selection.
    pub(super) fn scroll_new_editor(&self, editor: &mut text_editor::Content) {
        if let Some(first) = self.matches.ranges.first() {
            let line = self
                .starts
                .partition_point(|&start| start <= first.start)
                .saturating_sub(1);
            if line > 2 {
                editor.perform(text_editor::Action::Scroll {
                    lines: i32::try_from(line - 2).unwrap_or(i32::MAX),
                });
            }
        }
    }

    pub(super) fn invalidate(&mut self) {
        self.indexed = None;
    }

    fn refresh(
        &mut self,
        target: Target,
        editor: &mut text_editor::Content,
        prefs: &settings::Preferences,
    ) {
        let key = (target, prefs.case_sensitive, prefs.regex, prefs.auto_scroll);
        if self.indexed == Some(key) {
            return;
        }
        self.indexed = Some(key);
        if self.query.is_empty() {
            self.matches = Matches::default();
            self.starts.clear();
            return;
        }
        self.matches = Matches::search(
            &editor.text(),
            &self.query,
            prefs.case_sensitive,
            prefs.regex,
        );
        self.matches.index_editor(editor, &mut self.starts);
        self.matches.resume_selection(editor, &self.starts);
    }
}

impl Queue {
    pub(crate) fn search_highlights(&self) -> (&Matches, &[usize]) {
        (&self.search.matches, &self.search.starts)
    }

    pub(super) fn search_target(&self) -> Option<Target> {
        if let Some(item) = self.live() {
            return self.live_editor(item.id).map(|_| Target::Local(item.id));
        }
        match self.pending.current()? {
            Item::Http(id) => {
                let response = self.pending.is_response(id);
                self.editor(id, response)
                    .map(|_| Target::Http(id, response))
            }
            Item::Frame(id) => self
                .saved
                .get(&id)?
                .editor
                .as_ref()
                .map(|_| Target::Frame(id)),
        }
    }

    fn search_editor(
        &mut self,
        target: Target,
    ) -> Option<(&mut Search, &mut text_editor::Content)> {
        let editor = match target {
            Target::Http(id, side) => &mut self.edits.get_mut(&(id, side))?.editor,
            Target::Local(id) => &mut self.live_edits.get_mut(&id)?.editor,
            Target::Frame(id) => self.saved.get_mut(&id)?.editor.as_mut()?,
        };
        Some((&mut self.search, editor))
    }

    pub(in crate::traffic) fn sync_search(&mut self, prefs: &settings::Preferences) {
        if let Some(target) = self.search_target()
            && let Some((search, editor)) = self.search_editor(target)
        {
            search.refresh(target, editor, prefs);
        } else {
            self.search.invalidate();
        }
    }

    pub(super) fn search_action(
        &mut self,
        target: Target,
        action: PaneAction,
        prefs: &settings::Preferences,
    ) -> Task<M> {
        if self.search_target() != Some(target) {
            return Task::none();
        }
        let Some((search, editor)) = self.search_editor(target) else {
            return Task::none();
        };
        match action {
            PaneAction::Find(query) => {
                search.query = query;
                search.invalidate();
                search.refresh(target, editor, prefs);
                // A newly entered query always starts at its first result.
                search.matches.active = None;
                if prefs.auto_scroll {
                    search
                        .matches
                        .select_in_editor(editor, &search.starts, true);
                }
            }
            PaneAction::Next(forward) => {
                search.refresh(target, editor, prefs);
                if search
                    .matches
                    .select_in_editor(editor, &search.starts, forward)
                    .is_some()
                {
                    return operation::focus("intercept-copy");
                }
            }
            PaneAction::FocusSearch => {
                return operation::focus("intercept-query")
                    .chain(operation::select_all("intercept-query"));
            }
            _ => {}
        }
        Task::none()
    }
}

impl App {
    pub(in crate::traffic) fn sync_saved_search(&mut self) {
        let reviewing = self.intercept_page();
        let queue = &mut self.traffic.intercept;
        let frame = reviewing && queue.current_frame().is_some();
        let editor = match queue.search_target() {
            Some(Target::Http(_, response)) if reviewing => Some(usize::from(response)),
            Some(Target::Frame(_)) if reviewing => Some(0),
            _ => None,
        };
        let search = &mut queue.search;
        if search.frame_preview == frame && search.saved_editor == editor {
            return;
        }
        // Save only on leaving a text editor, so typing a query doesn't
        // rebuild a hidden preview or move the editor's cursor.
        if let Some(side) = search.saved_editor {
            let query = match search.live_frame {
                Some(previous) => &mut search.parked[usize::from(previous)],
                None => &mut search.query,
            };
            self.panes[side].swap_search_query(query);
        }
        if search.frame_preview != frame {
            self.panes[0].swap_search_query(&mut search.inactive_query);
            search.frame_preview = frame;
        }
        search.saved_editor = editor;
        if let Some(side) = editor {
            search.query.clone_from(&self.panes[side].query);
        }
        search.invalidate();
    }

    pub(super) fn search_options(&self) -> View<'_> {
        column![
            title("Message search"),
            message_view::search_preferences(&self.settings.store.current),
            hline(),
            label(crate::platform::shortcut("Press Ctrl+S in the editor to search. Use Enter or the arrows to select a match. Ctrl+, moves back and Ctrl+. moves forward.")),
            row![space().width(Fill), primary("Close", M::Dismiss)],
        ].width(360).spacing(10).into()
    }

    pub(super) fn intercept_editor<'a>(
        &'a self,
        editor: &'a text_editor::Content,
        raw_http: Option<&str>,
        response: bool,
        target: Target,
        width: f32,
    ) -> View<'a> {
        let input = crate::shortcuts::history_editor(
            editor,
            move |event| send(target.input(event)),
            move |key| send(target.command(key)),
            move |action| target.event(action),
        );
        let content = self.local_copy_input(editor, raw_http, response, input);
        let context = match target {
            Target::Local(id) => send(A::LiveContext(id)),
            _ => self
                .traffic
                .intercept
                .archive_editor()
                .map_or(M::Ignore, |key| {
                    M::Toggle(Popup::Editor(crate::edit_menu::Menu::Archive(
                        key,
                        crate::edit_menu::Page::Main,
                    )))
                }),
        };
        let content = mouse_area(content).on_right_press(context);
        let state = &self.traffic.intercept.search;
        let prefs = &self.settings.store.current;
        let bar = SearchBar {
            query: &state.query,
            hits: &state.matches,
            id: Id::new("intercept-query"),
            custom: prefs.regex || prefs.case_sensitive,
            settings: menu(Menu::SearchOptions),
        }
        .view(width, self.height / self.zoom < 680., move |action| {
            target.event(action)
        });
        column![content, hline(), bar]
            .width(Fill)
            .height(Fill)
            .into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use text_editor::{Action as Input, Edit};

    #[test]
    fn proxy_intercept_editor_search_tracks_text_preview_and_current_message() {
        let mut app = App::default();
        app.load_capture(std::path::Path::new(
            "src/iced_ui/projects/fixtures/rust-v7.otr1",
        ))
        .unwrap();
        app.go(Tab::Proxy, 0);
        let run = |app: &mut App, a| {
            let _ = app.update(send(a));
        };
        let http = Target::Http(0, false);
        run(&mut app, A::LoadHistory);
        run(&mut app, A::Edit);
        run(&mut app, A::Input(0, false, Input::SelectAll));
        let raw = "GET / HTTP/1.1\r\nX-Test: Café\r\n\r\n猫\ncafé";
        run(
            &mut app,
            A::Input(0, false, Input::Edit(Edit::Paste(raw.to_owned().into()))),
        );
        app.settings.store.current.auto_scroll = true;
        run(&mut app, A::Search(http, PaneAction::Find("café".into())));
        let selected = |app: &App| app.traffic.intercept.editor(0, false).unwrap().selection();
        assert_eq!(selected(&app).as_deref(), Some("Café"));
        run(&mut app, A::Search(http, PaneAction::Next(false)));
        assert_eq!(selected(&app).as_deref(), Some("café"));
        run(&mut app, A::Input(0, false, Input::Edit(Edit::Delete)));
        assert_eq!(app.traffic.intercept.search.matches.ranges.len(), 1);
        run(&mut app, A::EditKey(0, false, Command::Undo));
        assert_eq!(app.traffic.intercept.search.matches.ranges.len(), 2);
        run(&mut app, A::Preview(0, false));
        assert_eq!(app.panes[0].query, "café");
        run(&mut app, A::Edit);
        app.settings.store.current.case_sensitive = true;
        let _ = app.sync_panes();
        assert_eq!(app.traffic.intercept.search.matches.ranges.len(), 1);
        app.settings.store.current.regex = true;
        run(&mut app, A::Search(http, PaneAction::Find("[".into())));
        assert!(app.traffic.intercept.search.matches.invalid);
        run(&mut app, A::ShowResponse);
        run(&mut app, A::Edit);
        let response = Target::Http(0, true);
        run(
            &mut app,
            A::Search(response, PaneAction::Find("Hello".into())),
        );
        run(&mut app, A::Search(http, PaneAction::Find("stale".into())));
        assert_eq!(app.traffic.intercept.search.matches.ranges.len(), 500);
        run(&mut app, A::Search(response, PaneAction::Next(true)));
        assert_eq!(app.traffic.intercept.search.matches.active, Some(1));
        assert_eq!(app.traffic.intercept.draft(0, false), Some(raw));
        run(&mut app, A::ReviewFrames(vec![(1, 0)]));
        run(&mut app, A::Frame(0, FrameAction::Select));
        run(&mut app, A::Frame(0, FrameAction::Edit));
        run(
            &mut app,
            A::Search(Target::Frame(0), PaneAction::Find("test".into())),
        );
        assert_eq!(
            app.traffic
                .intercept
                .archived_editor()
                .unwrap()
                .1
                .selection()
                .as_deref(),
            Some("test")
        );
        drop(app.intercept_view());
        assert_eq!(app.project.entries[1].frames[0].data, "test");
        run(&mut app, A::Select(0));
        assert_eq!(app.traffic.intercept.search.query, "Hello");
        assert_eq!(app.traffic.intercept.search.matches.active, Some(1));
        run(&mut app, A::ShowRequest);
        assert_eq!(app.traffic.intercept.search.query, "[");
        assert!(app.traffic.intercept.search.matches.invalid);
        run(&mut app, A::Frame(0, FrameAction::Select));
        assert_eq!(app.traffic.intercept.search.query, "test");
    }

    #[test]
    fn proxy_16_archived_hex_raw_pretty_inspector_and_cursor_stay_scoped_by_id() {
        let mut app = crate::traffic::tests::sample();
        let req_a = "GET /a?color=red HTTP/1.1\r\nHost: a.test\r\n\r\n";
        let req_b = "GET /b?color=green HTTP/1.1\r\nHost: b.test\r\n\r\n";
        app.project.entries[0].request = req_a.into();
        app.project.entries[1].request = req_b.into();
        app.settings.store.current.auto_scroll = true;
        app.go(Tab::Proxy, 0);

        let run = |app: &mut App, a| {
            let _ = app.update(send(a));
        };
        let target_a = Target::Http(0, false);
        run(&mut app, A::LoadHistory);
        run(&mut app, A::Edit);
        run(
            &mut app,
            A::HttpMode(target_a, crate::message_view::Mode::Hex),
        );

        // Change "red" -> "blu" in HexView -> reflected in Draft and Inspector.
        let offset = app
            .traffic
            .intercept
            .draft(0, false)
            .unwrap()
            .find("red")
            .unwrap();
        for (i, hex_byte) in ["62", "6c", "75"].into_iter().enumerate() {
            run(
                &mut app,
                A::HttpHex(0, false, hex_view::Action::Pick(offset + i)),
            );
            run(
                &mut app,
                A::HttpHex(0, false, hex_view::Action::Input(hex_byte.into())),
            );
            run(&mut app, A::HttpHex(0, false, hex_view::Action::Apply));
        }
        assert!(
            app.traffic
                .intercept
                .draft(0, false)
                .unwrap()
                .contains("color=blu")
        );

        // Switch back to Pretty/Raw -> insert 'e' -> select "blue" -> switch to B -> return to A.
        run(
            &mut app,
            A::HttpMode(target_a, crate::message_view::Mode::Pretty),
        );
        assert!(app.traffic.intercept.editor(0, false).is_some());
        run(&mut app, A::Input(0, false, Input::SelectAll));
        let edited_a = "GET /a?color=blue HTTP/1.1\r\nHost: a.test\r\n\r\n";
        run(
            &mut app,
            A::Input(
                0,
                false,
                Input::Edit(Edit::Paste(edited_a.to_owned().into())),
            ),
        );
        run(
            &mut app,
            A::Search(target_a, PaneAction::Find("blue".into())),
        );
        let cursor_a = app.traffic.intercept.editor(0, false).unwrap().cursor();
        assert_eq!(
            app.traffic
                .intercept
                .editor(0, false)
                .unwrap()
                .selection()
                .as_deref(),
            Some("blue")
        );

        run(
            &mut app,
            A::HttpMode(target_a, crate::message_view::Mode::Raw),
        );
        assert_eq!(
            app.traffic.intercept.editor(0, false).unwrap().cursor(),
            cursor_a
        );

        // Select B then return to A: B stays green, A preserves draft, cursor, selection & Raw mode.
        run(&mut app, A::Select(1));
        assert!(app.traffic.intercept.draft(1, false).is_none());
        assert!(app.traffic.selection.is_none());

        run(&mut app, A::Select(0));
        assert_eq!(app.traffic.intercept.draft(0, false), Some(edited_a));
        assert_eq!(
            app.traffic.intercept.editor(0, false).unwrap().cursor(),
            cursor_a
        );
        assert_eq!(
            app.traffic
                .intercept
                .editor(0, false)
                .unwrap()
                .selection()
                .as_deref(),
            Some("blue")
        );
        assert!(app.traffic.selection.is_some());
        assert_eq!(app.project.entries[0].request, req_a);
        assert_eq!(app.project.entries[1].request, req_b);
    }
}
