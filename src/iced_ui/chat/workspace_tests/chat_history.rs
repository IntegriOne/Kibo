use super::*;
use sessions_db::{SessionFilter, list_sessions, load_session};
use std::path::Path;

fn fixture(dir: &tempfile::TempDir) -> home::Home {
    home::Home::new(dir.path().to_owned(), Some(Path::new("meeting.osp")))
}
fn reply(app: &mut App, text: &str) {
    let s = active(app);
    s.editor = text_editor::Content::with_text(text);
    let id = Arc::new(());
    let (_, handle) = Task::<M>::none().abortable();
    s.pending = Some((id.clone(), handle));
    finish(
        app,
        msg(Action::Update(
            id,
            Progress::Reply(Ok(Reply::Text("Noted".into()))),
        )),
    );
    assert_eq!(active(app).turns.last().unwrap().input, text);
}
fn text_with_opt_in(h: &home::Home) -> App {
    let mut app = reopen(h);
    reply(&mut app, "Draft agenda");
    assert!(active(&mut app).db_id.is_none());
    finish(&mut app, msg(Action::Journal(J::Keep(true))));
    assert!(active(&mut app).record.keep);
    app
}
fn rename(app: &mut App) {
    for event in [J::Rename, J::Title("Monday".into()), J::CommitTitle] {
        finish(app, msg(Action::Journal(event)));
    }
}
fn messages(h: &home::Home) -> Vec<String> {
    let db = sessions_db::open(h).unwrap();
    let mut q = db
        .prepare("SELECT content FROM messages WHERE role='user' ORDER BY id")
        .unwrap();
    q.query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
}
#[test]
fn automatic_title_and_body_survive_first_import() {
    let dir = tempfile::tempdir().unwrap();
    let h = fixture(&dir);
    drop(text_with_opt_in(&h));
    let app = reopen(&h);
    let matches: Vec<_> = app
        .chat
        .sessions
        .iter()
        .filter(|s| s.turns.first().is_some_and(|t| t.input == "Draft agenda"))
        .collect();
    assert_eq!(matches.len(), 1);
    assert_eq!(messages(&h), ["Draft agenda"]);

    assert_eq!(matches[0].name(), "Draft agenda");
}
#[test]
fn second_reply_after_opt_in_does_not_duplicate_the_first() {
    let dir = tempfile::tempdir().unwrap();
    let h = fixture(&dir);
    let mut app = text_with_opt_in(&h);
    reply(&mut app, "Tomorrow");
    assert_eq!(messages(&h), ["Draft agenda", "Tomorrow"]);
}
#[test]
fn delete_after_opt_in_and_second_reply_removes_whole_conversation() {
    let dir = tempfile::tempdir().unwrap();
    let h = fixture(&dir);
    let mut app = text_with_opt_in(&h);
    reply(&mut app, "Tomorrow");
    finish(&mut app, msg(Action::Delete));
    drop(app);
    let next = reopen(&h);

    assert!(next.chat.saved_sessions.is_empty());
    assert!(messages(&h).is_empty());
}
#[test]
fn rename_keeps_imported_id_on_next_restart() {
    let dir = tempfile::tempdir().unwrap();
    let h = fixture(&dir);
    drop(text_with_opt_in(&h));
    let mut app = reopen(&h);
    let id = app.chat.saved_sessions[0].id;
    finish(&mut app, msg(Action::OpenSavedSession(id)));
    assert_eq!(active(&mut app).db_id, Some(id));
    rename(&mut app);
    drop(app);
    let next = reopen(&h);
    let tab = next
        .chat
        .sessions
        .iter()
        .find(|s| s.name() == "Monday")
        .unwrap();
    let saved = next
        .chat
        .saved_sessions
        .iter()
        .find(|s| s.title == "Monday")
        .unwrap();
    assert_eq!(saved.id, id);
    assert_eq!(tab.db_id, Some(id));
}
#[test]
fn failed_delete_does_not_commit_a_tombstone() {
    let dir = tempfile::tempdir().unwrap();
    let h = fixture(&dir);
    drop(text_with_opt_in(&h));
    let mut app = reopen(&h);
    let id = app.chat.saved_sessions[0].id;
    let db = sessions_db::open(&h).unwrap();
    db.execute("UPDATE sessions SET legacy_key='legacy' WHERE id=?1", [id])
        .unwrap();
    assert!(sessions_db::deleted_legacy_keys(&db).is_empty());
    db.execute_batch("CREATE TRIGGER keep_session BEFORE DELETE ON sessions BEGIN SELECT RAISE(ABORT,'fixture'); END;").unwrap();
    finish(&mut app, msg(Action::DeleteSavedSession(id)));
    assert!(load_session(&db, id).unwrap().is_some());
    assert!(app.chat.saved_sessions.iter().any(|r| r.id == id));
    assert!(app.chat.journal.db_error.is_some());
    assert_eq!(sessions_db::deleted_legacy_keys(&db).len(), 0);
}
#[test]
fn agent_rename_after_resume_stays_out_of_the_legacy_text_journal() {
    let dir = tempfile::tempdir().unwrap();
    let h = fixture(&dir);
    let mut app = reopen(&h);
    finish(&mut app, msg(Action::New));
    reply(&mut app, "Tuesday agenda");
    let id = active(&mut app).db_id.unwrap();
    assert!(!h.sessions.exists());
    drop(app);
    let mut next = reopen(&h);
    finish(&mut next, msg(Action::OpenSavedSession(id)));
    assert!(active(&mut next).tools_enabled);
    rename(&mut next);
    let mirrored = std::fs::read_to_string(&h.sessions)
        .unwrap_or_default()
        .contains("Tuesday agenda");
    drop(next);
    let again = reopen(&h);
    assert_eq!(again.chat.saved_sessions.len(), 1);

    assert!(!mirrored);
}
#[test]
fn opted_out_agent_stays_memory_only_on_an_ordinary_reply() {
    let dir = tempfile::tempdir().unwrap();
    let h = fixture(&dir);
    let mut app = reopen(&h);
    finish(&mut app, msg(Action::New));
    finish(&mut app, msg(Action::ToggleSaveSqlite(false)));
    reply(&mut app, "Temporary agenda");
    assert!(active(&mut app).db_id.is_none());
    assert!(!h.sessions.exists());
    assert!(messages(&h).is_empty());
}
#[test]
fn resume_does_not_mix_a_custom_model_with_another_custom_endpoint() {
    let dir = tempfile::tempdir().unwrap();
    let h = fixture(&dir);
    let mut app = reopen(&h);
    let mut profile = Provider::Custom.profile();
    profile.url = "https://first.example.test/v1".into();
    profile.model = "first-model".into();
    provider_store::save_active_profile(&h, &profile, "").unwrap();
    let s = active(&mut app);
    s.profile = profile.clone();
    s.record.keep = true;
    s.turns.push(Exchange {
        time: "11:00".to_owned(),
        input: "Notes".into(),
        output: "Summary".into(),
        ..Default::default()
        });
    app.chat.persist_session_db(app.chat.index, None);
    let id = active(&mut app).db_id.unwrap();
    drop(app);
    let mut next = reopen(&h);
    let mut second = Provider::Custom.profile();
    second.url = "https://second.example.test/v1".into();
    second.model = "second-model".into();
    second.key = Zeroizing::new("fixture-only".to_owned());
    provider_store::save_active_profile(&h, &second, "").unwrap();
    active(&mut next).profile = second;
    finish(&mut next, msg(Action::OpenSavedSession(id)));
    let resumed = active(&mut next);
    assert_eq!(resumed.db_id, Some(id));
    assert_eq!(resumed.profile.model, "first-model");
    assert_eq!(resumed.profile.url, profile.url);
}
#[test]
fn migrated_archived_chat_keeps_its_database_id() {
    let dir = tempfile::tempdir().unwrap();
    let h = fixture(&dir);
    h.prepare().unwrap();
    let row = serde_json::json!([{"provider":"OpenAI","record":{"title":"Planning","keep":true,"archived":true},"turns":[{"time":"09:00","input":"Agenda","output":"OK"}]}]);
    std::fs::write(&h.sessions, serde_json::to_vec(&row).unwrap()).unwrap();
    let mut app = reopen(&h);
    finish(
        &mut app,
        msg(Action::SessionFilter(SessionFilter::Archived)),
    );
    let rows = list_sessions(
        &sessions_db::open(&h).unwrap(),
        SessionFilter::Archived,
        "",
        10,
    )
    .unwrap();
    assert_eq!(rows.len(), 1);
    let tab = app
        .chat
        .sessions
        .iter()
        .find(|s| s.name() == "Planning")
        .unwrap();
    assert_eq!(tab.db_id, Some(rows[0].id));
}

#[test]
fn agent_chat_continues_on_another_project_and_again_without_a_project() {
    let dir = tempfile::tempdir().unwrap();
    let a = fixture(&dir);
    let b = home::Home::new(a.root.clone(), Some(Path::new("other.osp")));
    let mut app = reopen(&a);
    finish(&mut app, msg(Action::New));
    reply(&mut app, "First agenda");
    let id = active(&mut app).db_id.unwrap();
    drop(app);

    let mut next = reopen(&b);
    assert_eq!(next.chat.saved_sessions.len(), 1);
    next.width = 1280. * next.zoom;
    next.height = 720. * next.zoom;
    click_chat_control(&mut next, false, "First agenda");
    assert_eq!(active(&mut next).db_id, Some(id));
    assert_eq!(active(&mut next).turns[0].input, "First agenda");
    assert_eq!(active(&mut next).autonomy_policy, AutonomyPolicy::Manual);
    assert!(!active(&mut next).record.keep);
    assert!(active(&mut next).pending.is_none());
    assert!(active(&mut next).save_sqlite);
    active(&mut next).editor = text_editor::Content::with_text("Follow up");
    let count = next.chat.sessions.len();
    finish(&mut next, msg(Action::New));
    finish(&mut next, msg(Action::OpenSavedSession(id)));
    assert_eq!(next.chat.sessions.len(), count + 1);
    assert_eq!(active(&mut next).editor.text(), "Follow up");
    reply(&mut next, "Follow up");
    assert_eq!(active(&mut next).db_id, Some(id));
    drop(next);
    let mut third = reopen(&home::Home::new(a.root.clone(), None));
    finish(
        &mut third,
        msg(Action::Journal(J::Filter("Follow up".into()))),
    );
    assert_eq!(third.chat.saved_sessions.len(), 1);
    finish(&mut third, msg(Action::OpenSavedSession(id)));
    assert_eq!(active(&mut third).turns.len(), 2);
    assert_eq!(active(&mut third).turns[1].input, "Follow up");
    assert!(!a.sessions.exists());
}

#[test]
fn short_dock_keeps_session_controls_clickable_with_a_wrapped_title() {
    let mut app = open();
    app.width = 360. * app.zoom;
    app.height = 460. * app.zoom;
    active(&mut app).record.title =
        "Weekly planning and meeting notes for the upcoming release and quarterly report".into();
    finish(&mut app, msg(Action::Page(Page::History)));

    click_chat_control(&mut app, true, "Rename");
    assert!(app.chat.journal.renaming.is_some());
    finish(&mut app, msg(Action::Journal(J::Title("Planning".into()))));
    click_chat_control(&mut app, true, "Save name");
    assert_eq!(active(&mut app).record.title, "Planning");
    click_chat_control(&mut app, true, "Archive");
    assert!(active(&mut app).record.archived);
    click_chat_control(&mut app, true, "Restore");
    assert!(!active(&mut app).record.archived);
}

fn click_chat_control(app: &mut App, dock: bool, label: &str) {
    use iced::mouse;
    let size = iced::Size::new(app.width / app.zoom, app.height / app.zoom);
    let mut renderer = crate::tests::renderer(crate::FACE, iced::Pixels(16.));
    let mut tree = iced_runtime::UserInterface::build(
        app.chat_view(dock),
        size,
        Default::default(),
        &mut renderer,
    );
    let mut layout = TestLayout::default();
    tree.operate(&renderer, &mut layout);
    let point = layout.point(label, 0);
    assert!(
        iced::Rectangle::with_size(size).contains(point),
        "{label} at {point:?} on {size:?}"
    );
    let mut messages = Vec::new();
    let _ = tree.update(
        &[
            iced::Event::Mouse(mouse::Event::CursorMoved { position: point }),
            iced::Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)),
            iced::Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)),
        ],
        mouse::Cursor::Available(point),
        &mut renderer,
        &mut iced_runtime::core::clipboard::Null,
        &mut messages,
    );
    drop(tree);
    for message in messages {
        finish(app, message);
    }
}

#[test]
fn migration_remaps_colliding_ids_and_does_not_revive_a_deleted_chat() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("Kibo data");
    std::fs::create_dir_all(&target).unwrap();
    for title in ["Budget", "Travel"] {
        let seed = home::Home::new(dir.path().join(title), None);
        let mut app = reopen(&seed);
        finish(&mut app, msg(Action::New));
        reply(&mut app, title);
        assert_eq!(active(&mut app).db_id, Some(1));
        drop(app);
        let old = home::Home::new(target.clone(), Some(Path::new(title)));
        let folder = old.project.join("sessions");
        std::fs::create_dir_all(&folder).unwrap();
        let file = folder.join("sessions.db");
        std::fs::copy(sessions_db::db_path(&seed), &file).unwrap();
        let conn = rusqlite::Connection::open(&file).unwrap();
        conn.execute_batch("ALTER TABLE sessions DROP COLUMN profile_key; ALTER TABLE sessions ADD COLUMN project_id TEXT NOT NULL DEFAULT 'old';")
            .unwrap();
    }
    let h = home::Home::new(target, None);
    let mut app = reopen(&h);
    assert!(
        app.chat.journal.db_error.is_none(),
        "{:?}",
        app.chat.journal.db_error
    );
    assert_eq!(app.chat.saved_sessions.len(), 2);
    let ids = app.chat.saved_sessions.clone();
    assert_ne!(ids[0].id, ids[1].id);
    for row in &ids {
        finish(&mut app, msg(Action::OpenSavedSession(row.id)));
        assert_eq!(active(&mut app).turns[0].input, row.title);
    }
    finish(&mut app, msg(Action::DeleteSavedSession(ids[0].id)));
    assert_eq!(active(&mut app).db_id, Some(ids[1].id));
    drop(app);
    let again = reopen(&h);
    assert_eq!(again.chat.saved_sessions.len(), 1);
    assert_eq!(again.chat.saved_sessions[0].id, ids[1].id);
}

#[test]
fn a_damaged_legacy_file_does_not_hide_other_chats_or_duplicate_them_on_retry() {
    let dir = tempfile::tempdir().unwrap();
    let h = fixture(&dir);
    let path = |c: char| {
        let folder = h
            .root
            .join("projects")
            .join(c.to_string().repeat(64))
            .join("sessions");
        std::fs::create_dir_all(&folder).unwrap();
        folder.join("chats.json")
    };
    let damaged = path('a');
    std::fs::write(&damaged, b"unreadable").unwrap();
    std::fs::write(path('b'),r#"[{"provider":"OpenAI","record":{"title":"Minutes"},"turns":[{"input":"Hello","output":"Hi"}]}]"#).unwrap();
    let app = reopen(&h);
    assert!(app.chat.journal.db_error.is_some());
    assert_eq!(app.chat.saved_sessions.len(), 1);
    assert_eq!(app.chat.saved_sessions[0].title, "Minutes");
    assert_eq!(std::fs::read(&damaged).unwrap(), b"unreadable");
    std::fs::write(&damaged, b"[]").unwrap();
    let retry = reopen(&h);
    assert!(retry.chat.journal.db_error.is_none());
    assert_eq!(retry.chat.saved_sessions.len(), 1);
}

#[test]
fn search_discards_an_older_page_that_finishes_after_the_filter_changes() {
    let dir = tempfile::tempdir().unwrap();
    let h = fixture(&dir);
    let mut app = reopen(&h);
    finish(&mut app, msg(Action::New));
    reply(&mut app, "Weekly meeting");
    let rows = app.chat.saved_sessions.clone();
    let token = Arc::new(());
    app.chat.journal.loading_older = Some(token.clone());
    finish(&mut app, msg(Action::Journal(J::Filter("daily".into()))));
    finish(&mut app, msg(Action::OlderSessionsLoaded(token, Ok(rows))));
    assert!(app.chat.saved_sessions.is_empty());
    assert!(!app.chat.journal.has_more);
}

#[test]
fn old_notes_merge_once_and_are_shared_without_automatic_prompt_insertion() {
    let dir = tempfile::tempdir().unwrap();
    for title in ["Budget", "Travel"] {
        let old = home::Home::new(dir.path().to_owned(), Some(Path::new(title)));
        let folder = old.project.join("memory");
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(
            folder.join("MEMORY.md"),
            format!("# Kibo notes\n- {title}\n- Common\n"),
        )
        .unwrap();
    }
    let h = home::Home::new(dir.path().to_owned(), None);
    let mut app = reopen(&h);
    let path = h.agents.join("memory/NOTES.md");
    let contents = std::fs::read_to_string(&path).unwrap();
    assert!(contents.contains("Budget") && contents.contains("Travel"));
    assert_eq!(contents.matches("Common").count(), 1);
    assert!(!notes::prompt_memory_section(&h).contains("Budget"));
    for e in [
        notes::Event::Open(notes::Scope::Notes),
        notes::Event::Change("All meetings".into()),
        notes::Event::Add,
        notes::Event::Remove(0),
    ] {
        finish(&mut app, msg(Action::Notes(e)));
    }
    let again = fixture(&dir);
    let mut next = reopen(&again);
    finish(
        &mut next,
        msg(Action::Notes(notes::Event::Open(notes::Scope::Notes))),
    );
    let text = std::fs::read_to_string(&path).unwrap();
    assert_eq!(text.matches("- ").count(), 3);
    assert!(text.contains("All meetings"));
}

#[derive(Default)]
struct ScrollProbe {
    id: Option<iced::widget::Id>,
    viewport: iced::Rectangle,
    from_bottom: f32,
}

impl iced::advanced::widget::Operation for ScrollProbe {
    fn traverse(&mut self, visit: &mut dyn FnMut(&mut dyn iced::advanced::widget::Operation)) {
        visit(self);
    }
    fn scrollable(
        &mut self,
        id: Option<&iced::widget::Id>,
        bounds: iced::Rectangle,
        content: iced::Rectangle,
        translation: iced::Vector,
        _: &mut dyn iced::advanced::widget::operation::Scrollable,
    ) {
        if id == self.id.as_ref() {
            self.viewport = bounds;
            self.from_bottom = content.height - bounds.height - translation.y;
        }
    }
}

fn scroll_up(app: &mut App, id: &'static str) {
    use iced::mouse;
    let size = iced::Size::new(app.width / app.zoom, app.height / app.zoom);
    let mut renderer = crate::tests::renderer(crate::FACE, iced::Pixels(16.));
    let mut tree = iced_runtime::UserInterface::build(
        app.chat_view(false),
        size,
        Default::default(),
        &mut renderer,
    );
    let mut probe = ScrollProbe {
        id: Some(iced::widget::Id::new(id)),
        ..Default::default()
    };
    tree.operate(&renderer, &mut probe);
    assert!(probe.viewport.height > 0.);
    let mut messages = Vec::new();
    let _ = tree.update(
        &[iced::Event::Mouse(mouse::Event::WheelScrolled {
            delta: mouse::ScrollDelta::Pixels { x: 0., y: 100_000. },
        })],
        mouse::Cursor::Available(probe.viewport.center()),
        &mut renderer,
        &mut iced_runtime::core::clipboard::Null,
        &mut messages,
    );
    tree.operate(&renderer, &mut probe);
    let before = probe.from_bottom;
    assert!(before > 0.);
    let cache = tree.into_cache();
    for event in messages {
        finish(app, event);
    }
    let mut updated =
        iced_runtime::UserInterface::build(app.chat_view(false), size, cache, &mut renderer);
    updated.operate(&renderer, &mut probe);
    assert!(
        (probe.from_bottom - before).abs() < 1.0,
        "reading position changed by {} pixels",
        probe.from_bottom - before
    );
}

#[test]
fn wheel_loads_older_chats_and_earlier_messages_without_moving_the_reader() {
    let dir = tempfile::tempdir().unwrap();
    let h = fixture(&dir);
    let mut app = reopen(&h);
    app.width = 1280. * app.zoom;
    app.height = 720. * app.zoom;
    let count = SESSION_PAGE_SIZE + 7;
    let db = sessions_db::open(&h).unwrap();
    for i in 1..=count {
        db.execute("INSERT INTO sessions (title,kind,provider,tools_enabled,created_at,updated_at) VALUES (?1,'agent','OpenAI',1,10,10)",[format!("Agenda {i}")]).unwrap();
    }
    for i in 0..TRANSCRIPT_PAGE_SIZE + 5 {
        db.execute("INSERT INTO messages (session_id,seq,role,content,created_at) VALUES (1,?1,'user',?2,10)",rusqlite::params![i as i64, format!("Message {i}")]).unwrap();
    }
    drop(db);
    finish(&mut app, msg(Action::SessionFilter(SessionFilter::Agent)));
    assert_eq!(app.chat.saved_sessions.len(), SESSION_PAGE_SIZE);
    assert!(app.chat.journal.has_more);
    scroll_up(&mut app, HISTORY_ID);
    assert_eq!(app.chat.saved_sessions.len(), count);
    assert!(!app.chat.journal.has_more);
    assert!(
        app.chat
            .saved_sessions
            .iter()
            .map(|r| r.id)
            .eq((1..=count as i64).rev())
    );
    finish(&mut app, msg(Action::OpenSavedSession(1)));
    assert_eq!(active(&mut app).rendered.len(), TRANSCRIPT_PAGE_SIZE);
    assert_eq!(active(&mut app).first_rendered, 5);
    scroll_up(&mut app, TRANSCRIPT_ID);
    assert_eq!(active(&mut app).first_rendered, 0);
    assert_eq!(active(&mut app).rendered.len(), TRANSCRIPT_PAGE_SIZE + 5);
    assert_eq!(active(&mut app).turns[0].input, "Message 0");
}
