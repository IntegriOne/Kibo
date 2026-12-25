use super::*;

pub(crate) fn renderer(face: iced::Font, size: iced::Pixels) -> iced::Renderer {
    iced::Renderer::Secondary(iced_tiny_skia::Renderer::new(face, size))
}
use traffic::Event as TrafficEvent;

// Locate controls in the laid-out window. Tests still dispatch real mouse events.
#[derive(Default)]
pub(crate) struct TestLayout {
    labels: Vec<(String, iced::Rectangle)>,
    containers: Vec<iced::Rectangle>,
}

impl iced::advanced::widget::Operation for TestLayout {
    fn traverse(&mut self, visit: &mut dyn FnMut(&mut dyn iced::advanced::widget::Operation)) {
        visit(self);
    }
    fn container(&mut self, _: Option<&iced::widget::Id>, bounds: iced::Rectangle) {
        self.containers.push(bounds);
    }
    fn text(&mut self, _: Option<&iced::widget::Id>, bounds: iced::Rectangle, value: &str) {
        self.labels.push((value.to_owned(), bounds));
    }
}

impl TestLayout {
    pub(crate) fn window(app: &App, id: window::Id) -> Self {
        let size = if app.settings.id == Some(id) {
            iced::Size::new(app.settings.width, app.settings.height)
        } else {
            iced::Size::new(app.width / app.zoom, app.height / app.zoom)
        };
        Self::window_sized(app, id, size)
    }

    pub(crate) fn window_sized(app: &App, id: window::Id, size: iced::Size) -> Self {
        let mut renderer = renderer(FACE, iced::Pixels(16.));
        let mut tree = iced_runtime::UserInterface::build(
            app.window_view(id),
            size,
            Default::default(),
            &mut renderer,
        );
        let mut layout = Self::default();
        tree.operate(&renderer, &mut layout);
        // Scrollable pages also expose off-screen labels with the same name
        // as an open menu item. These tests click the initial viewport.
        let window = iced::Rectangle::with_size(size);
        layout.labels.retain(|(_, r)| window.contains(r.center()));
        layout
    }

    pub(crate) fn rect(&self, label: &str, index: usize) -> iced::Rectangle {
        self.labels
            .iter()
            .filter(|(s, _)| s == label)
            .nth(index)
            .unwrap_or_else(|| panic!("missing widget {label:?} at index {index}"))
            .1
    }

    pub(crate) fn has_text(&self, needle: &str) -> bool {
        self.labels.iter().any(|(s, _)| s.contains(needle))
    }

    pub(crate) fn has_exact(&self, needle: &str) -> bool {
        self.labels.iter().any(|(s, _)| s == needle)
    }

    pub(crate) fn point(&self, label: &str, index: usize) -> iced::Point {
        self.labels
            .iter()
            .filter(|(s, _)| s == label)
            .nth(index)
            .unwrap_or_else(|| panic!("missing widget {label:?} at index {index}"))
            .1
            .center()
    }

    pub(crate) fn after(&self, heading: &str, label: &str) -> iced::Point {
        self.labels
            .iter()
            .skip_while(|(s, _)| s != heading)
            .find(|(s, _)| s == label)
            .unwrap_or_else(|| panic!("missing {label:?} after {heading:?}"))
            .1
            .center()
    }

    // First column checkboxes have no label. Use their column and row instead.
    pub(crate) fn checkbox(&self, column: &str, row: &str) -> iced::Point {
        let header = self.point(column, 0);
        let y = self.point(row, 0).y;
        self.containers
            .iter()
            .filter(|r| r.contains(iced::Point::new(header.x, y)))
            .min_by(|a, b| a.area().total_cmp(&b.area()))
            .expect("checkbox cell")
            .center()
    }
}

#[test]
fn desktop_and_project_chooser_use_kibo_branding() {
    let mut app = App::default();
    app.name = "Example".into();
    assert_eq!(
        app.title(),
        format!("Kibo {} - Example", env!("CARGO_PKG_VERSION"))
    );
    app.projects.welcome = true;
    assert_eq!(
        app.title(),
        format!("Kibo {} - Select project", env!("CARGO_PKG_VERSION"))
    );
    assert!(icon().is_some());
}

#[cfg(windows)]
#[test]
fn merged_title_stays_between_help_and_the_window_controls() {
    let mut app = App::default();
    app.settings.store.current.merge_title = true;
    app.name = "Temporary Project".into();
    app.dirty = true;
    for (width, zoom) in [
        (1280., 1.),
        (960., 1.),
        (850., 1.),
        (1600., 1.25),
        (1920., 1.),
    ] {
        app.width = width;
        app.zoom = zoom;
        let layout = TestLayout::window(&app, app.main_window);
        let bounds = |s: &str| {
            layout
                .labels
                .iter()
                .find(|(value, rect)| value == s && rect.y < 36.)
                .unwrap_or_else(|| panic!("missing {s} at {width}/{zoom}"))
                .1
        };
        let title = if width / zoom < 960. {
            format!("{} *", app.name)
        } else {
            app.title()
        };
        let rect = bounds(&title);
        let help = bounds("Help");
        let minimize = bounds("—");
        assert!(
            rect.x >= help.x + help.width + 10.,
            "{width}/{zoom}: {help:?} {rect:?}"
        );
        assert!(rect.x + rect.width + 10. <= minimize.x);
        assert!(rect.y >= 0. && rect.y + rect.height <= 36.);
        if width == 1920. {
            assert!((rect.center_x() - width / 2.).abs() <= 1.);
        }
    }
}

// Drive Iced tasks until all worker results have reached the application.
pub(crate) fn finish(app: &mut App, message: Message) -> Vec<usize> {
    use iced::futures::StreamExt;
    static RUNTIME: std::sync::LazyLock<iced::executor::Default> =
        std::sync::LazyLock::new(|| iced::executor::Default::new().unwrap());
    let mut work = vec![app.update(message)];
    let mut starts = Vec::new();
    while let Some(task) = work.pop() {
        if let Some(mut stream) = iced_runtime::task::into_stream(task) {
            while let Some(action) = RUNTIME.block_on(stream.next()) {
                if let iced_runtime::Action::Output(message) = action {
                    if let Message::HistoryBatch(_, Ok(batch)) = &message {
                        starts.push(batch.start);
                    }
                    work.push(app.update(message));
                }
            }
        }
    }
    starts
}

fn project() -> Project {
    Project::from_har(br#"{"log":{"entries":[
        {"request":{"method":"GET","url":"https://example.invalid/docs.html"},"response":{"status":200,"headers":[{"name":"Content-Type","value":"text/html"}],"content":{"text":"<!-- a local note -->"}}},
        {"request":{"method":"GET","url":"https://other.invalid/missing"},"response":{"status":404}}
    ]}}"#).unwrap()
}

fn apply(app: &mut App, m: Message) {
    let _ = app.update(m);
}

#[test]
fn every_rust_tab_and_secondary_page_can_build_an_iced_view() {
    assert_eq!(
        Tab::ALL.map(Tab::label),
        [
            "Dashboard",
            "Target",
            "Proxy",
            "Intruder",
            "Repeater",
            "Collaborator",
            "Sequencer",
            "Decoder",
            "Comparer",
            "Logger",
            "Organizer",
            "Extensions",
            "MCP",
            "Discover",
            "Agents"
        ]
    );
    assert_eq!(
        Tab::ALL
            .iter()
            .map(|tab| tab.pages().len().max(1))
            .sum::<usize>(),
        35
    );
    assert_eq!(Tab::Target.pages(), ["Site map", "Scope", "Issues"]);
    for size in [(850., 560.), (1280., 800.), (1920., 1080.)] {
        let mut app = App {
            project: project(),
            width: size.0,
            height: size.1,
            ..Default::default()
        };
        app.project.issues.push(Default::default());
        app.project.entries[0].annotation = Some(Default::default());
        for tab in Tab::ALL {
            for page in 0..tab.pages().len().max(1) {
                apply(&mut app, Message::Go(tab, page));
                let _view = app.view();
                assert_eq!(app.tab, tab);
                assert_eq!(app.page(), page);
            }
        }
    }
}

#[test]
fn dialogs_dismiss_without_losing_workspace_changes() {
    let mut app = App {
        project: project(),
        ..Default::default()
    };
    apply(&mut app, Message::NewDraft("a local note".into()));
    for p in (0..6).map(menubar::Menu::new).map(Popup::Menu).chain([
        Popup::Palette,
        Popup::About,
        Popup::Project,
        Popup::Configuration,
        Popup::Task,
        Popup::TaskFilter,
        Popup::TaskActions,
        Popup::Browser,
        Popup::Live,
        Popup::Export,
        Popup::Filter,
        Popup::Message(true),
        Popup::MessageOptions(true),
        Popup::MessageOptions(false),
    ]) {
        apply(&mut app, Message::Toggle(p));
        assert_eq!(app.popup, Some(p));
        drop(app.view());
        apply(&mut app, Message::Dismiss);
        assert!(app.popup.is_none());
    }
    assert_eq!(app.project.drafts, ["a local note"]);
    assert!(app.dirty);
}

#[test]
fn shared_filters_survive_navigation_and_never_change_saved_traffic() {
    let mut app = App {
        project: project(),
        ..Default::default()
    };
    apply(&mut app, Message::Traffic(TrafficEvent::Hide404(true)));
    apply(&mut app, Message::Traffic(TrafficEvent::Open(1)));
    assert_eq!(app.tab, Tab::Dashboard);
    apply(&mut app, Message::Traffic(TrafficEvent::Open(0)));
    assert_eq!(app.tab, Tab::Logger);
    assert_eq!(app.filtered(), [0]);
    apply(&mut app, Message::Traffic(TrafficEvent::Bookmark(0)));
    apply(&mut app, Message::Select(Tab::Organizer));
    assert_eq!(app.filtered(), [0]);
    apply(
        &mut app,
        Message::Traffic(TrafficEvent::Annotate(
            0,
            crate::traffic::AnnotationField::Notes,
            "Keep".into(),
        )),
    );
    let original = app.project.entries[0].request.clone();
    apply(&mut app, Message::Traffic(TrafficEvent::ToRepeater(0)));
    assert_eq!(app.tab, Tab::Repeater);
    assert_eq!(app.project.drafts[0], original);
    assert_eq!(app.project.entries[0].request, original);
    assert_eq!(
        app.project.entries[0].annotation.as_ref().unwrap().notes,
        "Keep"
    );
}

#[test]
fn decoder_results_require_an_explicit_send_and_survive_a_project_round_trip() {
    let mut app = App::default();
    app.set_decoder_input("SGVsbG8=".into());
    apply(&mut app, Message::Decoder(decoder::Event::Smart(0)));
    apply(&mut app, Message::Select(Tab::Comparer));
    assert!(app.project.comparer_items.is_empty());
    apply(&mut app, Message::Decoder(decoder::Event::Compare(1)));
    assert_eq!(&*app.project.comparer_items[0].data, b"Hello");
    let _ = app.add_comparison_item(vec![0, 255, 128, 13, 10], None);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("local.osrust");
    app.project.save(&path).unwrap();
    let restored = Project::load(&path).unwrap();
    assert_eq!(restored.decoder_input, "SGVsbG8=");
    assert_eq!(&*restored.comparer_items[1].data, &[0, 255, 128, 13, 10]);
    assert_eq!(restored.comparer_items[1].id, 2);
    let old: Project = serde_json::from_str(r#"{"entries":[]}"#).unwrap();
    assert!(old.comparer_items.is_empty());
    assert!(old.decoder_input.is_empty());
    assert!(old.decoder_chain.is_empty());
    assert_eq!(restored.decoder_chain, app.project.decoder_chain);
    app.replace(restored, "reopened.osrust".into());
    apply(&mut app, Message::Decoder(decoder::Event::Compare(1)));
    assert_eq!(&*app.project.comparer_items[2].data, b"Hello");
}

#[test]
fn sequencer_manual_input_still_uses_its_own_editor() {
    let mut app = App::default();
    apply(&mut app, Message::Go(Tab::Sequencer, 1));
    apply(
        &mut app,
        Message::Edit(
            1,
            text_editor::Action::Edit(text_editor::Edit::Paste("abc\nabc\nxyz".to_owned().into())),
        ),
    );
    apply(
        &mut app,
        Message::Sequence(tools::sequence::Action::Analyze),
    );
    drop(app.view());
    apply(&mut app, Message::Sequence(tools::sequence::Action::Clear));
    assert!(app.editors[1].text().is_empty());
}

#[test]
fn loading_an_invalid_archive_keeps_existing_session() {
    let mut app = App {
        project: project(),
        ..Default::default()
    };
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("bad.har");
    std::fs::write(&file, b"not HAR").unwrap();
    assert!(app.load_capture(&file).is_err());
    assert_eq!(app.project.entries.len(), 2);
    assert!(!app.dirty);
}

#[test]
fn local_draft_tabs_keep_their_source_after_reordering_closing_and_reopening() {
    use drafts::Event as D;
    let mut app = App {
        project: project(),
        ..Default::default()
    };
    let original = app.project.entries[0].request.clone();
    apply(&mut app, Message::Traffic(TrafficEvent::ToRepeater(0)));
    apply(&mut app, Message::DraftAction(D::Rename("First".into())));
    apply(&mut app, Message::DraftAction(D::Duplicate));
    // A duplicate copies the request, not the recorded exchange it came from.
    assert_eq!(app.draft_source(), None);
    apply(&mut app, Message::NewDraft("unlinked".into()));
    assert_eq!(app.draft_source(), None);
    apply(&mut app, Message::Draft(0));
    apply(&mut app, Message::DraftAction(D::Move(true)));
    apply(&mut app, Message::DraftAction(D::Move(true)));
    assert_eq!(app.draft, 2);
    assert_eq!(app.project.drafts[1], "unlinked");
    assert_eq!(app.draft_source(), Some(0));
    apply(&mut app, Message::DraftAction(D::Close));
    assert_eq!(app.draft_source(), None);
    apply(&mut app, Message::DraftAction(D::Reopen));
    assert_eq!(app.draft_source(), Some(0));
    assert_eq!(app.project.drafts[2], original);
    apply(&mut app, Message::DraftAction(D::Original(true)));
    assert!(app.drafts.original);
    drop(app.view());
    apply(&mut app, Message::DraftAction(D::Original(false)));
    apply(
        &mut app,
        Message::Edit(0, text_editor::Action::Edit(text_editor::Edit::Insert('!'))),
    );
    assert_ne!(app.project.drafts[2], original);
    assert_eq!(app.project.entries[0].request, original);
    assert_eq!(app.project.drafts[0], original);
    for _ in 0..3 {
        apply(&mut app, Message::DraftAction(D::Close));
    }
    assert_eq!(app.project.drafts, [original.clone()]);
    assert_eq!(app.draft_source(), None);
    assert_eq!(app.editors[0].text(), original);
    drop(app.view());
}

#[test]
fn history_details_and_exports_follow_the_visible_page() {
    let mut app = App {
        project: project(),
        ..App::default()
    };
    app.project
        .entries
        .resize(200, app.project.entries[0].clone());
    finish(&mut app, Message::Select(Tab::Logger));
    apply(&mut app, Message::Traffic(TrafficEvent::Select(199)));
    apply(&mut app, Message::Traffic(TrafficEvent::Offset(160)));
    // Logger uses continuous virtual scrolling, so row 199 stays selected across offsets.
    assert_eq!(app.selected(&app.filtered()), Some(199));
    apply(&mut app, Message::Traffic(TrafficEvent::Open(199)));
    assert_eq!(app.selected(&app.filtered()), Some(199));
    assert_eq!(app.traffic.offset, 0);
}

#[test]
fn history_sorting_uses_numeric_values_and_keeps_site_order_independent() {
    let mut app = App {
        project: project(),
        ..Default::default()
    };
    app.project.entries[0].duration_ms = Some(11.);
    app.project.entries[1].duration_ms = Some(2.);
    apply(&mut app, Message::Select(Tab::Logger));
    apply(
        &mut app,
        Message::Traffic(TrafficEvent::Sort(traffic::Field::Status)),
    );
    assert_eq!(app.filtered(), [0, 1]);
    apply(&mut app, Message::Traffic(TrafficEvent::Select(0)));
    apply(
        &mut app,
        Message::Traffic(TrafficEvent::Sort(traffic::Field::Status)),
    );
    assert_eq!(app.filtered(), [1, 0]);
    assert_eq!(app.selected(&app.filtered()), Some(0));
    apply(
        &mut app,
        Message::Traffic(TrafficEvent::Sort(traffic::Field::Duration)),
    );
    assert_eq!(app.filtered(), [1, 0]);
    apply(&mut app, Message::Select(Tab::Target));
    apply(
        &mut app,
        Message::Traffic(TrafficEvent::Sort(traffic::Field::Host)),
    );
    assert_eq!(app.filtered(), [0, 1]);
    apply(&mut app, Message::Select(Tab::Logger));
    assert_eq!(app.filtered(), [1, 0]);
    assert_eq!(app.project.entries[0].status, 200);
    assert!(!app.dirty);
}

#[test]
fn editor_layout_and_inspector_changes_leave_capture_intact() {
    use message_view::{Action, Layout, Mode};
    let mut app = App {
        project: project(),
        ..Default::default()
    };
    let original = app.project.entries[0].response.clone();
    apply(&mut app, Message::Traffic(TrafficEvent::Open(0)));
    for layout in [
        Layout::Stacked,
        Layout::Single(true),
        Layout::Single(false),
        Layout::Columns,
    ] {
        apply(&mut app, Message::Traffic(TrafficEvent::Layout(layout)));
        for event in [
            TrafficEvent::DockLeft(true),
            TrafficEvent::ExpandAll(true),
            TrafficEvent::Section(0),
            TrafficEvent::ExpandAll(false),
            TrafficEvent::Inspector,
        ] {
            apply(&mut app, Message::Traffic(event));
            drop(app.view());
        }
        for action in [
            Action::Mode(Mode::Hex),
            Action::Wrap,
            Action::Mode(Mode::Raw),
            Action::BodyOnly,
            Action::Endings,
            Action::Find("note".into()),
            Action::Next(true),
            Action::Mode(Mode::Render),
        ] {
            apply(&mut app, Message::Pane(true, action));
            drop(app.view());
        }
    }
    apply(&mut app, Message::Search("no matching text".into()));
    drop(app.view());
    assert!(app.filtered().is_empty());
    assert_eq!(app.project.entries[0].response, original);
    assert!(!app.dirty);
}

#[test]
fn closed_browser_session_a_releases_subscription_and_late_events_leave_window_b_unchanged() {
    use kibo::spider::cdp::{ConnectionState, NoopCdpTransport};
    use std::sync::{Arc, Mutex};

    let mut app = App::default();
    let seen_a = Arc::new(Mutex::new(Vec::new()));
    let seen_a_cb = Arc::clone(&seen_a);

    // 1. Open Session A with a tagged callback and inspect Browser popup.
    let session_a = app.open_browser_session(
        Arc::new(NoopCdpTransport),
        Some(Arc::new(move |sid, method, _| {
            seen_a_cb.lock().unwrap().push((sid, method.to_owned()));
        })),
    );
    assert_eq!(
        app.browser_window.connection_state(),
        ConnectionState::Connected
    );
    assert_eq!(Arc::strong_count(&seen_a), 2);
    apply(&mut app, Message::Toggle(Popup::Browser));
    drop(app.view());

    // 2. Close Session A and verify callback A is released and connection becomes Closed.
    apply(&mut app, Message::CloseBrowserSession);
    assert_eq!(
        app.browser_window.connection_state(),
        ConnectionState::Closed
    );
    assert_eq!(Arc::strong_count(&seen_a), 1);

    // 3. Open Session B and record its initial clean window state.
    let seen_b = Arc::new(Mutex::new(Vec::new()));
    let seen_b_cb = Arc::clone(&seen_b);
    let session_b = app.open_browser_session(
        Arc::new(NoopCdpTransport),
        Some(Arc::new(move |sid, method, _| {
            seen_b_cb.lock().unwrap().push((sid, method.to_owned()));
        })),
    );
    assert_ne!(session_a, session_b);
    let status_b_before = app.status.clone();

    // 4. Send a late simulated notification for closed Session A -> Window B must stay unchanged.
    apply(
        &mut app,
        Message::BrowserNotification {
            session_id: session_a,
            method: "Page.loadEventFired".into(),
            detail: "stale-A".into(),
        },
    );
    drop(app.view());
    assert!(app.browser_window.notifications().is_empty());
    assert_eq!(app.browser_window.active_session_id(), Some(session_b));
    assert_eq!(app.status, status_b_before);
    assert!(seen_a.lock().unwrap().is_empty());
    assert!(seen_b.lock().unwrap().is_empty());
}

#[test]
fn closing_temporary_browser_session_preserves_permanent_profile_and_install_cancel_updates_ui() {
    use kibo::proxy::embedded_browser::{ProfileKind, close_session, shutdown, track_process};
    use std::sync::atomic::Ordering;

    let temp = tempfile::tempdir().unwrap();
    let perm_dir = temp.path().join("perm-profile-P");
    let ephem_dir = temp.path().join("temp-profile-T");
    std::fs::create_dir_all(perm_dir.join("Default")).unwrap();
    std::fs::create_dir_all(&ephem_dir).unwrap();
    let perm_file = perm_dir.join("Default").join("Cookies");
    std::fs::write(&perm_file, b"persistent-cookie").unwrap();
    std::fs::write(ephem_dir.join("Local State"), b"{}").unwrap();

    #[cfg(windows)]
    let child = std::process::Command::new("cmd")
        .args(["/C", "ping -n 30 127.0.0.1 >NUL"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    #[cfg(not(windows))]
    let child = std::process::Command::new("sleep")
        .arg("30")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();

    let id_t = track_process(
        child,
        ProfileKind::Temporary,
        ephem_dir.clone(),
        std::path::PathBuf::from("chromium"),
        8080,
        None,
    );

    let mut app = App::default();
    app.settings.store.current.browser_store_data = true;
    app.settings.store.current.browser_data_folder = perm_dir.display().to_string();
    app.refresh_os_browser_sessions();
    assert!(
        app.os_browser_sessions
            .iter()
            .any(|s| s.session_id == id_t && s.running)
    );

    apply(&mut app, Message::Toggle(Popup::Browser));
    drop(app.view());

    apply(&mut app, Message::CloseOsBrowserSession(id_t));
    assert!(
        !ephem_dir.exists(),
        "temporary session T folder must be removed"
    );
    assert!(
        perm_file.is_file(),
        "permanent profile P data must remain untouched"
    );
    assert!(app.status.contains("removed temporary profile"));

    // Verify Help -> Health check and Settings > Browser views render cleanly without old stub text.
    apply(
        &mut app,
        Message::Help(projects::help::Event::Open(projects::help::Dialog::Health)),
    );
    drop(app.view());
    let _ = app.update(Message::Settings(settings::Event::Open(
        settings::Page::Browser,
    )));
    if let Some(sid) = app.settings.id {
        drop(app.window_view(sid));
    }

    // Verify install confirmation and download cancel transitions.
    apply(&mut app, Message::PromptInstallBrowser);
    assert!(matches!(
        app.browser_install,
        BrowserInstallPhase::Confirm { .. }
    ));
    drop(app.view());
    apply(&mut app, Message::DismissInstallBrowser);
    assert!(matches!(app.browser_install, BrowserInstallPhase::Idle));

    let cancel_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    app.browser_install = BrowserInstallPhase::Downloading {
        port: None,
        url: None,
        step: "Downloading browser: 10 of 200 MB".into(),
        fraction: 0.05,
        cancelled: std::sync::Arc::clone(&cancel_flag),
    };
    drop(app.view());
    apply(&mut app, Message::CancelInstallBrowser);
    assert!(cancel_flag.load(Ordering::Acquire));

    let _ = close_session(id_t);
    shutdown();
}

#[test]
fn detached_task_window_renames_and_reattaches_single_task_by_same_id() {
    let mut app = App {
        project: project(),
        ..Default::default()
    };

    // Create a live task T through the live task dialog messages.
    apply(&mut app, Message::Toggle(Popup::Live));
    assert_eq!(app.popup, Some(Popup::Live));
    apply(&mut app, Message::Task(TaskEvent::LiveToolProxy(false)));
    apply(&mut app, Message::Task(TaskEvent::CreateLiveTask));
    assert!(app.live_task_form.error.is_some());
    assert_eq!(app.tasks.len(), 1);

    apply(&mut app, Message::Task(TaskEvent::LiveToolProxy(true)));
    apply(&mut app, Message::Task(TaskEvent::LiveTitle("T".into())));
    apply(&mut app, Message::Task(TaskEvent::LiveKind(false)));
    apply(&mut app, Message::Task(TaskEvent::CreateLiveTask));
    assert!(app.popup.is_none());
    assert_eq!(app.tasks.len(), 2);

    let task_id = app.tasks[1].id;
    assert_eq!(app.tasks[1].title, "T");
    assert_eq!(app.selected_task, Some(task_id));

    // Filter / search find only T, never duplicating.
    apply(&mut app, Message::TaskSearch(format!("{task_id}. T")));
    let matching: Vec<_> = app
        .tasks
        .iter()
        .filter(|t| app.task_matches_filter(t))
        .collect();
    assert_eq!(matching.len(), 1);
    assert_eq!(matching[0].id, task_id);
    apply(&mut app, Message::TaskSearch(String::new()));

    // Open T in a detached window, verify single detached window references task_id.
    apply(&mut app, Message::Task(TaskEvent::Detach(task_id)));
    assert_eq!(app.detached_tasks.len(), 1);
    let (&win_id, win) = app.detached_tasks.iter().next().unwrap();
    assert_eq!(win.task_id, task_id);
    assert!(app.is_task_detached(task_id));
    drop(app.view());
    drop(app.window_view(win_id));

    // Trying to detach T again focuses instead of spawning a duplicate window.
    apply(&mut app, Message::Task(TaskEvent::Detach(task_id)));
    assert_eq!(app.detached_tasks.len(), 1);

    // Rename inside the detached window and verify re-attach leaves one T with new name.
    apply(
        &mut app,
        Message::Task(TaskEvent::InlineRename(task_id, "T Renamed".into())),
    );
    assert_eq!(app.task_by_id(task_id).unwrap().title, "T Renamed");
    assert_eq!(
        app.task_window_title(task_id),
        format!("{task_id}. T Renamed")
    );

    apply(&mut app, Message::Task(TaskEvent::Reattach(win_id)));
    assert!(app.detached_tasks.is_empty());
    assert!(!app.is_task_detached(task_id));
    assert_eq!(app.tasks.iter().filter(|t| t.id == task_id).count(), 1);
    assert_eq!(app.task_by_id(task_id).unwrap().title, "T Renamed");
    assert_eq!(app.selected_task, Some(task_id));
    drop(app.view());

    // Pause, resume, facet filter, project persistence round-trip, and delete on that same task ID.
    apply(&mut app, Message::Task(TaskEvent::TogglePause(task_id)));
    assert!(app.task_by_id(task_id).unwrap().paused);
    apply(&mut app, Message::Task(TaskEvent::ToggleFacet(0))); // Hide Running -> only Paused shows
    let paused_only: Vec<_> = app
        .tasks
        .iter()
        .filter(|t| app.task_matches_filter(t))
        .map(|t| t.id)
        .collect();
    assert_eq!(paused_only, vec![task_id]);
    apply(&mut app, Message::Task(TaskEvent::ToggleFacet(0)));
    apply(&mut app, Message::Task(TaskEvent::TogglePause(task_id)));
    assert!(!app.task_by_id(task_id).unwrap().paused);

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tasks.osrust");
    app.project.save(&path).unwrap();
    let loaded = Project::load(&path).unwrap();
    let mut reopened = App::default();
    reopened.replace(loaded, "Tasks".into());
    assert_eq!(reopened.tasks.iter().filter(|t| t.id == task_id).count(), 1);
    assert_eq!(reopened.task_by_id(task_id).unwrap().title, "T Renamed");

    apply(&mut reopened, Message::Task(TaskEvent::Detach(task_id)));
    assert_eq!(reopened.detached_tasks.len(), 1);
    apply(&mut reopened, Message::Task(TaskEvent::Delete(task_id)));
    assert!(reopened.task_by_id(task_id).is_none());
    assert!(reopened.detached_tasks.is_empty());
}

#[test]
fn wizard_draft_cancel_preserves_saved_preset_and_api_definition_runs_via_workers() {
    use kibo::engine::scan_config::ScanConfig;

    let tmp = tempfile::tempdir().unwrap();
    let store_dir = tmp.path().join("scan-configs");
    let store = kibo::engine::scan_config_store::ScanConfigStore::new(store_dir.clone());

    // Initial saved Preset A with max_locations = 1500.
    let mut preset_a = ScanConfig::preset("Balanced");
    let mut opts = preset_a.options();
    opts.max_locations = 1500;
    preset_a = preset_a.with(&opts);
    store.save("Preset A", &preset_a).unwrap();

    let mut app = App {
        project: project(),
        ..Default::default()
    };
    app.scan_wizard.store_dir = Some(store_dir.clone());
    assert_eq!(app.tasks.len(), 1);

    // Open New scan wizard, load Preset A into draft, modify draft + parse OpenAPI via worker pool, then Cancel.
    apply(&mut app, Message::Toggle(Popup::Task));
    assert_eq!(app.popup, Some(Popup::Task));
    assert_eq!(app.scan_wizard.saved_presets, vec!["Preset A"]);

    apply(
        &mut app,
        Message::Wizard(WizardEvent::LoadSavedPreset("Preset A".into())),
    );
    apply(&mut app, Message::Wizard(WizardEvent::MaxDepth("9".into())));
    apply(
        &mut app,
        Message::Wizard(WizardEvent::MaxLocations("250".into())),
    );
    assert_eq!(
        app.scan_wizard
            .draft
            .active_config_panel()
            .config()
            .options()
            .max_locations,
        250
    );

    let openapi = r#"{"openapi":"3.0.0","servers":[{"url":"https://api.example.invalid/v1"}],"paths":{"/users":{"get":{"summary":"List users"}},"/health":{"get":{"summary":"Health"}}}}"#;
    let _ = finish(
        &mut app,
        Message::Wizard(WizardEvent::LoadApiText("spec.json".into(), openapi.into())),
    );
    assert_eq!(app.scan_wizard.draft.api_definition.endpoints().len(), 2);
    assert_eq!(
        app.scan_wizard.draft.chosen_kind,
        Some(kibo::dashboard::new_scan_wizard::ScanKind::ApiOnly)
    );
    apply(
        &mut app,
        Message::Wizard(WizardEvent::EndpointSearch("users".into())),
    );
    drop(app.view());

    // Example: cancel wizard -> Preset A remains 1500 on disk and no new task is created.
    apply(&mut app, Message::Wizard(WizardEvent::Cancel));
    assert!(app.popup.is_none());
    assert_eq!(app.tasks.len(), 1);
    assert_eq!(
        store.load("Preset A").unwrap().options().max_locations,
        1500
    );

    // Acceptance criterion: request save requires explicit confirmation before replacing Preset A.
    apply(&mut app, Message::Toggle(Popup::Task));
    apply(
        &mut app,
        Message::Wizard(WizardEvent::LoadSavedPreset("Preset A".into())),
    );
    apply(
        &mut app,
        Message::Wizard(WizardEvent::MaxLocations("333".into())),
    );
    apply(
        &mut app,
        Message::Wizard(WizardEvent::PresetNameInput("Preset A".into())),
    );
    apply(&mut app, Message::Wizard(WizardEvent::RequestSavePreset));
    assert_eq!(
        app.scan_wizard
            .draft
            .active_config_panel()
            .pending_replace(),
        Some("Preset A")
    );
    assert_eq!(
        store.load("Preset A").unwrap().options().max_locations,
        1500
    );
    apply(&mut app, Message::Wizard(WizardEvent::ConfirmReplacePreset));
    assert!(
        app.scan_wizard
            .draft
            .active_config_panel()
            .pending_replace()
            .is_none()
    );
    assert_eq!(store.load("Preset A").unwrap().options().max_locations, 333);
}

#[test]
fn simulated_session_expiry_updates_only_first_task_and_redacts_secrets() {
    use kibo::core::scan_task::SessionHealth;

    let mut app = App {
        project: project(),
        ..Default::default()
    };

    // Create second task so both Task 1 and Task 2 share the same profile identity.
    apply(&mut app, Message::Toggle(Popup::Live));
    apply(
        &mut app,
        Message::Task(TaskEvent::LiveTitle("Task Two".into())),
    );
    apply(&mut app, Message::Task(TaskEvent::CreateLiveTask));
    assert_eq!(app.tasks.len(), 2);
    let id1 = app.tasks[0].id;
    let id2 = app.tasks[1].id;

    let secret_pw = "very-secret-pw-123";
    let secret_cookie = "sid=secretcookievalue";
    apply(
        &mut app,
        Message::Session(SessionEvent::Secrets(format!(
            "{secret_pw}\n{secret_cookie}"
        ))),
    );
    apply(
        &mut app,
        Message::Session(SessionEvent::ProfileLabel("Shared Profile".into())),
    );
    apply(
        &mut app,
        Message::Session(SessionEvent::Owner("alice".into())),
    );
    apply(&mut app, Message::Session(SessionEvent::AssignProfile(id1)));
    apply(&mut app, Message::Session(SessionEvent::AssignProfile(id2)));

    // Establish active session on Task 2 first.
    apply(
        &mut app,
        Message::Session(SessionEvent::LoggedInText("Welcome alice".into())),
    );
    apply(
        &mut app,
        Message::Session(SessionEvent::StatusCode("200".into())),
    );
    apply(
        &mut app,
        Message::Session(SessionEvent::ResponseBody(format!(
            "HTTP/1.1 200 OK\r\nSet-Cookie: {secret_cookie}\r\n\r\nWelcome alice"
        ))),
    );
    apply(
        &mut app,
        Message::Session(SessionEvent::CheckedAt("2026-12-15 14:30:00 UTC".into())),
    );
    let _ = finish(
        &mut app,
        Message::Session(SessionEvent::RunSimulatedCheck(id2)),
    );
    assert_eq!(
        app.task_by_id(id2).unwrap().session.status,
        SessionHealth::Active
    );

    // Example: accept expired session status for Task 1 only.
    apply(
        &mut app,
        Message::Session(SessionEvent::ResponseBody(format!(
            "HTTP/1.1 200 OK\r\nCookie: {secret_cookie}\r\n\r\nPlease log in {secret_pw}"
        ))),
    );
    apply(
        &mut app,
        Message::Session(SessionEvent::CheckedAt("2026-12-15 14:35:00 UTC".into())),
    );
    let _ = finish(
        &mut app,
        Message::Session(SessionEvent::RunSimulatedCheck(id1)),
    );

    let t1 = app.task_by_id(id1).unwrap();
    let t2 = app.task_by_id(id2).unwrap();
    assert_eq!(t1.session.status, SessionHealth::Expired);
    assert_eq!(
        t1.session.checked_at.as_deref(),
        Some("2026-12-15 14:35:00 UTC")
    );
    assert_eq!(t2.session.status, SessionHealth::Active);
    assert_eq!(
        t2.session.checked_at.as_deref(),
        Some("2026-12-15 14:30:00 UTC")
    );

    for task in [t1, t2] {
        let sum = task.session.summary_line();
        assert!(!sum.contains(secret_pw));
        assert!(!sum.contains(secret_cookie));
        assert!(!task.session.detail.contains(secret_pw));
        assert!(!task.session.detail.contains(secret_cookie));
        assert!(task.logs.iter().all(|event| !event.line.contains(secret_pw) && !event.line.contains(secret_cookie)));
    }

    // Also confirm Task Configuration popup renders cleanly and Empty / 500 states are distinct.
    apply(&mut app, Message::Task(TaskEvent::Select(id1)));
    apply(&mut app, Message::Toggle(Popup::Configuration));
    drop(app.view());
    apply(
        &mut app,
        Message::Session(SessionEvent::StatusCode("500".into())),
    );
    let _ = finish(
        &mut app,
        Message::Session(SessionEvent::RunSimulatedCheck(id1)),
    );
    assert_eq!(
        app.task_by_id(id1).unwrap().session.status,
        SessionHealth::Unknown
    );
    assert!(app.session_form.error.is_some());
}

#[test]
fn dashboard_rule_import_updates_only_the_original_task_and_rejects_foreign_sites() {
    use kibo::engine::rule_feed::RuleFeed;
    let export = r#"{
        "names":"Check",
        "addresses":"https://a.test/doc?hidden=1",
        "steps":"0:0",
        "rules":"https://a.test\t1\tA\tC\t0\t0\tCheck"
    }"#;
    let origins = vec!["https://a.test:443".to_owned()];
    let saved = RuleFeed::merge_export(export, "", &origins).unwrap();
    assert!(!saved.contains("hidden"));
    assert!(RuleFeed::merge_export(export, "", &["https://b.test:443".into()]).is_err());
    assert!(RuleFeed::merge_export(&export.replace("0:0", "0:5"), &saved, &origins).is_err());
    let mut app = App::default();
    app.tasks = [2, 3]
        .map(|id| kibo::core::scan_task::DashboardTask {
            id,
            ..Default::default()
        })
        .to_vec();
    app.rule_import = Some((2, 9));
    apply(&mut app, Message::Task(TaskEvent::Select(3)));
    apply(
        &mut app,
        Message::Task(TaskEvent::RuleProgressReady(2, 8, Ok(saved.clone()))),
    );
    assert!(app.tasks[0].rules_saved.is_empty());
    apply(
        &mut app,
        Message::Task(TaskEvent::RuleProgressReady(2, 9, Ok(saved))),
    );
    assert_eq!(
        app.tasks[0].rule_progress().site_totals("https://a.test"),
        [1, 1]
    );
    assert!(app.tasks[1].rules_saved.is_empty());
}

#[test]
fn dashboard_same_origin_isolates_tasks_and_counts_distinct_locations() {
    use kibo::core::scan_task::DashboardTask;
    let mut app = App {
        project: project(),
        ..Default::default()
    };
    app.tasks.clear();
    for id in [2, 3] {
        let mut task = DashboardTask {
            id,
            passive_review: false,
            ..Default::default()
        };
        task.push_log("GET https://same.test/one");
        task.push_log("GET https://same.test.other/one?q=https://same.test:443/");
        task.push_log("GET http://same.test:443/one");
        app.tasks.push(task);
        let mut first = app.project.entries[0].clone();
        first.url = format!("https://same.test/task{id}?a=1").parse().unwrap();
        first.transaction_id = Some("scanner:1".into());
        first.time = "2026-07-16T18:15:30-04:00".into();
        let mut second = first.clone();
        second.transaction_id = Some("scanner:2".into());
        second.url.set_query(Some("a=2"));
        app.auto_scan.locations.clear();
        app.record_dashboard_entries(Some(id), vec![first.clone(), second, first]);
        let mut issue = kibo::Issue {
            title: format!("Issue {id}"),
            host: "https://same.test".into(),
            source: "Original source".into(),
            ..Default::default()
        };
        issue.add_found_by(&format!("Scan {id}"));
        app.project.upsert_issue(issue);
    }
    app.go(Tab::Dashboard, 1);
    for id in [2, 3, 2] {
        apply(&mut app, Message::Task(TaskEvent::Select(id)));
        apply(
            &mut app,
            Message::Task(TaskEvent::SelectSite(Some("https://same.test".into()))),
        );
        let task = app.active_selected_task().unwrap();
        assert_eq!(task.requests, 2);
        assert_eq!(
            task.site_progress()
                .get("https://same.test:443")
                .unwrap()
                .locations,
            1
        );
        assert_eq!(
            app.task_site_counts(task, task.site_progress().all())["https://same.test:443"],
            (2, 1)
        );
        assert_eq!(task.site_logs(Some("https://same.test:443")).count(), 1);
        let rows = app.filtered();
        assert_eq!(rows.len(), 2);
        assert!(
            rows.iter()
                .all(|&i| app.project.entries[i].url.path() == format!("/task{id}"))
        );
        assert_eq!(app.crawl_graph.activity.latest.len(), 2);
        let expected = chrono::DateTime::parse_from_rfc3339("2026-07-16T22:15:30Z")
            .unwrap()
            .with_timezone(&chrono::Local)
            .format("%H:%M:%S")
            .to_string();
        assert_eq!(app.crawl_graph.activity.latest.row(0).unwrap()[1], expected);
        assert_eq!(
            app.crawl_graph.activity.sites[0].1,
            vec![format!("/task{id}")]
        );
    }
    app.go(Tab::Logger, 0);
    assert_eq!(app.project.entries.len(), 6);
}

#[test]
fn dashboard_site_switch_and_late_site_a_worker_image_do_not_overwrite_site_b() {
    use kibo::core::rule_progress::Rule;
    use kibo::core::scan_task::{DashboardTask, Type};
    use kibo::core::site_progress::Status;
    use kibo::dashboard::crawl_graph::Face;

    let mut proj = project();
    proj.issues = vec![
        kibo::Issue {
            title: "Issue A".into(),
            severity: "Medium".into(),
            confidence: "Firm".into(),
            host: "a.test".into(),
            path: "/a".into(),
            source: "Scan 2".into(),
            ..Default::default()
        },
        kibo::Issue {
            title: "Issue B".into(),
            severity: "High".into(),
            confidence: "Certain".into(),
            host: "b.test".into(),
            path: "/b".into(),
            source: "Scan 2".into(),
            ..Default::default()
        },
    ];
    let mut task = DashboardTask {
        id: 2,
        kind: Type::Audit,
        title: "Multi-site audit".into(),
        configuration: "Balanced".into(),
        scope: "https://a.test, https://b.test".into(),
        passive_review: false,
        requests: 5,
        locations: 15,
        issues_found: 2,
        ..Default::default()
    };
    task.with_site_progress(|sp| {
        sp.add("https://a.test:443", Some("https://a.test/"));
        sp.add("https://b.test:443", Some("https://b.test/"));
        sp.set("https://a.test:443", Status::Auditing, None);
        sp.set("https://b.test:443", Status::Crawling, None);
        sp.set_locations("https://a.test:443", 10);
        sp.set_locations("https://b.test:443", 5);
    });
    task.with_rule_progress(|rp| {
        rp.started("SQLi", "https://b.test/dash");
        rp.rules([
            Rule {
                site: "https://b.test:443".into(),
                id: 1,
                name: "SQLi".into(),
                per_site: false,
                state: 'C',
                skipped: false,
                missed: false,
            },
            Rule {
                site: "https://b.test:443".into(),
                id: 2,
                name: "XSS".into(),
                per_site: false,
                state: 'P',
                skipped: false,
                missed: false,
            },
        ]);
    });

    let mut app = App {
        project: proj,
        ..Default::default()
    };
    app.tasks.push(task);

    apply(&mut app, Message::Task(TaskEvent::Select(2)));
    apply(
        &mut app,
        Message::Task(TaskEvent::SelectSite(Some("https://a.test".into()))),
    );
    let png = include_bytes!("../../assets/kibo_16.png").to_vec();
    let load_task_a = app.update(Message::Task(TaskEvent::StorePageShot {
        task_id: 2,
        site: Some("https://a.test".into()),
        url: "https://a.test/home".into(),
        title: "Site A Page".into(),
        pages: 1,
        png: png.clone(),
        live: true,
    }));
    let mut results_a =
        iced_runtime::task::into_stream(load_task_a).expect("scheduled image worker");

    use iced::futures::StreamExt;
    let executor = iced::executor::Default::new().unwrap();
    let Some(iced_runtime::Action::Output(late_a)) = executor.block_on(results_a.next()) else {
        panic!("expected a real image worker completion");
    };
    assert!(matches!(
        &late_a,
        Message::Task(TaskEvent::PageImageReady {
            result: Some(_),
            ..
        })
    ));
    // Keep the real completion queued until B has rendered.
    let _ = finish(
        &mut app,
        Message::Task(TaskEvent::StorePageShot {
            task_id: 2,
            site: Some("https://b.test".into()),
            url: "https://b.test/dash".into(),
            title: "Site B Page".into(),
            pages: 1,
            png: png.clone(),
            live: true,
        }),
    );
    let _ = finish(
        &mut app,
        Message::Task(TaskEvent::SelectSite(Some("https://b.test".into()))),
    );
    assert_eq!(
        app.crawl_graph.current_page().map(|p| p.url.as_str()),
        Some("https://b.test/dash")
    );

    // Late completion of site A worker decode arrives with its older token & site
    let handle_b = app.page_image_handle.as_ref().unwrap().id();
    apply(&mut app, late_a);
    assert_eq!(app.page_image_handle.as_ref().unwrap().id(), handle_b);

    // Site B preview and activity counters stay intact
    assert_eq!(
        app.crawl_graph.current_page().map(|p| p.url.as_str()),
        Some("https://b.test/dash")
    );
    assert_eq!(
        app.crawl_graph.activity.found,
        "b.test:443: Crawling, 5 locations"
    );

    // Verify all Dashboard visualization pages render cleanly under selection & skip
    apply(
        &mut app,
        Message::Task(TaskEvent::SkipSite(2, "https://b.test:443".into())),
    );
    assert!(
        app.task_by_id(2)
            .unwrap()
            .site_progress()
            .get("https://b.test:443")
            .unwrap()
            .skip_asked
    );
    app.go(Tab::Dashboard, 0);
    drop(app.view());
    app.go(Tab::Dashboard, 1);
    drop(app.view());
    app.go(Tab::Dashboard, 6);
    drop(app.view());
    apply(
        &mut app,
        Message::Task(TaskEvent::ChooseGraphFace(Face::Activity)),
    );
    drop(app.view());
}

#[test]
fn live_preview_recovers_from_invalid_images_and_marks_the_last_frame() {
    use kibo::dashboard::crawl_graph::Face;
    let mut app = App::default();
    app.go(Tab::Dashboard, 6);
    apply(
        &mut app,
        Message::Task(TaskEvent::ChooseGraphFace(Face::Browser)),
    );
    let frame = |png| {
        Message::Task(TaskEvent::StorePageShot {
            task_id: 1,
            site: None,
            url: "https://local.invalid/".into(),
            title: "Preview test".into(),
            pages: 1,
            png,
            live: true,
        })
    };
    finish(&mut app, frame(vec![1, 2, 3]));
    assert_eq!(app.page_image_gen, 0);
    assert!(app.page_decode_failed);
    TestLayout::window(&app, app.main_window).point("Preview unavailable", 0);
    finish(
        &mut app,
        frame(include_bytes!("../../assets/kibo_16.png").to_vec()),
    );
    assert!(!app.page_decode_failed);
    TestLayout::window(&app, app.main_window).point("Live", 0);
    app.tasks[0].finished = true;
    app.sync_crawl_graph_activity();
    assert!(app.crawl_graph.page_is_saved());
    assert!(app.page_image_handle.is_some());
    TestLayout::window(&app, app.main_window).point("Saved", 0);
    apply(
        &mut app,
        Message::Task(TaskEvent::ChooseGraphFace(Face::Activity)),
    );
    TestLayout::window(&app, app.main_window).point("Latest requests", 0);
}

#[test]
fn session_form_and_event_log_do_not_expose_secrets_across_tasks() {
    let mut app = App {
        project: project(),
        ..Default::default()
    };
    apply(&mut app, Message::Toggle(Popup::Live));
    apply(&mut app, Message::Task(TaskEvent::LiveTitle("Two".into())));
    apply(&mut app, Message::Task(TaskEvent::CreateLiveTask));
    let first = app.tasks[0].id;
    let second = app.tasks[1].id;
    apply(&mut app, Message::Task(TaskEvent::Select(first)));
    apply(&mut app, Message::Toggle(Popup::Configuration));
    for event in [
        SessionEvent::Secrets("CANARY".into()),
        SessionEvent::ResponseBody("CANARY".into()),
        SessionEvent::LoggedInText("CANARY".into()),
        SessionEvent::CheckedAt("old".into()),
        SessionEvent::StatusCode("CANARY".into()),
        SessionEvent::RunSimulatedCheck(first),
    ] {
        assert!(!format!("{event:?}").contains("CANARY"));
        apply(&mut app, Message::Session(event));
    }
    assert!(!app.session_form.error.as_ref().unwrap().contains("CANARY"));
    apply(&mut app, Message::Dismiss);
    assert!(app.session_form.secrets_input.is_empty());
    apply(&mut app, Message::Task(TaskEvent::Select(second)));
    apply(&mut app, Message::Toggle(Popup::Configuration));
    assert!(app.session_form.logged_in_text.is_empty());
    assert!(app.session_form.response_input.is_empty());
    assert!(app.session_form.checked_at.is_empty());
    assert!(app.session_form.error.is_none());
    apply(&mut app, Message::Dismiss);
    // An old record may already contain raw data. Check the actual widget text.
    app.task_by_id_mut(second)
        .unwrap()
        .logs
        .push(kibo::core::scan_task::Event {
            at: 0,
            line: "Cookie: sid=CANARY".into(),
        });
    app.go(Tab::Dashboard, 3);
    let ui = TestLayout::window(&app, app.main_window);
    assert!(
        ui.labels
            .iter()
            .any(|(s, _)| s.contains("Cookie: [REDACTED]"))
    );
    assert!(!ui.labels.iter().any(|(s, _)| s.contains("CANARY")));
}

#[test]
fn session_check_uses_current_utc_and_rejects_superseded_results() {
    let mut app = App::default();
    let id = app.tasks[0].id;
    let run = || Message::Session(SessionEvent::RunSimulatedCheck(id));
    apply(
        &mut app,
        Message::Session(SessionEvent::LoggedInText("ok".into())),
    );
    apply(
        &mut app,
        Message::Session(SessionEvent::ResponseBody("ok".into())),
    );
    apply(&mut app, run());
    let old = app.session_runs[&id].clone();
    let time = || {
        chrono::Local::now()
            .format("%Y-%m-%dT%H:%M:%S%:z")
            .to_string()
    };
    let before = time();
    finish(&mut app, run());
    let current = app.tasks[0].session.clone();
    let checked = current.checked_at.as_ref().unwrap();
    assert!(checked >= &before && checked <= &time());
    let late = Message::Session(SessionEvent::SimulatedResult(
        id,
        old,
        Ok(kibo::engine::scan_auth::evaluate_simulated_check(
            "ok",
            200,
            "other",
            "old",
            &[],
        )),
    ));
    app.dirty = false;
    apply(&mut app, late);
    assert_eq!(app.tasks[0].session, current);
    assert!(!app.dirty);
    apply(&mut app, run());
    let previous = app.session_runs[&id].clone();
    apply(
        &mut app,
        Message::Session(SessionEvent::ProfileLabel("Changed".into())),
    );
    apply(&mut app, Message::Session(SessionEvent::AssignProfile(id)));
    let reassigned = app.tasks[0].session.clone();
    apply(
        &mut app,
        Message::Session(SessionEvent::SimulatedResult(
            id,
            previous,
            Err("late".into()),
        )),
    );
    assert_eq!(app.tasks[0].session, reassigned);
    assert!(app.session_form.error.is_none());
}

/// Requires an installed Chromium browser. All page content is local and no
/// DevTools server or PNG is simulated. Run separately from session tracker tests.
#[test]
#[ignore = "requires installed Chromium and an isolated browser session"]
fn local_chromium_preview_reaches_iced_with_page_pixels() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use std::time::{Duration, Instant};

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    listener.set_nonblocking(true).unwrap();
    let running = Arc::new(AtomicBool::new(true));
    let serve = running.clone();
    let deadline = Instant::now() + Duration::from_secs(20);
    let server = std::thread::spawn(move || {
        while serve.load(Ordering::Acquire) && Instant::now() < deadline {
            let Ok((mut stream, _)) = listener.accept() else {
                std::thread::sleep(Duration::from_millis(5));
                continue;
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_millis(500)))
                .unwrap();
            let mut buf = [0; 2048];
            if let Ok(n) = stream.read(&mut buf)
                && n > 0
            {
                let html = "<title>Local preview proof</title><body style='background:red'>Local preview</body>";
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
                    html.len()
                );
            }
        }
    });
    let mut app = App::default();
    app.auto_scan.seed_url = url.clone();
    app.auto_scan.mode = kibo::engine::rust_scanner::ScanMode::CrawlOnly;
    app.start_auto_scan_with_config(None);
    app.go(Tab::Dashboard, 6);
    while app.auto_scan.is_running() && Instant::now() < deadline {
        finish(&mut app, Message::AutoScanPump);
        std::thread::sleep(Duration::from_millis(20));
    }
    running.store(false, Ordering::Release);
    server.join().unwrap();
    assert!(!app.auto_scan.is_running(), "local preview timed out");
    assert!(app.auto_scan.error.is_none(), "{:?}", app.auto_scan.error);
    let page = app
        .crawl_graph
        .current_page()
        .unwrap_or_else(|| panic!("no preview: {:?}", app.auto_scan.logs));
    assert_eq!(page.url, url);
    assert_eq!(page.title, "Local preview proof");
    let [width, height] = page.image.size;
    assert!(width > 800 && height > 400);
    let pixel = page.image.pixels[(height / 2) * width + width / 2];
    assert!(pixel.r() > 230 && pixel.g() < 20 && pixel.b() < 20);
    assert!(app.page_image_handle.is_some());
    let layout = TestLayout::window(&app, app.main_window);
    assert!(
        layout
            .labels
            .iter()
            .any(|(text, _)| text == "Local preview proof")
    );
    println!(
        "Chrome -> Iced: {width}x{height}, center {pixel:?}, title {}",
        page.title
    );
}

#[test]
fn auto_scan_streams_real_loopback_cdp_screenshot_into_live_crawl_view() {
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
    use kibo::engine::rust_scanner::{LiveScanConfig, LiveScanHandle, ScanMode};
    use sha1::{Digest, Sha1};
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    let http_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let http_port = http_listener.local_addr().unwrap().port();
    let cdp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let cdp_port = cdp_listener.local_addr().unwrap().port();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_http = Arc::clone(&stop);
    let stop_cdp = Arc::clone(&stop);

    let http_srv = std::thread::spawn(move || {
        let _ = http_listener.set_nonblocking(true);
        while !stop_http.load(Ordering::Acquire) {
            let Ok((mut s, _)) = http_listener.accept() else {
                std::thread::sleep(std::time::Duration::from_millis(5));
                continue;
            };
            let _ = s.set_nonblocking(false);
            let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf);
            if std::str::from_utf8(&buf)
                .unwrap_or("")
                .starts_with("GET /hold")
            {
                std::thread::sleep(std::time::Duration::from_millis(350));
            }
            let body =
                "<html><title>Live Target</title><body><a href=\"/hold\">hold</a></body></html>";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });

    let cdp_srv = std::thread::spawn(move || {
        let _ = cdp_listener.set_nonblocking(true);
        while !stop_cdp.load(Ordering::Acquire) {
            let Ok((mut stream, _)) = cdp_listener.accept() else {
                std::thread::sleep(std::time::Duration::from_millis(5));
                continue;
            };
            let _ = stream.set_nonblocking(false);
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut req = String::new();
                if reader.read_line(&mut req).is_err() {
                    return;
                }
                let mut ws_key = String::new();
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("sec-websocket-key")
                    {
                        ws_key = v.trim().to_owned();
                    }
                }
                if req.starts_with("GET /json/list") {
                    let body = format!(
                        r#"[{{"id":"p1","type":"page","url":"http://127.0.0.1:{http_port}/","title":"Live Target","webSocketDebuggerUrl":"ws://127.0.0.1:{cdp_port}/devtools/page/p1"}}]"#
                    );
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    return;
                }
                let mut h = Sha1::new();
                h.update(ws_key.as_bytes());
                h.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
                let accept = BASE64.encode(h.finalize());
                let _ = stream.write_all(
                    format!(
                        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                    )
                    .as_bytes(),
                );
                loop {
                    let mut head = [0u8; 2];
                    if reader.read_exact(&mut head).is_err() || head[0] & 0x0f == 8 {
                        break;
                    }
                    let mut len = usize::from(head[1] & 0x7f);
                    if len == 126 {
                        let mut ext = [0u8; 2];
                        let _ = reader.read_exact(&mut ext);
                        len = usize::from(u16::from_be_bytes(ext));
                    }
                    let mut mask = [0u8; 4];
                    if head[1] & 0x80 != 0 {
                        let _ = reader.read_exact(&mut mask);
                    }
                    let mut payload = vec![0u8; len];
                    if reader.read_exact(&mut payload).is_err() {
                        break;
                    }
                    if head[1] & 0x80 != 0 {
                        for (i, b) in payload.iter_mut().enumerate() {
                            *b ^= mask[i % 4];
                        }
                    }
                    let cmd: serde_json::Value = serde_json::from_slice(&payload).unwrap();
                    let id = cmd["id"].as_u64().unwrap();
                    let result = match cmd["method"].as_str().unwrap_or("") {
                        "Page.captureScreenshot" => serde_json::json!({
                            "data": BASE64.encode(include_bytes!("../../assets/kibo_16.png"))
                        }),
                        "Page.getLayoutMetrics" => serde_json::json!({
                            "cssLayoutViewport": { "clientWidth": 1366 }
                        }),
                        _ => serde_json::json!({}),
                    };
                    let reply = serde_json::json!({ "id": id, "result": result }).to_string();
                    let bytes = reply.as_bytes();
                    let mut frame = vec![0x81u8];
                    if bytes.len() < 126 {
                        frame.push(bytes.len() as u8);
                    } else {
                        frame.push(126);
                        frame.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
                    }
                    frame.extend_from_slice(bytes);
                    if stream.write_all(&frame).is_err() {
                        break;
                    }
                }
            });
        }
    });

    let mut cfg = LiveScanConfig::new(
        format!("http://127.0.0.1:{http_port}/"),
        ScanMode::CrawlOnly,
    );
    cfg.poll_interval = std::time::Duration::from_millis(5);
    cfg.cdp_ports = vec![cdp_port];
    let handle = LiveScanHandle::start(cfg).unwrap();

    let mut app = App::default();
    let tid = app.allocate_task_id();
    let mut dash_task = kibo::core::scan_task::DashboardTask {
        id: tid,
        kind: kibo::core::scan_task::Type::LiveActive,
        title: "CDP Live Crawl".into(),
        scope: format!("http://127.0.0.1:{http_port}/"),
        passive_review: false,
        ..Default::default()
    };
    let seed_scope = dash_task.scope.clone();
    dash_task.with_site_progress(|sp| {
        let origin = format!("http://127.0.0.1:{http_port}");
        sp.add(&origin, Some(&seed_scope));
    });
    app.tasks.push(dash_task);
    app.selected_task = Some(tid);
    app.auto_scan.task_id = Some(tid);
    app.auto_scan.handle = Some(handle);
    app.go(Tab::Dashboard, 6);

    for _ in 0..40 {
        let _ = finish(&mut app, Message::AutoScanPump);
        if app.crawl_graph.current_page().is_some() && !app.auto_scan.is_running() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }

    stop.store(true, Ordering::Release);
    app.stop_auto_scan();
    drop(http_srv.join());
    drop(cdp_srv.join());

    let page = app
        .crawl_graph
        .current_page()
        .expect("live CDP page preview");
    assert_eq!(page.title, "Live Target");
    assert!(app.page_image_handle.is_some());
    drop(app.view());
}

#[test]
fn dashboard_05_deleting_last_task_empties_every_detail_and_rejects_old_actions() {
    let mut app = App {
        project: project(),
        ..Default::default()
    };
    app.project.issues.push(kibo::Issue {
        title: "Archive-only finding".into(),
        host: "example.invalid".into(),
        ..Default::default()
    });
    app.tasks[0].push_log("Archive-only log");
    app.go(Tab::Dashboard, 2);
    apply(&mut app, Message::Traffic(TrafficEvent::ShowIssue(0)));
    assert_eq!(app.dashboard_issue_selection(), Some(0));
    apply(&mut app, Message::Task(TaskEvent::Delete(1)));
    assert!(app.active_selected_task().is_none());
    apply(&mut app, Message::Traffic(TrafficEvent::ShowIssue(0)));
    apply(
        &mut app,
        Message::Traffic(TrafficEvent::Finding(traffic::issues::Action::Select(0))),
    );
    assert_eq!(app.dashboard_issue_selection(), None);
    assert!(!app.task_ui_state.contains_key(&1));
    assert!(app.report_items(report::Selection::Visible).is_empty());
    for (page, marker) in [
        (0, "No items to show"),
        (2, "No issues to display"),
        (3, "No event selected"),
        (5, "No audit entry selected"),
    ] {
        app.go(Tab::Dashboard, page);
        let layout = TestLayout::window(&app, app.main_window);
        assert!(
            layout.labels.iter().any(|(s, _)| s == marker),
            "page {page}"
        );
        assert!(
            !layout
                .labels
                .iter()
                .any(|(s, _)| s.contains("Archive-only"))
        );
    }
    for page in [1, 4] {
        app.go(Tab::Dashboard, page);
        assert!(app.filtered().is_empty());
        assert_eq!(app.message_selection(), None);
    }
    app.go(Tab::Target, 2);
    assert_eq!(app.report_items(report::Selection::Visible).len(), 1);
    assert_eq!(app.project.entries.len(), 2);
}

#[test]
fn dashboard_05_selection_survives_new_events_and_filtered_audit_rows() {
    let mut app = App::default();
    app.tasks[0].push_log("first line");
    app.tasks[0].push_log("second line");
    app.go(Tab::Dashboard, 3);
    let stamp = app.tasks[0].logs[0].local_label();
    apply(
        &mut app,
        Message::Task(TaskEvent::SelectLogEvent(1, stamp, "first line".into())),
    );
    app.tasks[0].push_log("third line");
    let layout = TestLayout::window(&app, app.main_window);
    assert_eq!(
        layout
            .labels
            .iter()
            .filter(|(s, _)| s == "first line")
            .count(),
        2
    );
    apply(&mut app, Message::Search("missing".into()));
    let layout = TestLayout::window(&app, app.main_window);
    assert!(layout.labels.iter().any(|(s, _)| s == "No event selected"));
    for title in ["One", "Two", "Three"] {
        app.project.issues.push(kibo::Issue {
            title: title.into(),
            detail: format!("{title} details"),
            ..Default::default()
        });
    }
    app.go(Tab::Dashboard, 5);
    apply(&mut app, Message::Task(TaskEvent::SelectAuditRow(1, 2)));
    apply(&mut app, Message::Search("T".into()));
    let layout = TestLayout::window(&app, app.main_window);
    assert!(layout.labels.iter().any(|(s, _)| s == "Three details"));
    apply(&mut app, Message::Search("One".into()));
    let layout = TestLayout::window(&app, app.main_window);
    assert!(!layout.labels.iter().any(|(s, _)| s == "Three details"));
    assert!(layout.labels.iter().any(|(s, _)| s == "One details"));
}

#[test]
fn dashboard_05_detached_task_owns_queries_history_log_and_reattached_selection() {
    let mut app = App {
        project: project(),
        ..Default::default()
    };
    app.tasks[0].push_log("error belonging to X https://example.invalid/");
    app.tasks[0].push_log("info belonging to X https://example.invalid/");
    let mut other = kibo::core::scan_task::DashboardTask {
        id: 2,
        passive_review: false,
        title: "Other task".into(),
        ..Default::default()
    };
    other.push_log("info belonging to Y");
    other.attribute_entry(&mut app.project.entries[1], 1);
    app.tasks.push(other);
    app.project.issues.push(kibo::Issue {
        title: "Detached finding".into(),
        host: "example.invalid".into(),
        ..Default::default()
    });
    app.events.record(Activity::ProjectSaved);
    app.go(Tab::Dashboard, 3);
    apply(
        &mut app,
        Message::Task(TaskEvent::SelectSite(Some(
            "https://example.invalid".into(),
        ))),
    );
    apply(&mut app, Message::Task(TaskEvent::Detach(1)));
    let win = app.detached_window_for(1).unwrap();
    apply(&mut app, Message::Task(TaskEvent::Select(2)));
    apply(&mut app, Message::Search("belonging to Y".into()));
    assert_eq!(
        app.site_for_task(app.task_by_id(1)).as_deref(),
        Some("https://example.invalid:443")
    );
    apply(&mut app, Message::Task(TaskEvent::SelectTaskSite(1, None)));
    assert_eq!(app.site_for_task(app.task_by_id(1)), None);
    apply(
        &mut app,
        Message::Task(TaskEvent::SelectTaskSite(
            1,
            Some("https://example.invalid".into()),
        )),
    );
    assert_eq!(app.selected_task, Some(2));
    assert_eq!(app.normalized_selected_site(), None);
    apply(&mut app, Message::Task(TaskEvent::DetachedPage(win, 1)));
    let layout = TestLayout::window(&app, win);
    assert!(layout.labels.iter().any(|(s, _)| s.contains("docs.html")));
    assert!(
        !layout
            .labels
            .iter()
            .any(|(s, _)| s.contains("other.invalid"))
    );
    apply(&mut app, Message::Task(TaskEvent::DetachedPage(win, 2)));
    apply(
        &mut app,
        Message::Task(TaskEvent::DetachedFinding(
            win,
            traffic::issues::Action::Select(0),
        )),
    );
    assert_eq!(app.dashboard_issue_selection(), None);
    let layout = TestLayout::window(&app, win);
    assert!(
        layout
            .labels
            .iter()
            .any(|(s, _)| s.contains("Detached finding"))
    );
    apply(&mut app, Message::Task(TaskEvent::DetachedPage(win, 3)));
    apply(
        &mut app,
        Message::Task(TaskEvent::DetachedSearch(win, 3, "belonging".into())),
    );
    apply(
        &mut app,
        Message::Task(TaskEvent::DetachedErrors(win, true)),
    );
    let layout = TestLayout::window(&app, win);
    assert!(
        layout
            .labels
            .iter()
            .any(|(s, _)| s.contains("error belonging to X"))
    );
    assert!(
        !layout
            .labels
            .iter()
            .any(|(s, _)| s.contains("info belonging to X") || s.contains("belonging to Y"))
    );
    assert_eq!(app.search, "belonging to Y");
    assert!(!app.errors_only);
    apply(&mut app, Message::Task(TaskEvent::ClearTaskLog(1)));
    assert!(app.tasks[0].logs.is_empty());
    assert_eq!(app.tasks[1].logs.len(), 1);
    assert_eq!(app.tasks[1].logs[0].line, "info belonging to Y");
    assert!(app.events.newest().next().is_some());
    apply(&mut app, Message::Task(TaskEvent::Reattach(win)));
    assert_eq!(app.selected_task, Some(1));
    assert_eq!(app.page(), 3);
    assert_eq!(app.search, "belonging");
    assert!(app.errors_only);
    assert_eq!(app.dashboard_issue_selection(), Some(0));
    apply(&mut app, Message::Task(TaskEvent::Select(2)));
    assert_eq!(app.search, "belonging to Y");
    assert!(!app.errors_only);
}

#[test]
fn example_switching_from_task_x_with_two_events_to_empty_task_y_clears_event_list_and_detail() {
    let mut app = App {
        project: project(),
        ..Default::default()
    };
    let id_x = app.allocate_task_id();
    let mut task_x = kibo::core::scan_task::DashboardTask {
        id: id_x,
        kind: kibo::core::scan_task::Type::Audit,
        title: "Task X".into(),
        scope: "https://x.test".into(),
        passive_review: false,
        ..Default::default()
    };
    task_x.push_log("X first event");
    task_x.push_log("X second error event");

    let id_y = app.allocate_task_id();
    let task_y = kibo::core::scan_task::DashboardTask {
        id: id_y,
        kind: kibo::core::scan_task::Type::Audit,
        title: "Task Y".into(),
        scope: "https://y.test".into(),
        passive_review: false,
        ..Default::default()
    };
    app.tasks.push(task_x);
    app.tasks.push(task_y);

    apply(&mut app, Message::Task(TaskEvent::Select(id_x)));
    app.go(Tab::Dashboard, 3);
    let stamp = app.task_by_id(id_x).unwrap().logs[0].local_label();
    apply(
        &mut app,
        Message::Task(TaskEvent::SelectLogEvent(
            id_x,
            stamp,
            "X first event".into(),
        )),
    );

    let ui_x = TestLayout::window(&app, app.main_window);
    assert!(ui_x.labels.iter().any(|(s, _)| s.contains("X first event")));
    assert!(
        ui_x.labels
            .iter()
            .any(|(s, _)| s.contains("X second error event"))
    );
    assert!(ui_x.labels.iter().any(|(s, _)| s == "Event detail"));

    apply(&mut app, Message::Task(TaskEvent::Select(id_y)));
    let ui_y = TestLayout::window(&app, app.main_window);
    assert!(!ui_y.labels.iter().any(|(s, _)| s.contains("X first event")));
    assert!(
        !ui_y
            .labels
            .iter()
            .any(|(s, _)| s.contains("X second error event"))
    );
    assert!(
        ui_y.labels
            .iter()
            .any(|(s, _)| s == "No events for this task")
    );
    assert!(ui_y.labels.iter().any(|(s, _)| s == "No event selected"));
}

#[test]
fn switching_tasks_restores_per_task_filters_and_keeps_summary_issues_audit_log_scoped() {
    use kibo::Issue;

    let mut app = App {
        project: project(),
        ..Default::default()
    };
    let id_x = app.allocate_task_id();
    let mut task_x = kibo::core::scan_task::DashboardTask {
        id: id_x,
        kind: kibo::core::scan_task::Type::Audit,
        title: "Task X".into(),
        scope: "https://alpha.test".into(),
        passive_review: false,
        ..Default::default()
    };
    task_x.with_site_progress(|sp| {
        sp.add("https://alpha.test", Some("https://alpha.test/"));
    });
    task_x.push_log("alpha.test timeout error");
    task_x.push_log("alpha.test info ready");

    let id_y = app.allocate_task_id();
    let task_y = kibo::core::scan_task::DashboardTask {
        id: id_y,
        kind: kibo::core::scan_task::Type::Audit,
        title: "Task Y".into(),
        scope: "https://beta.test".into(),
        passive_review: false,
        ..Default::default()
    };
    app.tasks.push(task_x);
    app.tasks.push(task_y);

    let mut issue_x = Issue {
        title: "SQL injection on alpha".into(),
        host: "alpha.test".into(),
        path: "/search".into(),
        severity: "High".into(),
        confidence: "Certain".into(),
        source: "Rust active scan".into(),
        ..Default::default()
    };
    issue_x.add_found_by(&format!("Scan {id_x}"));
    app.project.issues.push(issue_x);

    apply(&mut app, Message::Task(TaskEvent::Select(id_x)));
    apply(
        &mut app,
        Message::Task(TaskEvent::SelectSite(Some("https://alpha.test".into()))),
    );
    app.go(Tab::Dashboard, 3);
    apply(&mut app, Message::ErrorsOnly(true));
    apply(&mut app, Message::Search("timeout".into()));

    let ui_x_events = TestLayout::window(&app, app.main_window);
    assert!(
        ui_x_events
            .labels
            .iter()
            .any(|(s, _)| s.contains("alpha.test timeout error"))
    );
    assert!(
        !ui_x_events
            .labels
            .iter()
            .any(|(s, _)| s.contains("alpha.test info ready"))
    );

    // Check Audit log (5), Issues (2), Summary (0) reflect Task X finding.
    app.go(Tab::Dashboard, 5);
    let ui_x_audit = TestLayout::window(&app, app.main_window);
    assert!(
        ui_x_audit
            .labels
            .iter()
            .any(|(s, _)| s.contains("SQL injection on alpha"))
    );

    // Switch to empty Task Y: Summary, Issues, Audit log, Event log must all be empty for Y.
    apply(&mut app, Message::Task(TaskEvent::Select(id_y)));
    assert_eq!(app.normalized_selected_site(), None);
    assert!(!app.errors_only);
    assert!(app.search.is_empty());

    for (page, empty_marker) in [
        (0usize, "No items to show"),
        (2usize, "No issues to display"),
        (3usize, "No event selected"),
        (5usize, "No audit entry selected"),
    ] {
        app.go(Tab::Dashboard, page);
        let ui_y = TestLayout::window(&app, app.main_window);
        assert!(
            !ui_y
                .labels
                .iter()
                .any(|(s, _)| s.contains("SQL injection on alpha")),
            "Task Y page {page} leaked Task X issue"
        );
        assert!(
            ui_y.labels.iter().any(|(s, _)| s == empty_marker),
            "Task Y page {page} missing empty state `{empty_marker}`"
        );
    }

    // Switching back to Task X restores its site, errors_only, and search filters.
    apply(&mut app, Message::Task(TaskEvent::Select(id_x)));
    assert_eq!(
        app.normalized_selected_site().as_deref(),
        Some("https://alpha.test:443")
    );
    assert!(app.errors_only);
    // An Event log search must not pull the user off Audit log.
    assert_eq!(app.page(), 5);
    assert!(app.search.is_empty());
    app.go(Tab::Dashboard, 3);
    assert_eq!(app.page(), 3);
    assert_eq!(app.search, "timeout");
    apply(&mut app, Message::Search(String::new()));
    app.go(Tab::Dashboard, 5);
    app.go(Tab::Dashboard, 3);
    assert!(app.search.is_empty());
}

#[test]
fn example_disabled_0900_pause_schedule_in_settings_and_dashboard_keeps_task_running_without_double_transition()
 {
    use chrono::NaiveDate;
    use kibo::core::task_schedule::TaskScheduler;

    let dt = |h: u32, m: u32| {
        NaiveDate::from_ymd_opt(2026, 12, 1)
            .unwrap()
            .and_hms_opt(h, m, 0)
            .unwrap()
    };

    let mut app = App {
        project: project(),
        ..Default::default()
    };
    app.task_scheduler = TaskScheduler::new(dt(8, 55));

    apply(
        &mut app,
        Message::Settings(settings::Event::Open(settings::Page::Tasks)),
    );
    apply(
        &mut app,
        Message::Settings(settings::Event::ScheduleTime("09:00".into())),
    );
    apply(
        &mut app,
        Message::Settings(settings::Event::ScheduleDaily(false)),
    );
    apply(
        &mut app,
        Message::Settings(settings::Event::ScheduleTask("Pause tasks".into())),
    );
    apply(&mut app, Message::Settings(settings::Event::AddSchedule));
    assert_eq!(app.project.task_schedules.len(), 1);
    assert_eq!(
        app.next_scheduled_run().map(|(e, at)| (e.task, at)),
        Some(("Pause tasks".to_owned(), dt(9, 0)))
    );

    // Disable the 09:00 schedule from Settings > Tasks.
    apply(
        &mut app,
        Message::Settings(settings::Event::ToggleSchedule(0, false)),
    );
    assert!(app.next_scheduled_run().is_none());

    let settings_win = app.settings.id.unwrap();
    let ui_settings = TestLayout::window(&app, settings_win);
    assert!(
        ui_settings
            .labels
            .iter()
            .any(|(s, _)| s == "Next scheduled: None")
    );

    // Advance simulated clock past 09:00 twice -> task state stays running with zero double transitions.
    apply(
        &mut app,
        Message::Task(TaskEvent::AdvanceSchedule(dt(9, 5))),
    );
    apply(
        &mut app,
        Message::Task(TaskEvent::AdvanceSchedule(dt(9, 15))),
    );
    assert!(!app.paused);
    assert!(!app.tasks[0].paused);
    assert!(app.tasks[0].logs.is_empty());

    // Now re-enable 09:00 daily schedule from a pre-09:00 next-day clock and advance once past 09:00.
    app.project.task_schedules[0].repeat = "Daily".into();
    apply(
        &mut app,
        Message::Settings(settings::Event::ToggleSchedule(0, true)),
    );
    let day2_before = NaiveDate::from_ymd_opt(2026, 12, 2)
        .unwrap()
        .and_hms_opt(8, 55, 0)
        .unwrap();
    let day2_after = NaiveDate::from_ymd_opt(2026, 12, 2)
        .unwrap()
        .and_hms_opt(9, 5, 0)
        .unwrap();
    app.task_scheduler = TaskScheduler::new(day2_before);
    apply(
        &mut app,
        Message::Task(TaskEvent::AdvanceSchedule(day2_after)),
    );
    apply(
        &mut app,
        Message::Task(TaskEvent::AdvanceSchedule(day2_after)),
    );
    assert!(app.paused);
    assert!(app.tasks[0].paused);
    assert_eq!(
        app.tasks[0]
            .logs
            .iter()
            .filter(|event| event.line == "Task paused")
            .count(),
        1
    );
    drop(TestLayout::window(&app, app.main_window));
}

#[test]
fn settings_tasks_resource_pools_enforce_shared_capacity_and_render_availability() {
    let mut app = App {
        project: project(),
        ..Default::default()
    };
    apply(
        &mut app,
        Message::Settings(settings::Event::Open(settings::Page::Tasks)),
    );
    apply(&mut app, Message::Settings(settings::Event::NewPool));
    apply(
        &mut app,
        Message::Settings(settings::Event::PoolDraft(settings::PoolDraftEvent::Name(
            "Fast pool".into(),
        ))),
    );
    apply(
        &mut app,
        Message::Settings(settings::Event::PoolDraft(
            settings::PoolDraftEvent::LimitConcurrent(true),
        )),
    );
    apply(
        &mut app,
        Message::Settings(settings::Event::PoolDraft(
            settings::PoolDraftEvent::Concurrent("2".into()),
        )),
    );
    apply(
        &mut app,
        Message::Settings(settings::Event::PoolDraft(settings::PoolDraftEvent::Save)),
    );
    assert!(
        app.project
            .resource_pools
            .iter()
            .any(|p| p.name == "Fast pool")
    );

    for title in ["Live A", "Live B"] {
        apply(&mut app, Message::Toggle(Popup::Live));
        apply(&mut app, Message::Task(TaskEvent::LiveTitle(title.into())));
        apply(
            &mut app,
            Message::Task(TaskEvent::LivePool("Fast pool".into())),
        );
        apply(&mut app, Message::Task(TaskEvent::CreateLiveTask));
    }

    let cap_full = app.pool_capacity("Fast pool");
    assert_eq!(cap_full.limit, 2);
    assert_eq!(cap_full.used, 2);
    assert_eq!(cap_full.available, 0);
    assert_eq!(cap_full.running_tasks, 2);

    let live_a_id = app.tasks.iter().find(|t| t.title == "Live A").unwrap().id;
    apply(&mut app, Message::Task(TaskEvent::TogglePause(live_a_id)));
    let cap_paused = app.pool_capacity("Fast pool");
    assert_eq!(cap_paused.used, 1);
    assert_eq!(cap_paused.available, 1);
    assert_eq!(cap_paused.running_tasks, 1);

    let settings_win = app.settings.id.unwrap();
    let ui_settings = TestLayout::window(&app, settings_win);
    assert!(ui_settings.labels.iter().any(|(s, _)| s == "Fast pool"));

    app.go(Tab::Dashboard, 0);
    let ui_dash = TestLayout::window(&app, app.main_window);
    assert!(
        ui_dash
            .labels
            .iter()
            .any(|(s, _)| s.contains("Fast pool (1/2 free)"))
    );
}

#[test]
fn intruder_attack_shares_pool_lease_with_dashboard_and_releases_on_pause_or_finish() {
    use kibo::core::resource_pool::{PoolOwner, ResourcePool};
    use crate::tools::attack_results::Results;

    let mut pool = ResourcePool::new("Shared Pool");
    pool.limit_concurrent = true;
    pool.set_concurrent(4);

    let mut app = App {
        project: project(),
        ..Default::default()
    };
    app.project.resource_pools.push(pool.clone());

    // Dashboard task consumes 3 of 4 shared slots.
    assert_eq!(app.resource_allocator.acquire(10, &pool, 3), 3);
    assert_eq!(app.pool_capacity("Shared Pool").available, 1);

    // Use a standby run so this resource-accounting test does not depend on
    // starting the sandbox or completing a network request.
    let mut tab = kibo::intruder::AttackTab::default();
    tab.pool.use_existing = true;
    tab.pool.existing = "Shared Pool".into();
    let attack_num = app.attack_runs.next_number();
    let owner = PoolOwner::Attack(attack_num);
    assert_eq!(app.resource_allocator.acquire_owner(owner, &pool, 4), 1);
    let win_id = iced::window::Id::unique();
    app.attack_runs.windows.insert(
        win_id,
        Results::live(
            attack_num,
            "Standby pool lease".into(),
            tab,
            std::sync::Arc::new(kibo::intruder::intruder_tool::AttackRun::standby()),
            &app.settings.store.current,
        ),
    );
    let cap_both = app.pool_capacity("Shared Pool");
    assert_eq!(cap_both.limit, 4);
    assert_eq!(cap_both.used, 4);
    assert_eq!(cap_both.available, 0);
    assert_eq!(cap_both.running_tasks, 2);

    assert_eq!(
        app.resource_allocator
            .leased_for_owner(PoolOwner::Attack(attack_num)),
        Some(("Shared Pool", 1))
    );

    // Pausing releases Attack lease back to shared pool.
    let _ = app.attack_event(win_id, crate::tools::attack_results::Event::Pause(true));
    assert_eq!(app.pool_capacity("Shared Pool").available, 1);

    // Resuming re-acquires the available slot; deleting releases cleanly.
    let _ = app.attack_event(win_id, crate::tools::attack_results::Event::Pause(false));
    assert_eq!(app.pool_capacity("Shared Pool").available, 0);
    let _ = app.resolve_close(win_id, crate::tools::intruder::CloseChoice::Delete);
    assert_eq!(app.pool_capacity("Shared Pool").used, 3);
    assert_eq!(app.pool_capacity("Shared Pool").available, 1);
    assert_eq!(app.pool_capacity("Shared Pool").running_tasks, 1);
}

#[test]
fn rust_properties_roundtrip_syncs_task_schedules_and_keeps_untrusted_imports_disabled() {
    use kibo::core::task_schedule::{DAILY, Entry, PAUSE};

    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("user-settings.properties");

    let mut source = App::default();
    source.new_tasks_paused = true;
    source
        .project
        .task_schedules
        .push(Entry::new("09:00", DAILY, PAUSE));
    source.export_rust_user_properties(&file).unwrap();

    // Untrusted import imports the row but forces enabled=false so unreviewed files never trigger active actions.
    let mut untrusted = App::default();
    let msg = untrusted.import_rust_user_properties(&file, false).unwrap();
    assert!(msg.contains("disabled"));
    assert!(untrusted.new_tasks_paused);
    assert_eq!(untrusted.project.task_schedules.len(), 1);
    assert!(!untrusted.project.task_schedules[0].enabled);

    // Trusted import preserves enabled state and autostart policy.
    let mut trusted = App::default();
    trusted.import_rust_user_properties(&file, true).unwrap();
    assert!(trusted.new_tasks_paused);
    assert_eq!(trusted.project.task_schedules.len(), 1);
    assert!(trusted.project.task_schedules[0].enabled);
    assert_eq!(trusted.project.task_schedules[0].task, PAUSE);
}

#[test]
fn scan_gate_and_rule_progress_keep_paused_task_a_isolated_from_finished_task_b() {
    use kibo::core::scan_task::DashboardTask;
    use kibo::engine::scan_gate::{LEASE_MS, PauseState, RENEW_MS, task_key};

    let mut app = App {
        project: project(),
        ..Default::default()
    };
    let mut task_a = DashboardTask {
        id: 10,
        title: "Task A".into(),
        scope: "https://a.test/".into(),
        paused: false,
        finished: false,
        passive_review: false,
        ..Default::default()
    };
    task_a.with_site_progress(|sp| {
        sp.add("https://a.test:443", Some("https://a.test/"));
    });

    let mut task_b = DashboardTask {
        id: 11,
        title: "Task B".into(),
        scope: "https://b.test/".into(),
        paused: false,
        finished: true,
        progress_percent: 100,
        passive_review: false,
        ..Default::default()
    };
    task_b.with_site_progress(|sp| {
        sp.add("https://b.test:443", Some("https://b.test/"));
        sp.set(
            "https://b.test:443",
            kibo::core::site_progress::Status::Finished,
            None,
        );
    });
    let mut rp_b = kibo::core::rule_progress::RuleProgress::default();
    rp_b.started("SQL Injection", "https://b.test/b");
    let expected_b_rules = rp_b.save();
    task_b.rules_saved = expected_b_rules.clone();

    app.tasks = vec![task_a, task_b];
    app.selected_task = Some(10);

    // Pause Task A -> creates scoped lease hold for A only
    let _ = app.task_event(TaskEvent::TogglePause(10));
    assert!(app.tasks[0].paused);
    assert_eq!(
        app.scan_gate
            .pause_state(task_key(10), App::gate_clock_ms()),
        PauseState::Requested
    );
    assert!(!app.tasks[1].paused);
    assert!(app.tasks[1].finished);

    // Clicking TogglePause on finished Task B is ignored
    let _ = app.task_event(TaskEvent::TogglePause(11));
    assert!(app.tasks[1].finished);
    assert!(!app.tasks[1].paused);
    assert_eq!(
        app.scan_gate
            .pause_state(task_key(11), App::gate_clock_ms()),
        PauseState::Running
    );

    // Confirm and renew Task A lease -> Task B stays Finished with untouched rule progress
    assert!(
        app.scan_gate
            .confirm_hold(task_key(10), App::gate_clock_ms())
    );
    assert_eq!(
        app.scan_gate
            .pause_state(task_key(10), App::gate_clock_ms()),
        PauseState::Confirmed
    );
    assert!(app.scan_gate.renew_due(App::gate_clock_ms() + RENEW_MS + 1));
    assert_eq!(
        app.scan_gate
            .pause_state(task_key(10), App::gate_clock_ms() + LEASE_MS + RENEW_MS + 2),
        PauseState::Expired
    );

    // Stale RuleProgress update for non-matching task or run_id must not leak into Task B
    app.auto_scan.task_id = Some(10);
    app.auto_scan.run_id = Some(42);
    app.rule_import = Some((10, 1));
    let a_export = "R\thttps://a.test:443\t6\tA\tC\t0\t0\tPath Traversal\nN\tPath Traversal\nA\thttps://a.test/\t0\n".to_owned();
    let _ = app.task_event(TaskEvent::RuleProgressReady(10, 1, Ok(a_export.clone())));
    assert_eq!(app.tasks[1].rules_saved, expected_b_rules);
    assert_eq!(app.tasks[1].state(), kibo::core::scan_task::State::Finished);
    assert_eq!(
        app.tasks[0].rule_progress().site_totals("https://a.test"),
        [1, 1]
    );

    // Release Task A's hold -> Task B remains Finished and completely unaffected
    let _ = app.task_event(TaskEvent::TogglePause(10));
    assert!(!app.tasks[0].paused);
    assert_eq!(
        app.scan_gate
            .pause_state(task_key(10), App::gate_clock_ms()),
        PauseState::Running
    );
    assert!(app.tasks[1].finished);
    assert_eq!(app.tasks[1].rules_saved, expected_b_rules);
}

#[test]
fn send_to_comparer_loads_exact_single_half_across_tools_and_empty_views() {
    use crate::edit_menu::Menu as EditorMenu;
    use crate::traffic::Destination;

    let mut app = App::default();
    let mut proj = Project::from_har(
        br#"{"log":{"entries":[
            {
                "request":{"method":"GET","url":"https://example.invalid/one"},
                "response":{"status":200,"headers":[{"name":"Content-Type","value":"text/plain"}],"content":{"text":"resp-one"}}
            },
            {
                "request":{"method":"GET","url":"https://example.invalid/no-resp"},
                "response":{"status":0}
            }
        ]}}"#,
    )
    .unwrap();
    proj.entries[1].response.clear();
    app.replace(proj, "send-to-comparer".into());

    // 1. Proxy HTTP History: sending from Response view loads ONLY response (1 item).
    apply(&mut app, Message::Go(Tab::Proxy, 1));
    apply(&mut app, Message::Traffic(TrafficEvent::Select(0)));
    let expected_req = app.project.entries[0]
        .recorded_http_bytes(false)
        .into_owned();
    let expected_resp = app.project.entries[0]
        .recorded_http_bytes(true)
        .into_owned();
    apply(
        &mut app,
        Message::Traffic(TrafficEvent::Send(
            EditorMenu::Saved(true),
            Destination::Comparer(None),
        )),
    );
    assert_eq!(app.tab, Tab::Comparer);
    assert_eq!(app.project.comparer_items.len(), 1);
    assert_eq!(app.project.comparer_items[0].id, 1);
    assert_eq!(
        app.project.comparer_items[0].data.as_ref(),
        expected_resp.as_slice()
    );

    // 2. Proxy HTTP History: sending from Request view loads ONLY request (1 item).
    apply(&mut app, Message::Go(Tab::Proxy, 1));
    apply(&mut app, Message::Traffic(TrafficEvent::Select(0)));
    apply(
        &mut app,
        Message::Traffic(TrafficEvent::Send(
            EditorMenu::Saved(false),
            Destination::Comparer(None),
        )),
    );
    assert_eq!(app.project.comparer_items.len(), 2);
    assert_eq!(app.project.comparer_items[1].id, 2);
    assert_eq!(
        app.project.comparer_items[1].data.as_ref(),
        expected_req.as_slice()
    );

    // 3. Empty response view must offer no send and add 0 items (SendToComparerTest parity).
    apply(&mut app, Message::Go(Tab::Proxy, 1));
    apply(&mut app, Message::Traffic(TrafficEvent::Select(1)));
    assert!(app.tool_bytes(EditorMenu::Saved(true)).is_none());
    apply(
        &mut app,
        Message::Traffic(TrafficEvent::Send(
            EditorMenu::Saved(true),
            Destination::Comparer(None),
        )),
    );
    assert_eq!(app.project.comparer_items.len(), 2);

    // 4. Empty Decoder stage adds 0 items; non-empty stage adds exactly 1 item with monotonic ID.
    apply(&mut app, Message::Decoder(decoder::Event::Compare(0)));
    assert_eq!(app.project.comparer_items.len(), 2);
    app.set_decoder_input("decoded-payload".into());
    apply(&mut app, Message::Decoder(decoder::Event::Compare(0)));
    assert_eq!(app.project.comparer_items.len(), 3);
    assert_eq!(app.project.comparer_items[2].id, 3);
    assert_eq!(
        app.project.comparer_items[2].data.as_ref(),
        b"decoded-payload"
    );

    // 5. Repeater request view sends ONLY the request draft (1 item).
    apply(&mut app, Message::Traffic(TrafficEvent::ToRepeater(0)));
    assert_eq!(app.tab, Tab::Repeater);
    apply(
        &mut app,
        Message::Traffic(TrafficEvent::Send(
            EditorMenu::Draft,
            Destination::Comparer(None),
        )),
    );
    assert_eq!(app.project.comparer_items.len(), 4);
    assert_eq!(app.project.comparer_items[3].id, 4);
    assert_eq!(
        app.project.comparer_items[3].data.as_ref(),
        expected_req.as_slice()
    );

    // 6. Verify stable selection survives removing an earlier unselected item and .osrust round-trip.
    apply(&mut app, Message::Comparer(comparer::Event::Select(0, 2)));
    apply(&mut app, Message::Comparer(comparer::Event::Select(1, 4)));
    apply(&mut app, Message::Comparer(comparer::Event::RemoveItem(1)));
    assert_eq!(app.project.comparer_selected, [Some(2), Some(4)]);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("send_to_comparer.osrust");
    app.project.save(&path).unwrap();
    let restored = Project::load(&path).unwrap();
    assert_eq!(restored.comparer_selected, [Some(2), Some(4)]);
    assert_eq!(restored.comparer_counter, 4);
    assert_eq!(restored.comparer_items.len(), 3);
}

#[test]
fn zz_debug_render_filter_and_exit() {
    use iced::advanced::{clipboard, mouse, renderer::Headless};
    let render = |app: &App, name: &str| {
        let mut r = renderer(FACE, iced::Pixels(16.));
        let size = iced::Size::new(app.width / app.zoom, app.height / app.zoom);
        let mut ui = iced_runtime::UserInterface::build(
            app.window_view(app.main_window),
            size,
            Default::default(),
            &mut r,
        );
        let theme = app.settings.store.current.theme();
        ui.draw(
            &mut r,
            &theme,
            &Default::default(),
            mouse::Cursor::Unavailable,
        );
        let px = r.screenshot(
            iced::Size::new(size.width as u32, size.height as u32),
            1.,
            theme.palette().background,
        );
        image::save_buffer(
            format!("target/{name}.png"),
            &px,
            size.width as u32,
            size.height as u32,
            image::ColorType::Rgba8,
        )
        .unwrap();
        let _ = clipboard::Null;
    };
    for (w, h) in [(1280., 800.), (850., 560.)] {
        let mut app = App {
            project: project(),
            width: w,
            height: h,
            ..Default::default()
        };
        app.go(Tab::Proxy, 1);
        let _ = app.update(Message::Traffic(traffic::Event::Select(0)));
        render(&app, &format!("debug-proxy-{w}"));
        let _ = app.update(Message::Toggle(Popup::Filter));
        render(&app, &format!("debug-filter-{w}"));
        let _ = app.update(Message::Dismiss);
        app.dirty = true;
        let _ = app.update(Message::Window(Window::Exit));
        render(&app, &format!("debug-exit-{w}"));
    }
}
