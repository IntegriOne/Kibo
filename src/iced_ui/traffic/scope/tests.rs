use super::*;
fn act(app: &mut App, a: A) {
    let _ = app.update(send(a));
}
#[test]
fn scope_advanced_case_insensitive_fields_and_disabled_exclusion_survive_project_reopen() {
    let mut app = App::default();
    app.go(Tab::Target, 1);
    act(&mut app, A::Mode(true));
    for (i, v) in ["https", r"^docs\.invalid$", "^443$", "^/manual"]
        .iter()
        .enumerate()
    {
        act(&mut app, A::Field(Side::Include, i, v.to_string()));
    }
    act(&mut app, A::Commit(Side::Include));
    act(
        &mut app,
        A::Pasted(
            Some(Side::Exclude),
            Some("https://docs.invalid/manual/private".into()),
        ),
    );
    let url = url::Url::parse("https://docs.invalid/manual/private/test").unwrap();
    assert!(!app.project.scope.contains(&url));
    act(&mut app, A::Enabled(1, false));
    assert!(app.project.scope.contains(&url));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("scope.osrust");
    app.project.save(&path).unwrap();
    let saved = Project::load(&path).unwrap();
    assert!(saved.scope_advanced);
    assert!(saved.scope.contains(&url));
    assert!(
        !saved
            .scope
            .contains(&url::Url::parse("https://docs.invalid:8443/manual").unwrap())
    );
    assert!(
        saved
            .scope
            .contains(&url::Url::parse("wss://docs.invalid/MANUAL").unwrap())
    );
    assert!(!saved.scope.rules()[1].enabled);
}

#[test]
fn scope_prefix_dialog_preserves_rules_on_failed_edits_and_cancel() {
    let mut app = App::default();
    let id = app.main_window;
    app.go(Tab::Target, 1);
    act(&mut app, A::Open(id, Dialog::Prefix(Side::Include)));
    act(
        &mut app,
        A::Pasted(
            None,
            Some("https://docs.invalid/manual?x=1#fragment".into()),
        ),
    );
    act(&mut app, A::IncludeSubs(true));
    act(&mut app, A::Commit(Side::Include));
    assert!(!app.scope_modal(id));
    let saved = &app.project.scope.rules()[0];
    assert!(saved.subdomains);
    assert_eq!(saved.prefix(), "https://docs.invalid/manual");
    act(&mut app, A::Enabled(0, false));
    app.dirty = false;
    act(&mut app, A::Edit(id, Side::Include));
    act(&mut app, A::Prefix("https://".into()));
    act(&mut app, A::Commit(Side::Include));
    assert!(app.scope_modal(id));
    assert!(!app.traffic.scope_editor.notice.is_empty());
    assert!(!app.dirty);
    act(&mut app, A::Cancel);
    assert!(!app.scope_modal(id));
    act(&mut app, A::Edit(id, Side::Include));
    act(&mut app, A::Prefix("https://docs.invalid/new".into()));
    act(&mut app, A::Commit(Side::Include));
    assert!(app.dirty);
    assert!(!app.project.scope.rules()[0].enabled);
    assert_eq!(
        app.project.scope.rules()[0].prefix(),
        "https://docs.invalid/new"
    );
}

#[test]
fn scope_regex_failure_retains_editor_and_prefix_conversion_keeps_port_and_subdomains() {
    let mut app = App::default();
    let id = app.main_window;
    app.project
        .scope
        .add("https://docs.invalid/manual", false, true)
        .unwrap();
    act(&mut app, A::Mode(true));
    act(&mut app, A::Select(Side::Include, 0));
    act(&mut app, A::Edit(id, Side::Include));
    let fields = app.traffic.scope_editor.panels[0].fields.clone();
    act(&mut app, A::Field(Side::Include, 1, "[".into()));
    act(&mut app, A::Commit(Side::Include));
    assert!(app.traffic.scope_editor.notice.contains("host"));
    assert!(app.project.scope.rules()[0].patterns().is_none());
    act(&mut app, A::Field(Side::Include, 1, fields[1].clone()));
    act(&mut app, A::Commit(Side::Include));
    assert!(app.project.scope.rules()[0].patterns().is_some());
    for (text, expected) in [
        ("https://sub.docs.invalid/manual/section", true),
        ("https://docs.invalid:8443/manual", false),
        ("https://docs.invalid/home", false),
        ("http://docs.invalid/manual", false),
    ] {
        assert_eq!(
            app.project.scope.contains(&url::Url::parse(text).unwrap()),
            expected
        );
    }
}

#[test]
fn scope_load_multiple_lines_deduplicates_and_selection_removal_preserves_other_table() {
    let mut app = App::default();
    let id = app.main_window;
    app.import_prefixes(Side::Include,"\u{feff}https://docs.invalid\r\nhttps://docs.invalid/\nftp://invalid\nhttps://example.invalid/path");
    assert_eq!(app.project.scope.rules().len(), 2);
    assert!(app.traffic.scope_editor.notice.contains("1 invalid"));
    act(
        &mut app,
        A::Pasted(
            Some(Side::Exclude),
            Some("https://docs.invalid/private".into()),
        ),
    );
    act(&mut app, A::Select(Side::Include, 0));
    app.dock.modifiers = iced::keyboard::Modifiers::SHIFT;
    act(&mut app, A::Select(Side::Include, 1));
    act(&mut app, A::Remove(Side::Include));
    assert_eq!(app.project.scope.rules().len(), 1);
    assert!(app.project.scope.rules()[0].exclude);
    act(&mut app, A::Open(id, Dialog::Reset));
    act(&mut app, A::Cancel);
    assert_eq!(app.project.scope.rules().len(), 1);
    act(&mut app, A::Open(id, Dialog::Reset));
    act(&mut app, A::Restore);
    assert!(app.project.scope.is_empty());
}

#[test]
fn scope_selection_handles_hosts_and_paths_without_queries_or_changing_history() {
    let mut app = super::super::tests::sample();
    let host = super::super::sites::Node::host("https://docs.invalid".into());
    let _ = app.update(M::Traffic(E::NodeMenu(host.clone())));
    assert_eq!(app.popup, Some(Popup::SiteMenu));
    let (name, action) = app.scope_menu_item();
    assert_eq!(name, "Add to scope");
    let _ = app.update(action);
    assert!(app.project.scope.contains(&app.project.entries[1].url));
    app.go(Tab::Logger, 0);
    let _ = app.update(M::Traffic(E::Select(3)));
    let _ = app.update(M::Traffic(E::ScopeSelection(false)));
    assert_eq!(
        app.project.scope.rules()[1].prefix(),
        "https://docs.invalid/a/b"
    );
    assert!(app.project.scope.rules()[1].exclude);
    assert!(!app.project.scope.contains(&app.project.entries[3].url));
    assert!(app.project.scope.contains(&app.project.entries[1].url));
    let _ = app.update(M::Traffic(E::ScopeSelection(true)));
    assert_eq!(app.project.scope.rules().len(), 1);
    app.go(Tab::Target, 0);
    let _ = app.update(M::Traffic(E::NodeMenu(host)));
    let (name, action) = app.scope_menu_item();
    assert_eq!(name, "Remove from scope");
    let _ = app.update(action);
    assert!(app.project.scope.is_empty());
    assert_eq!(app.project.entries.len(), 6);
}
#[test]
fn scope_display_keeps_quoted_literals_and_anchors_when_editing_another_field() {
    let mut app = App::default();
    let id = app.main_window;
    app.go(Tab::Target, 1);
    let host = r"^\Qa.b.example.com\E$";
    let path = r"^/docs/.*\.html$";
    let rule = Rule::advanced("https", host, "^443$", path, false).unwrap();
    app.project.scope.put(None, rule).unwrap();
    act(&mut app, A::Mode(true));
    act(&mut app, A::Select(Side::Include, 0));
    act(&mut app, A::Edit(id, Side::Include));
    assert_eq!(
        app.traffic.scope_editor.panels[0].fields,
        ["https", "a.b.example.com", "443", r"/docs/.*\.html"]
    );
    act(&mut app, A::Field(Side::Include, 2, "^8443$".into()));
    act(&mut app, A::Commit(Side::Include));
    assert_eq!(
        app.project.scope.rules()[0].patterns(),
        Some(["https", host, "^8443$", path])
    );
    for (host, expected) in [
        ("a.b.example.com", true),
        ("axb.example.com", false),
        ("sub.a.b.example.com", false),
    ] {
        let url = url::Url::parse(&format!("https://{host}:8443/docs/a.html")).unwrap();
        assert_eq!(app.project.scope.contains(&url), expected);
    }
}

#[test]
fn disabled_include_does_not_hide_the_missing_proxy_scope_warning() {
    use kibo::core::history_filter::ProxyLogging;
    let mut app = App::default();
    app.go(Tab::Target, 1);
    app.apply_proxy_logging(ProxyLogging::InScope);
    act(
        &mut app,
        A::Pasted(Some(Side::Include), Some("demo.invalid".into())),
    );
    assert!(!app.proxy_history_summary().contains("No target scope"));
    act(&mut app, A::Enabled(0, false));
    assert!(app.proxy_history_summary().contains("No target scope"));
    assert_eq!(app.project.scope.rules().len(), 1);
}

fn assert_scope_label(app: &App, id: window::Id, expected: &str) {
    use iced::advanced::graphics::text::Text;
    let mut renderer = crate::tests::renderer(crate::FACE, iced::Pixels(16.));
    let mut ui = iced_runtime::UserInterface::build(
        app.window_view(id),
        iced::Size::new(1300., 920.),
        Default::default(),
        &mut renderer,
    );
    ui.draw(
        &mut renderer,
        &app.settings.store.current.theme(),
        &Default::default(),
        iced::mouse::Cursor::Unavailable,
    );
    let iced::Renderer::Secondary(renderer) = &mut renderer else {
        unreachable!()
    };
    let visible = renderer
        .layers()
        .iter()
        .flat_map(|layer| &layer.text)
        .flat_map(|group| group.as_slice())
        .any(|item| {
            let Text::Paragraph { paragraph, .. } = item else {
                return false;
            };
            paragraph
                .upgrade()
                .is_some_and(|p| p.buffer().layout_runs().any(|run| run.text == expected))
        });
    assert!(visible, "missing scope label: {expected}");
}

#[test]
fn demo_target_edit_is_visible_in_proxy_and_project_settings() {
    use crate::settings::{Event, Page};
    let mut app = App::default();
    app.go(Tab::Target, 1);
    let id = app.main_window;
    app.project
        .scope
        .add("https://demo.invalid/old", false, false)
        .unwrap();
    act(
        &mut app,
        A::CheckUrl("https://demo.invalid/app/private".into()),
    );
    assert!(!app.dirty);
    assert_scope_label(&app, id, "Out of scope: no matching include rule");
    act(&mut app, A::Select(Side::Include, 0));
    act(&mut app, A::Edit(id, Side::Include));
    act(&mut app, A::Prefix("demo.invalid/app".into()));
    act(&mut app, A::Commit(Side::Include));
    let included = "In scope: included by https://demo.invalid/app";
    assert_scope_label(&app, id, included);
    let _ = app.update(M::Settings(Event::Open(Page::Proxy)));
    let settings = app.settings.id.unwrap();
    assert_scope_label(&app, settings, included);
    let _ = app.update(M::Settings(Event::Open(Page::Scope)));
    assert_scope_label(&app, settings, included);
    act(&mut app, A::Open(settings, Dialog::Prefix(Side::Exclude)));
    act(&mut app, A::Prefix("demo.invalid/app/private".into()));
    act(&mut app, A::Commit(Side::Exclude));
    let excluded = "Out of scope: excluded by https://demo.invalid/app/private";
    assert_scope_label(&app, id, excluded);
    let _ = app.update(M::Settings(Event::Open(Page::Proxy)));
    assert_scope_label(&app, settings, excluded);
    act(&mut app, A::Enabled(1, false));
    assert_scope_label(&app, settings, included);
}

#[test]
fn scope_change_hides_old_tree_while_an_append_is_pending() {
    use crate::tests::finish;
    use iced::futures::StreamExt;

    let mut app = super::super::tests::sample();
    app.project
        .scope
        .add("https://docs.invalid", false, false)
        .unwrap();
    app.project
        .entries
        .resize(128, app.project.entries[1].clone());
    finish(&mut app, M::Traffic(E::Scope(true)));
    assert!(app.traffic.index.navigation.captures().next().is_some());

    app.project.entries.push(app.project.entries[1].clone());
    let pending = app.update(M::Ignore);
    assert_eq!(app.traffic.index.progress(), Some(128));
    act(&mut app, A::Enabled(0, false));
    assert!(app.filtered().is_empty());
    assert!(app.traffic.index.navigation.captures().next().is_none());

    let runtime = iced::executor::Default::new().unwrap();
    let mut stream = iced_runtime::task::into_stream(pending).unwrap();
    let stale = loop {
        if let iced_runtime::Action::Output(msg @ M::HistoryBatch(..)) =
            runtime.block_on(stream.next()).unwrap()
        {
            break msg;
        }
    };
    assert_eq!(finish(&mut app, stale), [0, 128]);
    assert!(app.filtered().is_empty());
    assert!(app.traffic.index.navigation.captures().next().is_none());
    assert_eq!(app.traffic.index.progress(), None);
    assert_eq!(app.project.entries.len(), 129);
}

#[test]
fn scope_edits_filter_target_and_proxy_without_removing_history() {
    let mut app = super::super::tests::sample();
    app.go(Tab::Target, 1);
    act(
        &mut app,
        A::Pasted(Some(Side::Include), Some("docs.invalid/a".into())),
    );
    act(
        &mut app,
        A::Pasted(Some(Side::Exclude), Some("docs.invalid/a/b".into())),
    );
    for (tab, page) in [(Tab::Target, 0), (Tab::Proxy, 1)] {
        app.go(tab, page);
        let _ = app.update(M::Traffic(E::Scope(true)));
        assert_eq!(app.filtered(), [1]);
        act(&mut app, A::Enabled(1, false));
        assert!(app.filtered().contains(&2));
        act(&mut app, A::Enabled(1, true));
        assert_eq!(app.filtered(), [1]);
    }
    assert_eq!(app.project.entries.len(), 6);
}
