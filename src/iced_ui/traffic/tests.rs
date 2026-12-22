use super::issues::{Action as Finding, Detail};
use super::sites::Action;
use super::*;

pub(super) fn sample() -> App {
    let project=Project::from_har(br#"{"log":{"entries":[
        {"request":{"method":"GET","url":"https://docs.invalid/a/b?q=1"},"response":{"status":201,"content":{"text":"old response"}}},
        {"request":{"method":"GET","url":"https://docs.invalid/ab"},"response":{"status":200}},
        {"request":{"method":"GET","url":"https://docs.invalid/a/b?q=2"},"response":{"status":200}},
        {"request":{"method":"POST","url":"https://docs.invalid/a/b?q=1"},"response":{"status":204}},
        {"request":{"method":"GET","url":"https://docs.invalid/a/b?q=1"},"response":{"status":404}},
        {"request":{"method":"GET","url":"http://docs.invalid/a/b?q=1"},"response":{"status":200}}
    ]}}"#).unwrap();
    App {
        tab: Tab::Target,
        project,
        ..App::default()
    }
}
fn update(app: &mut App, e: Event) {
    let _ = app.update(M::Traffic(e));
}

#[test]
fn opening_a_logger_row_waits_for_the_sorted_list_and_only_scrolls_once() {
    let mut app = sample();
    app.project
        .entries
        .resize(425, app.project.entries[1].clone());
    crate::tests::finish(&mut app, M::Traffic(E::Open(0)));
    assert_eq!(app.tab, Tab::Logger);
    assert_eq!(app.traffic.offset, 0);
    assert_eq!(app.message_selection(), Some(0));
    assert_eq!(app.traffic.table_scroll, 424. * HISTORY_ROW_HEIGHT);

    update(&mut app, E::TableScroll(200.));
    app.project.entries.push(app.project.entries[1].clone());
    crate::tests::finish(&mut app, M::Ignore);
    assert_eq!(app.traffic.table_scroll, 200.);
    assert_eq!(app.message_selection(), Some(0));
}

#[test]
fn logger_shift_selection_crosses_former_page_boundaries() {
    let mut app = sample();
    app.project
        .entries
        .resize(425, app.project.entries[1].clone());
    crate::tests::finish(&mut app, M::Go(Tab::Logger, 0));
    update(&mut app, E::Select(400));
    app.dock.modifiers = keyboard::Modifiers::SHIFT;
    update(&mut app, E::Select(10));
    assert_eq!(
        app.selected_requests(),
        (10..=400).rev().collect::<Vec<_>>()
    );
    assert_eq!(app.traffic.offset, 0);
}

#[test]
fn site_scroll_keeps_visible_rows_after_resize_and_filtering() {
    let mut app = sample();
    let before = app.filtered();
    update(&mut app, E::Select(3));
    update(&mut app, E::TableScroll(1600.));
    update(&mut app, E::TreeScroll(2700.));
    assert_eq!(app.filtered(), before);
    assert_eq!(app.message_selection(), Some(3));
    assert_eq!(
        row_window(PAGE, app.traffic.table_scroll, 180., 20.),
        74..95
    );
    assert_eq!(row_window(5, app.traffic.table_scroll, 180., 20.), 0..5);
    assert_eq!(row_window(PAGE, 9999., 180., 20.), 145..160);
    assert_eq!(row_window(0, 9999., 180., 20.), 0..0);
    let _ = app.sites();
    app.go(Tab::Proxy, 1);
    assert_eq!(app.traffic.table_scroll, 0.);
    assert_eq!(app.traffic.tree.scroll, 0.);
}

#[test]
fn latest_url_is_chosen_before_filtering_without_changing_history() {
    let mut app = sample();
    assert_eq!(app.filtered(), [5, 4, 3, 2, 1]);
    update(&mut app, E::Hide404(true));
    assert_eq!(app.filtered(), [5, 3, 2, 1]);
    assert_eq!(app.site_indices("old response"), Vec::<usize>::new());
    app.go(Tab::Logger, 0);
    assert_eq!(app.filtered(), [5, 3, 2, 1, 0]);
    assert_eq!(app.project.entries.len(), 6);
    assert!(!app.dirty);
}

#[test]
fn history_filters_and_cancel_preserve_unrelated_annotations() {
    use kibo::core::Highlight;
    let mut app = sample();
    update(&mut app, E::Select(4));
    update(&mut app, E::Highlight(Some(Highlight::Cyan)));
    update(&mut app, E::AddNotes);
    update(&mut app, E::NoteChanged("Keep".into()));
    update(&mut app, E::SaveNote(4));
    app.dirty = false;
    update(&mut app, E::AddNotes);
    assert_eq!(app.traffic.note_text, "Keep");
    update(&mut app, E::NoteChanged("Discard".into()));
    let _ = app.update(M::Dismiss);
    update(&mut app, E::SaveNote(4));
    update(&mut app, E::Highlight(Some(Highlight::Cyan)));
    assert!(!app.dirty);
    update(&mut app, E::HighlightedOnly(true));
    assert_eq!(app.filtered(), [4]);
    app.go(Tab::Proxy, 1);
    assert_eq!(app.filtered(), [4]);
    update(&mut app, E::NotesOnly(true));
    assert_eq!(app.filtered(), [4]);
    update(&mut app, E::Highlight(None));
    assert!(app.filtered().is_empty());
    assert!(app.dirty);
    update(&mut app, E::HighlightedOnly(false));
    assert_eq!(app.filtered(), [4]);
    assert_eq!(
        app.project.entries[4].annotation.as_ref().unwrap().notes,
        "Keep"
    );
    update(&mut app, E::Clear);
    assert_eq!(app.filtered().len(), 6);
}
#[test]
fn vertical_notes_stay_attached_to_the_selected_exchange_and_round_trip() {
    let mut app = sample();
    update(&mut app, E::Notes(true));
    let insert = |i, ch| E::EditNote(i, text_editor::Action::Edit(text_editor::Edit::Insert(ch)));
    update(&mut app, insert(5, 'α'));
    update(&mut app, E::Select(4));
    update(&mut app, insert(5, '!'));
    update(&mut app, insert(4, 'B'));
    assert!(app.dirty);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("notes.osrust");
    app.project.save(&path).unwrap();
    let restored = Project::load(&path).unwrap();
    assert_eq!(restored.entries[5].annotation.as_ref().unwrap().notes, "α");
    assert_eq!(restored.entries[4].annotation.as_ref().unwrap().notes, "B");
    assert_eq!(restored.filter("", true), [5, 4]);
    update(&mut app, E::Notes(false));
    update(&mut app, insert(4, '!'));
    assert_eq!(
        app.project.entries[4].annotation.as_ref().unwrap().notes,
        "B"
    );
}
#[test]
fn issues_and_inspector_can_be_reopened_at_minimum_width() {
    let mut app = sample();
    app.width = 850.;
    app.height = 560.;
    update(&mut app, E::Site(Action::Issues(true)));
    assert!(app.site_widths().1.is_some());
    update(&mut app, E::Inspector);
    assert!(app.message_layout().1.is_some());
    assert!(app.site_widths().1.is_none());
    drop(app.view());
}
#[test]
fn details_are_available_from_dashboard_and_site_map() {
    let mut app = sample();
    app.project.issues.push(Issue {
        title: "Saved observation".into(),
        host: "https://docs.invalid".into(),
        path: "/a/b?q=1".into(),
        ..Default::default()
    });
    for tab in [Tab::Dashboard, Tab::Target] {
        app.go(tab, 0);
        if tab == Tab::Dashboard {
            update(&mut app, E::ShowIssue(0));
            assert_eq!(app.page(), 2);
        }
        update(&mut app, E::Finding(Finding::Expand(0)));
        for detail in [
            Detail::Advisory,
            Detail::Request,
            Detail::Response,
            Detail::Path,
            Detail::Log,
        ] {
            update(&mut app, E::Finding(Finding::Detail(detail)));
            drop(app.view());
        }
    }
    assert!(!app.dirty);
}

#[test]
fn entry_a_remains_selected_and_readable_after_100_synthetic_exchanges_without_sqlite() {
    let dir = tempfile::tempdir().unwrap();
    let project_path = dir.path().join("session.osrust");

    // Arrange: Entry A selected in RAM, no SQLite database present.
    let mut app = App {
        project: Project::from_har(
            br#"{"log":{"entries":[
                {"request":{"method":"GET","url":"https://docs.invalid/entry-a"},"response":{"status":200,"content":{"text":"entry-a-body"}}}
            ]}}"#,
        )
        .unwrap(),
        ..App::default()
    };
    app.go(Tab::Proxy, 1);
    update(&mut app, E::Select(0));
    assert_eq!(app.message_selection(), Some(0));
    let _ = app.update(M::Pane(
        true,
        message_view::Action::Find("entry-a-body".into()),
    ));
    assert_eq!(app.panes[1].matches.ranges.len(), 1);

    // Act: append 100 synthetic transactions (preserving selection as listener collection does)
    // and verify the active session stays in RAM without any project .sqlite3 file.
    let synthetic = (0..100)
        .map(|i| {
            format!(
                r#"{{"request":{{"method":"GET","url":"https://docs.invalid/synth/{i}"}},"response":{{"status":200,"content":{{"text":"synth-{i}"}}}}}}"#
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let har = format!(r#"{{"log":{{"entries":[{synthetic}]}}}}"#);
    let added = app
        .project
        .append_capture(Project::from_har(har.as_bytes()).unwrap());
    let preserved = app.traffic.selected;
    app.archive_added(added);
    app.traffic.selected = preserved;
    let _ = app.collect_listener_history();

    assert_eq!(app.project.entries.len(), 101);
    assert_eq!(app.message_selection(), Some(0));

    // Re-open A and save project: Entry A body stays readable and zero .sqlite3 files exist.
    update(&mut app, E::Select(0));
    let _ = app.update(M::Pane(
        true,
        message_view::Action::Find("entry-a-body".into()),
    ));
    drop(app.view());
    assert_eq!(app.message_selection(), Some(0));
    assert_eq!(app.panes[1].matches.ranges.len(), 1);
    assert!(app.project.entries[0].response.contains("entry-a-body"));
    app.project.save(&project_path).unwrap();
    assert!(std::fs::read_dir(dir.path()).unwrap().all(|entry| {
        !entry
            .unwrap()
            .path()
            .to_string_lossy()
            .ends_with(".sqlite3")
    }));
}

#[test]
fn sort_and_live_updates_keep_selection_and_row_menu_on_same_transaction_id() {
    use crate::tests::finish;
    // Place B past the former page boundary.
    let mut entries_json = vec![
        r#"{"request":{"method":"GET","url":"https://docs.invalid/alpha"},"response":{"status":200,"content":{"text":"body-A"}}}"#.to_string(),
        r#"{"request":{"method":"POST","url":"https://docs.invalid/beta-target"},"response":{"status":201,"content":{"text":"body-B-exact"}}}"#.to_string(),
    ];
    for i in 0..170 {
        entries_json.push(format!(
            r#"{{"request":{{"method":"GET","url":"https://docs.invalid/pad/{i:03}"}},"response":{{"status":200,"content":{{"text":"pad-body-{i}"}}}}}}"#
        ));
    }
    let har = format!(r#"{{"log":{{"entries":[{}]}}}}"#, entries_json.join(","));
    let mut app = App {
        project: Project::from_har(har.as_bytes()).unwrap(),
        ..App::default()
    };
    finish(&mut app, M::Go(Tab::Proxy, 1));
    let b_id = 1;
    update(&mut app, E::Select(b_id));
    assert_eq!(app.message_selection(), Some(b_id));

    // The selected ID survives a change of sort order.
    finish(&mut app, M::Traffic(E::Sort(table::Field::Url)));
    assert_eq!(app.message_selection(), Some(b_id));
    assert_eq!(app.selected_requests(), vec![b_id]);

    // Add live transaction C while sorted newest-first after toggling sort direction back to # desc.
    finish(&mut app, M::Traffic(E::Sort(table::Field::Number)));
    finish(&mut app, M::Traffic(E::Sort(table::Field::Number)));
    assert_eq!(app.message_selection(), Some(b_id));
    let added = app.project.append_capture(
        Project::from_har(
            br#"{"log":{"entries":[{"request":{"method":"DELETE","url":"https://docs.invalid/live-c"},"response":{"status":202,"content":{"text":"body-C"}}}]}}"#,
        )
        .unwrap(),
    );
    let c_id = added.start;
    let preserved = app.traffic.selected;
    app.archive_added(added);
    app.traffic.selected = preserved;
    app.keep_selection_visible();
    let _ = app.collect_listener_history();

    // Even after a second batch, the full list remains selectable.
    let overflow = (0..170)
        .map(|i| {
            format!(
                r#"{{"request":{{"method":"GET","url":"https://docs.invalid/overflow/{i}"}},"response":{{"status":200,"content":{{"text":"ovf-{i}"}}}}}}"#
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let added2 = app.project.append_capture(
        Project::from_har(format!(r#"{{"log":{{"entries":[{overflow}]}}}}"#).as_bytes()).unwrap(),
    );
    let preserved = app.traffic.selected;
    app.archive_added(added2);
    app.traffic.selected = preserved;
    assert_eq!(finish(&mut app, M::Ignore), [172, 300]);
    app.keep_selection_visible();
    let rows = app.filtered();
    assert!(rows.iter().position(|&i| i == b_id).unwrap() > 2 * PAGE);
    assert_eq!(app.visible_rows(&rows), rows);
    assert_eq!(app.traffic.offset, 0);

    // Detail panes and row context menu must still point to B (not C or row 0) without loading all bodies.
    let _ = app.sync_panes();
    assert_eq!(app.message_selection(), Some(b_id));
    assert_ne!(app.message_selection(), Some(c_id));
    let _ = app.update(M::Pane(
        true,
        message_view::Action::Find("body-B-exact".into()),
    ));
    assert_eq!(app.panes[1].matches.ranges.len(), 1);
    update(&mut app, E::RowMenu(b_id));
    assert_eq!(
        app.popup,
        Some(Popup::Editor(crate::edit_menu::Menu::Saved(false)))
    );
    assert_eq!(app.message_selection(), Some(b_id));
    assert_eq!(app.selected_requests(), vec![b_id]);

    // Only the viewport and a few extra rows get widgets.
    assert!(row_window(rows.len(), app.traffic.table_scroll, 240., 20.).len() < 30);
    drop(app.view());
}

#[test]
fn clear_history_view_preserves_project_entries_and_exports_in_sorted_order() {
    let mut app = sample();
    app.go(Tab::Proxy, 1);
    // Select entry 1, add a second marked row, and export in sorted URL order (HistorySaveTest parity).
    update(&mut app, E::Sort(table::Field::Url));
    let expected_order = app.filtered();
    assert_ne!(expected_order, [5, 4, 3, 2, 1, 0]);
    update(&mut app, E::SaveXml { selected: false });
    assert_eq!(app.traffic.xml_rows, expected_order);
    let _ = app.update(M::Dismiss);

    // Clear HTTP history view without deleting project data.
    let total = app.project.entries.len();
    let _ = app.update(M::Toggle(Popup::Intercept(
        crate::traffic::intercept::Menu::Clear(total),
    )));
    update(
        &mut app,
        E::Intercept(crate::traffic::intercept::Action::Clear),
    );
    assert!(app.filtered().is_empty());
    assert_eq!(app.message_selection(), None);
    assert_eq!(app.project.entries.len(), total);

    // Other views (Target / Logger) still keep project entries intact.
    app.go(Tab::Logger, 0);
    assert_eq!(app.filtered().len(), total);

    // Restore brings cleared HTTP history rows back into the Proxy view.
    app.go(Tab::Proxy, 1);
    update(
        &mut app,
        E::Intercept(crate::traffic::intercept::Action::Restore),
    );
    assert_eq!(app.filtered(), expected_order);
}

#[test]
fn proxy_idle_and_history_omit_non_burp_import_sqlite_and_summary() {
    use iced::advanced::graphics::text::Text;

    fn collect_rendered_text(view: crate::View<'_>, app: &App) -> Vec<String> {
        let mut renderer = crate::tests::renderer(crate::FACE, iced::Pixels(16.));
        let mut ui = iced_runtime::UserInterface::build(
            view,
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
        let mut lines = Vec::new();
        for item in renderer
            .layers()
            .iter()
            .flat_map(|layer| &layer.text)
            .flat_map(|group| group.as_slice())
        {
            if let Text::Paragraph { paragraph, .. } = item
                && let Some(p) = paragraph.upgrade()
            {
                for run in p.buffer().layout_runs() {
                    lines.push(run.text.to_owned());
                }
            }
        }
        lines
    }

    let mut app = App::default();
    for page in [0usize, 1, 2] {
        app.go(Tab::Proxy, page);
        let lines = collect_rendered_text(app.window_view(app.main_window), &app);
        let joined = lines.join("\n");
        assert!(
            !joined.contains("Import traffic"),
            "Proxy page {page} must not render Import traffic: {joined}"
        );
        assert!(
            !joined.contains("Open SQLite captures"),
            "Proxy page {page} must not render Open SQLite captures: {joined}"
        );
        assert!(
            !joined.contains("not recorded"),
            "Proxy page {page} must not render 'not recorded' summary: {joined}"
        );
    }

    app.go(Tab::Proxy, 0);
    let _ = app.update(M::Toggle(crate::Popup::Intercept(
        crate::traffic::intercept::Menu::More,
    )));
    let menu_lines = collect_rendered_text(app.window_view(app.main_window), &app);
    let menu_joined = menu_lines.join("\n");
    assert!(!menu_joined.contains("Import traffic"));
    assert!(!menu_joined.contains("Open SQLite captures"));
    assert!(!menu_joined.contains("not recorded"));
}
