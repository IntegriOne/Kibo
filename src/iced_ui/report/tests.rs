use super::*;
use crate::Tab;
use iced::futures::StreamExt;
use std::fs;
use tempfile::tempdir;

fn review() -> App {
    let mut app = App::default();
    app.go(Tab::Target, 2);
    app.project.import_issues(br#"<issues>
        <issue><name>Note</name><severity>Information</severity><host>https://example.invalid</host><path>/a</path></issue>
        <issue><name>Review</name><severity>High</severity><host>https://example.invalid</host><path>/b</path></issue>
        <issue><name>Review</name><severity>High</severity><host>https://example.invalid</host><path>/c</path></issue>
        <issue><name>Rejected</name><severity>False positive</severity></issue>
    </issues>"#).unwrap();
    app
}
fn send(app: &mut App, e: Event) {
    let _ = app.update(M::Report(e));
}

async fn finish_export(app: &mut App, task: Task<M>) {
    let mut stream = iced_runtime::task::into_stream(task).expect("report export task");
    let Some(iced_runtime::Action::Output(message @ M::Report(E::Done(_)))) = stream.next().await
    else {
        panic!("expected a report completion message");
    };
    let _ = app.update(message);
    assert!(stream.next().await.is_none());
}

#[test]
fn selection_tracks_visible_groups_and_each_saved_location() {
    let mut app = review();
    app.search = "review".into();
    assert_eq!(app.report_items(Selection::Visible).len(), 2);
    assert_eq!(app.report_items(Selection::All).len(), 4);
    assert_eq!(app.report_items(Selection::Group(2)).len(), 2);
    assert_eq!(app.report_items(Selection::One(2))[0].path, "/c");
    send(&mut app, E::Open(Selection::Visible));
    let w = app.report.as_ref().unwrap();
    assert_eq!(w.types.len(), 1);
    assert_eq!(w.types[0].count, 2);
    let _ = app.update(M::Select(Tab::Discover));
    assert_eq!(app.tab, Tab::Target);
    let _ = app.update(M::Dismiss);
    assert!(app.report.is_none() && app.popup.is_none());
    assert_eq!(app.search, "review");
    assert!(!app.dirty);
}

#[test]
fn site_report_suggests_a_safe_host_filename_without_changing_the_findings_scope() {
    let mut app = review();
    app.search = "review".into();
    let _ = app.update(open_site(
        "https://user:pass@docs.example.invalid:8443/path",
    ));
    let wizard = app.report.as_ref().unwrap();
    let path = wizard.path();
    let name = path.file_name().unwrap().to_str().unwrap();
    assert!(
        name.starts_with("kibo-report-docs.example.invalid-"),
        "{name}"
    );
    assert!(name.ends_with(".html"));
    assert_eq!(wizard.issues.len(), 2);
    let expected = path.with_extension("xml");
    send(&mut app, E::Html(false));
    assert_eq!(app.report.as_ref().unwrap().path(), expected);
    send(&mut app, E::Close);

    let _ = app.update(open_site("https://[2001:db8::1]:8443"));
    let wizard = app.report.as_ref().unwrap();
    let path = wizard.path();
    let name = path.file_name().unwrap().to_str().unwrap();
    assert!(name.starts_with("kibo-report-2001_db8__1-"), "{name}");
    assert!(!name.contains(':'));
}

#[test]
fn quick_xml_export_opens_the_wizard_with_only_visible_findings() {
    let mut app = review();
    app.search = "review".into();
    let _ = app.update(open_xml(Selection::Visible));
    let wizard = app.report.as_ref().unwrap();
    assert_eq!(wizard.extension(), "xml");
    assert_eq!(wizard.issues.len(), 2);
    assert_eq!(app.popup, Some(Popup::Report));
}

#[test]
fn back_preserves_detail_choices_and_format_updates_suggested_suffix() {
    let mut app = review();
    send(&mut app, E::Open(Selection::All));
    for event in [
        E::Next,
        E::Detail(Section::Background, false),
        E::Next,
        E::Limit(0, true),
        E::Bytes(0, "99".into()),
        E::Next,
    ] {
        send(&mut app, event);
    }
    assert_eq!(app.report.as_ref().unwrap().step, Step::Messages);
    assert!(!app.report.as_ref().unwrap().error.is_empty());
    for event in [E::Bytes(0, "600".into()), E::Next, E::All(false), E::Next] {
        send(&mut app, event);
    }
    let wizard = app.report.as_ref().unwrap();
    assert_eq!(wizard.step, Step::Types);
    assert!(!wizard.error.is_empty());
    assert_eq!(wizard.types[0].name, "Review");
    send(&mut app, E::Type(0, true));
    send(&mut app, E::Next);
    assert!(app.report.as_ref().unwrap().file.ends_with(".html"));
    for _ in 0..4 {
        send(&mut app, E::Back);
    }
    send(&mut app, E::Html(false));
    for _ in 0..4 {
        send(&mut app, E::Next);
    }
    let w = app.report.as_ref().unwrap();
    assert!(w.file.ends_with(".xml"));
    assert!(!w.plan.options.background);
    assert_eq!(w.plan.options.request_limit, 600);
    assert_eq!(w.issues.iter().filter(|i| w.plan.includes(i)).count(), 2);
}

#[test]
fn explicit_selection_of_false_positives_and_empty_results() {
    let mut app = review();
    send(&mut app, E::Open(Selection::One(3)));
    for _ in 0..4 {
        send(&mut app, E::Next);
    }
    assert_eq!(app.report.as_ref().unwrap().step, Step::Types);
    send(&mut app, E::FalsePositives(true));
    send(&mut app, E::Next);
    assert_eq!(app.report.as_ref().unwrap().step, Step::Structure);
    send(&mut app, E::Close);
    app.search = "No match".into();
    send(&mut app, E::Open(Selection::Visible));
    assert!(app.report.as_ref().unwrap().issues.is_empty());
    drop(app.view());
    send(&mut app, E::Next);
    assert!(app.popup.is_none());
}

#[tokio::test]
async fn returning_to_file_page_repopulates_a_blank_destination() {
    let temp = tempdir().unwrap();
    let path = temp.path().join("visible.html");
    let mut app = review();
    app.search = "review".into();
    send(&mut app, E::Open(Selection::Visible));
    for _ in 0..4 {
        send(&mut app, E::Next);
    }
    let suggested = app.report.as_ref().unwrap().file.clone();
    assert!(suggested.ends_with(".html"));

    send(&mut app, E::File("   ".into()));
    send(&mut app, E::Back);
    send(&mut app, E::Next);

    let wizard = app.report.as_ref().unwrap();
    assert_eq!(wizard.step, Step::Structure);
    assert_eq!(wizard.file, suggested);

    app.search.clear();
    send(&mut app, E::File(path.to_string_lossy().into_owned()));
    let task = app.update(M::Report(E::Next));
    finish_export(&mut app, task).await;
    let html = fs::read_to_string(path).unwrap();
    assert!(html.contains("/b") && html.contains("/c"));
    assert!(!html.contains("example.invalid/a"));
    assert!(matches!(
        app.report.as_ref().unwrap().progress,
        Progress::Done(Written { issues: 2, .. })
    ));
}

#[test]
fn save_picker_is_a_task_and_ignores_unexpected_or_cancelled_results() {
    let temp = tempdir().unwrap();
    let path = temp.path().join("chosen.html");
    let mut app = review();
    send(&mut app, E::Open(Selection::All));
    for _ in 0..4 {
        send(&mut app, E::Next);
    }
    let suggested = app.report.as_ref().unwrap().file.clone();
    send(&mut app, E::FileChosen(Some(path.clone())));
    assert_eq!(app.report.as_ref().unwrap().file, suggested);

    // Do not poll the native dialog in headless tests. Exercise its update boundary.
    let task = app.update(M::Report(E::Choose));
    assert!(iced_runtime::task::into_stream(task).is_some());
    send(&mut app, E::Close);
    assert_eq!(app.popup, Some(Popup::Report));
    send(&mut app, E::FileChosen(None));
    assert_eq!(app.report.as_ref().unwrap().file, suggested);

    #[cfg(windows)]
    {
        let _ = app.update(M::Report(E::Choose));
        send(
            &mut app,
            E::FileChosen(Some(PathBuf::from(r"\\server\share\report.html"))),
        );
        let wizard = app.report.as_ref().unwrap();
        assert!(!wizard.choosing);
        assert_eq!(wizard.file, suggested);
        assert!(wizard.error.contains("Choose a local file"));
    }

    let _ = app.update(M::Report(E::Choose));
    send(&mut app, E::FileChosen(Some(path.clone())));
    assert_eq!(app.report.as_ref().unwrap().path(), path);
    assert!(app.report.as_ref().unwrap().error.is_empty());
    assert!(fs::read_dir(temp.path()).unwrap().next().is_none());
}

#[tokio::test]
async fn export_collision_preserves_existing_file_and_allows_retry() {
    let temp = tempdir().unwrap();
    let existing = temp.path().join("existing.html");
    fs::write(&existing, b"previous report").unwrap();
    let mut app = review();
    send(&mut app, E::Open(Selection::All));
    for page in [
        Step::Format,
        Step::Details,
        Step::Messages,
        Step::Types,
        Step::Structure,
    ] {
        assert_eq!(app.report.as_ref().unwrap().step, page);
        for (w, h) in [(850., 560.), (1280., 800.), (1920., 1080.)] {
            app.width = w;
            app.height = h;
            drop(app.view());
        }
        if page != Step::Structure {
            send(&mut app, E::Next);
        }
    }
    send(&mut app, E::File(String::new()));
    send(&mut app, E::Next);
    assert_eq!(app.report.as_ref().unwrap().step, Step::Structure);
    send(&mut app, E::File(existing.to_string_lossy().into_owned()));
    let task = app.update(M::Report(E::Next));
    assert!(matches!(
        app.report.as_ref().unwrap().progress,
        Progress::Writing
    ));
    send(&mut app, E::Close);
    assert_eq!(app.popup, Some(Popup::Report));
    finish_export(&mut app, task).await;
    assert!(
        matches!(&app.report.as_ref().unwrap().progress, Progress::Failed(e)
        if e.contains("already exists"))
    );
    assert_eq!(fs::read(&existing).unwrap(), b"previous report");
    assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 1);
    drop(app.view());
    send(&mut app, E::Back);
    assert_eq!(app.report.as_ref().unwrap().step, Step::Structure);
    let path = temp.path().join("result");
    send(&mut app, E::File(path.to_string_lossy().into_owned()));
    send(&mut app, E::Title(" <Review & Notes> ".into()));
    send(&mut app, E::Organise(Organise::BySite));
    send(&mut app, E::Levels(0));
    send(&mut app, E::Table(false));
    send(&mut app, E::Chart(false));
    let task = app.update(M::Report(E::Next));
    finish_export(&mut app, task).await;
    let Progress::Done(result) = app.report.as_ref().unwrap().progress else {
        panic!("retry should complete");
    };
    let path = path.with_extension("html");
    assert_eq!(result.issues, 3);
    assert_eq!(result.bytes, path.metadata().unwrap().len());
    let html = fs::read_to_string(&path).unwrap();
    assert!(html.contains("<title>&lt;Review &amp; Notes&gt;</title>"));
    assert!(html.contains("1. https://example.invalid</h2>"));
    assert!(!html.contains("class=\"toc\""));
    assert!(!html.contains("<table class=\"m\"") && !html.contains("<table class=\"chart\""));
    assert!(html.contains("Review") && html.contains("Note"));
    assert!(!html.contains("Rejected"));
    drop(app.view());
    send(&mut app, E::Next);
    assert!(app.popup.is_none());
    assert!(!app.dirty);
}

#[tokio::test]
async fn xml_export_round_trips_only_the_selected_finding_and_message_bytes() {
    use base64::{Engine, prelude::BASE64_STANDARD};

    let temp = tempdir().unwrap();
    let path = temp.path().join("finding.XML");
    let mut app = review();
    let raw: Vec<u8> = (0..101).collect();
    app.project
        .import_issues(
            format!(
                r#"<issues><issue><name>Review</name><severity>High</severity>
                <host>https://example.invalid</host><path>/chosen</path>
                <issueBackground>omit background</issueBackground><requestresponse>
                <request base64="true">{}</request><response>omit response</response>
                </requestresponse></issue></issues>"#,
                BASE64_STANDARD.encode(&raw)
            )
            .as_bytes(),
        )
        .unwrap();

    for event in [
        E::Open(Selection::One(4)),
        E::Html(false),
        E::Next,
        E::Detail(Section::Background, false),
        E::Next,
        E::Mode(0, Messages::Full),
        E::Limit(0, true),
        E::Bytes(0, "100".into()),
        E::Mode(1, Messages::None),
        E::Next,
        E::Next,
        E::File(path.with_extension("html").to_string_lossy().into_owned()),
        E::Next,
    ] {
        send(&mut app, event);
    }
    let wizard = app.report.as_ref().unwrap();
    assert_eq!(wizard.step, Step::Structure);
    assert!(wizard.error.contains(".xml"));
    assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 0);

    send(&mut app, E::File(path.to_string_lossy().into_owned()));
    let task = app.update(M::Report(E::Next));
    finish_export(&mut app, task).await;
    let mut imported = kibo::Project::default();
    let data = fs::read(path).unwrap();
    imported.import_issues(&data).unwrap();
    let [issue] = imported.issues.as_slice() else {
        panic!("one issue must round-trip");
    };
    assert_eq!(issue.path, "/chosen");
    assert!(issue.background.is_empty());
    assert_eq!(issue.attachment(false), Some(&raw[..100]));
    assert_eq!(issue.attachment(true), None);
    assert!(
        matches!(app.report.as_ref().unwrap().progress, Progress::Done(info)
        if info.issues == 1 && info.bytes == data.len() as u64)
    );
    assert!(!app.dirty);
}

#[cfg(windows)]
#[test]
fn windows_export_rejects_network_device_and_stream_paths_before_starting() {
    let mut app = review();
    send(&mut app, E::Open(Selection::All));
    for _ in 0..4 {
        send(&mut app, E::Next);
    }
    for file in [
        r"\\reports.invalid\share\report.html",
        r"\\?\UNC\reports.invalid\share\report.html",
        r"\\.\pipe\report.html",
        r"report.txt:hidden.html",
    ] {
        send(&mut app, E::File(file.into()));
        let task = app.update(M::Report(E::Next));
        assert!(iced_runtime::task::into_stream(task).is_none(), "{file}");
        let wizard = app.report.as_ref().unwrap();
        assert_eq!(wizard.step, Step::Structure);
        assert!(wizard.error.contains("local file"));
    }
}

#[tokio::test]
async fn selected_xml_with_special_characters_preserves_title_and_frozen_snapshot() {
    let temp = tempdir().unwrap();
    let path = temp.path().join("merah-biru.xml");
    let mut app = review();
    app.project
        .import_issues(
            br#"<issues><issue><name>Merah &amp; Biru</name><severity>High</severity><host>https://example.invalid</host><path>/warna</path><evidence>A &lt;tag&gt; &amp; B</evidence></issue></issues>"#,
        )
        .unwrap();

    // Select only the newly added finding (#4).
    for event in [
        E::OpenXml(Selection::One(4)),
        E::Next,
        E::Next,
        E::Next,
        E::Next,
        E::File(path.to_string_lossy().into_owned()),
    ] {
        send(&mut app, event);
    }
    let task = app.update(M::Report(E::Next));
    // Mutating project findings after generation starts must not alter the frozen snapshot.
    app.project.issues.push(Issue {
        title: "Mutated later".into(),
        severity: "High".into(),
        ..Default::default()
    });
    app.project.issues[4].title = "Diubah setelah mulai".into();
    finish_export(&mut app, task).await;

    let raw = fs::read(&path).unwrap();
    let mut reader = quick_xml::Reader::from_reader(raw.as_slice());
    let mut depth = 0usize;
    let mut roots = 0usize;
    loop {
        match reader.read_event().unwrap() {
            quick_xml::events::Event::Start(_) => {
                if depth == 0 {
                    roots += 1;
                }
                depth += 1;
            }
            quick_xml::events::Event::End(_) => depth = depth.checked_sub(1).unwrap(),
            quick_xml::events::Event::Eof => break,
            _ => {}
        }
    }
    assert_eq!((roots, depth), (1, 0));

    let mut reopened = kibo::Project::default();
    reopened.import_issues(&raw).unwrap();
    assert_eq!(reopened.issues.len(), 1);
    assert_eq!(reopened.issues[0].title, "Merah & Biru");
    assert_eq!(reopened.issues[0].evidence, "A <tag> & B");
}
