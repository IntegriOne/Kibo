use super::*;

fn open(app: &mut App) {
    let _ = app.update(M::Toggle(Popup::Filter));
}
fn change(app: &mut App, action: A) {
    let _ = app.update(send(action));
}

fn sample() -> App {
    let mut app = super::super::tests::sample();
    app.go(Tab::Proxy, 1);
    app.project.entries[0].response =
        "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\n\r\n{\"Title\":\"hello\"}"
            .into();
    app.project.entries[1].response =
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nHello".into();
    app.project.entries[2].status = 0;
    app.project.entries[2].response.clear();
    app
}

#[test]
fn filter_apply_revert_and_cancel_keep_the_correct_snapshot() {
    let mut app = sample();
    let all = app.filtered();
    open(&mut app);
    change(&mut app, A::Set(T::Status(Status::ClientError), false));
    change(&mut app, A::Set(T::Status(Status::NoResponse), false));
    change(&mut app, A::Set(T::Mime(Mime::Unknown), false));
    assert_eq!(app.filtered(), all);
    change(&mut app, A::Apply(false));
    assert_eq!(app.filtered(), [1, 0]);
    change(&mut app, A::Revert);
    assert_eq!(app.filtered(), [1, 0]);
    let _ = app.update(M::Dismiss);
    assert_eq!(app.filtered(), [1, 0]);
    open(&mut app);
    change(&mut app, A::All(true));
    change(&mut app, A::Apply(false));
    assert_eq!(app.filtered(), all);
    change(&mut app, A::Revert);
    change(&mut app, A::Apply(true));
    assert!(app.popup.is_none());
    assert_eq!(app.filtered(), [1, 0]);
    assert!(app.dirty);
    assert_eq!(app.project.proxy_history, app.traffic.proxy_history);
}

#[test]
fn filter_term_matches_http_text_and_handles_invalid_regex_without_losing_the_last_result() {
    let mut app = sample();
    open(&mut app);
    change(&mut app, A::Term("hello".into()));
    change(&mut app, A::Apply(false));
    assert_eq!(app.filtered(), [1, 0]);
    change(&mut app, A::Set(T::Case, true));
    change(&mut app, A::Apply(false));
    assert_eq!(app.filtered(), [0]);
    change(&mut app, A::Set(T::Regex, true));
    change(&mut app, A::Term("[".into()));
    change(&mut app, A::Apply(true));
    assert_eq!(app.popup, Some(Popup::Filter));
    assert!(!app.traffic.filter_dialog.error.is_empty());
    assert_eq!(app.filtered(), [0]);
    change(&mut app, A::Term("^POST\\s".into()));
    change(&mut app, A::Apply(true));
    assert_eq!(app.filtered(), [3]);
    open(&mut app);
    change(&mut app, A::Set(T::Negative, true));
    change(&mut app, A::Apply(true));
    assert_eq!(app.filtered(), [5, 4, 2, 1, 0]);
    assert!(app.dirty);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("proxy.osrust");
    app.project.save(&path).unwrap();
    app.replace(kibo::Project::load(&path).unwrap(), "Restored".into());
    app.go(Tab::Proxy, 1);
    assert_eq!(app.filtered(), [5, 4, 2, 1, 0]);
    assert!(!app.dirty);
    assert_eq!(app.project.proxy_history, app.traffic.proxy_history);
}

#[test]
fn filter_compact_choices_combine_with_multiple_categories_and_hide_all_keeps_unanswered() {
    let mut app = sample();
    let _ = app.update(M::Traffic(E::Mime(4)));
    assert_eq!(app.filtered(), [0]);
    open(&mut app);
    change(&mut app, A::Set(T::Mime(Mime::Html), true));
    change(&mut app, A::Set(T::Status(Status::NoResponse), false));
    change(&mut app, A::Apply(false));
    assert_eq!(app.filtered(), [1, 0]);
    change(&mut app, A::All(true));
    change(&mut app, A::All(false));
    change(&mut app, A::Apply(false));
    assert_eq!(app.filtered(), [2]);
    change(&mut app, A::All(true));
    change(&mut app, A::Set(T::Parameterised, true));
    change(&mut app, A::Apply(true));
    assert_eq!(app.filtered(), [5, 4, 3, 2, 0]);
    app.go(Tab::Target, 0);
    assert_eq!(app.filtered(), [5, 4, 3, 2, 1]);
}

#[test]
fn filter_extensions_are_independent_of_the_quick_search() {
    let mut app = sample();
    app.project.entries[0].url.set_path("/report.JSon");
    app.search = "docs.invalid".into();
    open(&mut app);
    change(&mut app, A::Extensions(true, "html, .json".into()));
    change(&mut app, A::Apply(false));
    assert_eq!(app.filtered(), [0]);
    change(&mut app, A::Extensions(false, "json".into()));
    change(&mut app, A::Apply(false));
    assert!(app.filtered().is_empty());
    change(&mut app, A::Set(T::Exclude, false));
    change(&mut app, A::Apply(true));
    assert_eq!(app.filtered(), [0]);
    assert_eq!(app.search, "docs.invalid");
}
#[test]
fn filter_switch_bypasses_url_search_and_keeps_applied_choices() {
    let mut app = sample();
    let _ = app.update(M::Search("hello".into()));
    assert!(app.filtered().is_empty());
    let _ = app.update(M::Search("DOCS.INVALID".into()));
    open(&mut app);
    change(&mut app, A::Term("hello".into()));
    change(&mut app, A::Apply(true));
    assert_eq!(app.filtered(), [1, 0]);
    let _ = app.update(M::Traffic(E::ProxyFilter(false)));
    assert_eq!(app.filtered().len(), 6);
    let _ = app.update(M::Traffic(E::ProxyFilter(true)));
    assert_eq!(app.filtered(), [1, 0]);
    let _ = app.update(M::Traffic(E::ProxyFilter(false)));
    let _ = app.update(M::Search("q=1".into()));
    assert_eq!(app.filtered(), [0]);
    assert!(app.dirty);
    assert_eq!(app.project.proxy_history, app.traffic.proxy_history);
}
#[test]
fn filter_defaults_hide_static_content_only_in_proxy() {
    let mut app = sample();
    app.project.entries[0].url.set_path("/index.js");
    app.project.entries[1].response = "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n\r\n".into();
    assert_eq!(app.filtered(), [5, 4, 3, 2]);
    app.go(Tab::Logger, 0);
    assert_eq!(app.filtered().len(), 6);
    app.go(Tab::Proxy, 1);
    open(&mut app);
    change(&mut app, A::All(true));
    change(&mut app, A::Apply(true));
    assert_eq!(app.filtered().len(), 6);
}

#[test]
fn proxy_script_preserves_search_revert_and_project_state() {
    let mut app = sample();
    open(&mut app);
    change(&mut app, A::Mode(true));
    let _ = app.history_filter_dialog();
    for &(_, source) in EXAMPLES {
        assert!(
            FilterScript::new(source.into()).error().is_none(),
            "{source}"
        );
    }
    change(&mut app, A::Example(EXAMPLES[2].1));
    change(&mut app, A::Apply(false));
    assert_eq!(app.filtered(), [4]);
    change(&mut app, A::Example("return unknown();"));
    change(&mut app, A::Apply(true));
    assert_eq!(app.popup, Some(Popup::Filter));
    assert!(app.traffic.filter_dialog.error.contains("Line 1"));
    assert_eq!(app.filtered(), [4]);
    change(&mut app, A::Revert);
    assert!(!app.traffic.filter_dialog.draft.script_mode);
    let _ = app.update(M::Dismiss);
    let _ = app.update(M::Search("q=2".into()));
    assert!(app.filtered().is_empty());
    let _ = app.update(M::Traffic(E::ProxyFilter(false)));
    assert_eq!(app.filtered().len(), 6);
    let _ = app.update(M::Traffic(E::ProxyFilter(true)));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("history.osrust");
    app.project.save(&path).unwrap();
    app.replace(kibo::Project::load(&path).unwrap(), "Restored".into());
    app.go(Tab::Proxy, 1);
    assert_eq!(app.filtered(), [4]);
    open(&mut app);
    change(&mut app, A::All(true));
    change(&mut app, A::Apply(false));
    assert_eq!(app.filtered().len(), 6);
    change(&mut app, A::Revert);
    change(&mut app, A::Apply(true));
    assert_eq!(app.filtered(), [4]);
    let _ = app.update(M::Traffic(E::Clear));
    assert_eq!(app.filtered().len(), 6);
}

#[test]
fn convert_proxy_settings_keeps_the_same_matches() {
    let mut app = sample();
    open(&mut app);
    for toggle in [
        T::Status(Status::NoResponse),
        T::Status(Status::ClientError),
        T::Status(Status::Informational),
        T::Mime(Mime::Unknown),
        T::Mime(Mime::Media),
    ] {
        change(&mut app, A::Set(toggle, false));
    }
    change(&mut app, A::Term(r#"title.*"hello""#.into()));
    change(&mut app, A::Set(T::Regex, true));
    change(&mut app, A::Set(T::Parameterised, true));
    change(&mut app, A::Apply(false));
    assert_eq!(app.filtered(), [0]);
    change(&mut app, A::Convert);
    change(&mut app, A::Apply(true));
    assert!(app.popup.is_none(), "{}", app.traffic.filter_dialog.error);
    assert!(app.project.proxy_history.script_mode);
    assert_eq!(app.filtered(), [0]);
    open(&mut app);
    change(&mut app, A::Mode(false));
    change(&mut app, A::Term("hello".into()));
    change(&mut app, A::Set(T::Negative, true));
    change(&mut app, A::Set(T::Regex, false));
    change(&mut app, A::Convert);
    change(&mut app, A::Apply(true));
    assert!(app.popup.is_none(), "{}", app.traffic.filter_dialog.error);
    assert!(app.filtered().is_empty());
}

#[test]
fn status_404_example_hides_200_and_clears_without_losing_ram_history() {
    let mut app = App {
        project: Project::from_har(
            br#"{"log":{"entries":[
                {"request":{"method":"GET","url":"https://docs.invalid/one"},"response":{"status":200}},
                {"request":{"method":"GET","url":"https://docs.invalid/missing"},"response":{"status":404}},
                {"request":{"method":"GET","url":"https://docs.invalid/two"},"response":{"status":200}}
            ]}}"#,
        )
        .unwrap(),
        ..App::default()
    };
    app.go(Tab::Proxy, 1);
    assert_eq!(app.filtered(), [2, 1, 0]);

    // Filter to 4xx (status 404, STATUS[5] == ClientError): 1 row shown, stored project entries untouched in RAM.
    let _ = app.update(M::Traffic(E::Status(5)));
    assert_eq!(app.filtered(), [1]);
    assert_eq!(app.project.entries.len(), 3);

    // Invalid regex in dialog is reported and leaves active filter & results untouched.
    open(&mut app);
    change(&mut app, A::Set(T::Regex, true));
    change(&mut app, A::Term("[unclosed".into()));
    change(&mut app, A::Apply(true));
    assert_eq!(app.popup, Some(Popup::Filter));
    assert!(app.traffic.filter_dialog.error.contains("Invalid regex"));
    assert_eq!(app.filtered(), [1]);
    let _ = app.update(M::Dismiss);

    // Clear filter: all 3 rows return immediately without session reload.
    let _ = app.update(M::Traffic(E::Clear));
    assert_eq!(app.filtered(), [2, 1, 0]);
    assert_eq!(app.project.entries.len(), 3);
}
