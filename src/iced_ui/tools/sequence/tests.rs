use super::*;
use iced::futures::StreamExt;

async fn paste(app: &mut App, text: Option<String>) {
    use iced_runtime::{Action, clipboard};
    let task = app.update(send(A::Paste));
    let mut stream = iced_runtime::task::into_stream(task).unwrap();
    let Some(Action::Clipboard(clipboard::Action::Read { channel, .. })) = stream.next().await
    else {
        panic!("expected clipboard read");
    };
    channel.send(text).unwrap();
    let Some(Action::Output(message)) = stream.next().await else {
        panic!("expected clipboard completion");
    };
    let _ = app.update(message);
}

async fn complete(app: &mut App, task: Task<M>) {
    use iced_runtime::Action;
    let Some(mut stream) = iced_runtime::task::into_stream(task) else {
        return;
    };
    while let Some(action) = stream.next().await {
        match action {
            Action::Window(iced_runtime::window::Action::Open(id, _, ready)) => {
                ready.send(id).unwrap();
            }
            Action::Output(message) => {
                let _ = app.update(message);
            }
            _ => panic!("unexpected effect from sequencer worker"),
        }
    }
}

fn apply(app: &mut App, action: A) {
    let _ = app.update(send(action));
}
fn workspace() -> App {
    let mut app = App::default();
    app.go(Tab::Sequencer, 1);
    app
}

#[test]
fn custom_location_uses_java_configure_dialog_semantics() {
    let mut app = workspace();
    app.go(Tab::Sequencer, 0);
    apply(&mut app, A::ConfigureCustom);
    assert!(app.tools.sequence.live.configuring_custom);
    drop(app.sequencer());
    apply(&mut app, A::CustomStart("before".into()));
    apply(&mut app, A::CustomEnd("after".into()));
    apply(&mut app, A::CloseCustom(false));
    assert_eq!(app.tools.sequence.live.custom_summary, "");
    apply(&mut app, A::ConfigureCustom);
    apply(&mut app, A::CloseCustom(true));
    assert_eq!(
        app.tools.sequence.live.custom_summary,
        "after \"before\" until \"after\""
    );
}

#[test]
fn deviation_uses_the_runtime_signed_integer_range() {
    let mut app = workspace();
    for (input, expected) in [("70000", 70_000), ("-1", -1), ("", 5)] {
        apply(&mut app, A::Deviation(input.into()));
        assert_eq!(app.tools.sequence.sample.options.deviation, expected);
    }
}
#[tokio::test]
async fn no_clipboard_text_is_distinct_from_empty_sample_text() {
    let mut app = workspace();
    paste(&mut app, None).await;
    assert_eq!(app.tools.sequence.notice, "No clipboard text available.");
    paste(&mut app, Some("\n".into())).await;
    assert_eq!(app.tools.sequence.notice, "No non-empty lines found.");
}

#[tokio::test]
async fn clipboard_preserves_bare_cr_but_file_import_treats_it_as_a_separator() {
    let mut app = workspace();
    let sample = "a\rb\r\nc\n\nd\r";
    paste(&mut app, Some(sample.into())).await;
    let tokens = |app: &App| app.tools.sequence.sample.tokens().to_vec();
    assert_eq!(
        tokens(&app),
        [Arc::from("a\rb"), Arc::from("c"), Arc::from("d\r")]
    );
    assert_eq!(app.tools.sequence.sample.lengths(), Some((1, 3)));

    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), sample).unwrap();
    apply(&mut app, A::Clear);
    let task = app.import_samples(std::future::ready(Some(file.path().to_owned())));
    complete(&mut app, task).await;
    assert_eq!(
        tokens(&app),
        [
            Arc::from("a"),
            Arc::from("b"),
            Arc::from("c"),
            Arc::from("d")
        ]
    );
    assert_eq!(app.tools.sequence.sample.lengths(), Some((1, 1)));
}

#[tokio::test]
async fn editing_the_sample_preserves_bare_crs_from_clipboard_tokens() {
    use text_editor::{Action, Edit};
    let mut app = workspace();
    paste(&mut app, Some("a\rb\nc\r".into())).await;

    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), "d\n").unwrap();
    let task = app.import_samples(std::future::ready(Some(file.path().to_owned())));
    complete(&mut app, task).await;
    let _ = app.update(M::Edit(1, Action::Edit(Edit::Insert('x'))));

    assert_eq!(
        app.tools.sequence.sample.tokens(),
        [Arc::from("xa\rb"), Arc::from("c\r"), Arc::from("d")]
    );
}

#[tokio::test]
async fn async_import_preserves_duplicates_and_utf16_lengths() {
    let mut app = workspace();
    paste(&mut app, Some("a\r\na\n\n".into())).await;
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), "\u{feff}🚲x\n \n").unwrap();
    let task = app.import_samples(std::future::ready(Some(file.path().to_owned())));
    assert_eq!(app.tools.sequence.sample.tokens().len(), 2);
    app.popup = Some(Popup::Report);
    complete(&mut app, task).await;
    app.popup = None;
    assert_eq!(app.tools.sequence.sample.tokens().len(), 4);
    assert_eq!(app.tools.sequence.sample.lengths(), Some((1, 4)));
    std::fs::write(file.path(), [0xff]).unwrap();
    let task = app.import_samples(std::future::ready(Some(file.path().to_owned())));
    complete(&mut app, task).await;
    assert!(!app.tools.sequence.notice.is_empty());
    assert_eq!(app.tools.sequence.sample.tokens().len(), 4);
    apply(&mut app, A::Analyze);
    assert!(app.tools.sequence.notice.contains("100"));
    assert!(app.tools.sequence.windows.is_empty());
}
#[tokio::test]
async fn worker_uses_settings_snapshot_and_publishes_read_only_result_tabs() {
    let mut app = workspace();
    let sample = format!("{}{}QUJDREU=\n", "QUI=\n".repeat(50), "Qg==\n".repeat(50));
    paste(&mut app, Some(sample)).await;
    apply(&mut app, A::Decode(true));
    apply(&mut app, A::Deviation("1".into()));
    apply(&mut app, A::Pad("41".into()));
    apply(&mut app, A::PadStart(false));
    apply(&mut app, A::Enable(1, false));
    apply(&mut app, A::Enable(8, false));
    let task = app.update(send(A::Analyze));
    let id = app.project_windows().next().unwrap();
    assert!(matches!(
        app.tools.sequence.windows[&id].status,
        AnalysisStatus::Running
    ));
    apply(&mut app, A::Defaults);
    apply(&mut app, A::Clear);
    app.popup = Some(Popup::Report);
    complete(&mut app, task).await;
    app.popup = None;
    let defaults = &app.tools.sequence.sample.options;
    assert!(defaults.enabled.into_iter().all(|on| on));
    assert!(!defaults.decode);
    assert_eq!(defaults.pad, "0");
    assert!(defaults.pad_start);
    assert_eq!(defaults.deviation, 5);
    let AnalysisStatus::Ready(report) = &app.tools.sequence.windows[&id].status else {
        panic!("expected a finished report");
    };
    let report = Arc::clone(report);
    assert!(report.summary.contains("tokens analysed : 100"));
    assert!(report.summary.contains("longest token   : 2"));
    assert!(
        report
            .summary
            .contains("estimated bits of entropy : 2.0000")
    );
    assert!(!report.characters.contains("Character transition analysis"));
    assert!(!report.bits.contains("Compression"));
    for (i, expected) in [&report.summary, &report.characters, &report.bits]
        .into_iter()
        .enumerate()
    {
        apply(&mut app, A::Tab(id, i));
        apply(
            &mut app,
            A::Select(
                id,
                text_editor::Action::Edit(text_editor::Edit::Insert('X')),
            ),
        );
        drop(app.window_view(id));
        assert_eq!(
            app.tools.sequence.windows[&id].content[i].text().trim_end(),
            expected.trim_end()
        );
        let task = app.update(send(A::Copy(id)));
        let mut stream = iced_runtime::task::into_stream(task).unwrap();
        let Some(iced_runtime::Action::Clipboard(iced_runtime::clipboard::Action::Write {
            contents,
            ..
        })) = stream.next().await
        else {
            panic!("expected clipboard write");
        };
        assert_eq!(contents, *expected);
    }
    apply(&mut app, A::Select(id, text_editor::Action::SelectAll));
    let selection = |app: &App| {
        let win = &app.tools.sequence.windows[&id];
        win.content[win.tab].selection()
    };
    let bit_selection = selection(&app);
    assert!(bit_selection.is_some());
    apply(&mut app, A::Tab(id, 0));
    assert!(selection(&app).is_none());
    apply(&mut app, A::Tab(id, 2));
    assert_eq!(selection(&app), bit_selection);
}
#[tokio::test]
async fn runtime_error_is_shown_and_does_not_block_a_new_analysis() {
    let mut app = workspace();
    // A single outlier can exceed the padding limit without a large input file.
    let sample = format!("{}{}", "x\n".repeat(99), "y".repeat(680_000));
    paste(&mut app, Some(sample)).await;
    apply(&mut app, A::Ignore(false));
    let task = app.update(send(A::Analyze));
    let id = app.project_windows().next().unwrap();
    complete(&mut app, task).await;
    let AnalysisStatus::Failed(error) = &app.tools.sequence.windows[&id].status else {
        panic!("expected runtime padding error");
    };
    assert!(error.contains("Padding would exceed"));
    drop(app.window_view(id));
    assert!(iced_runtime::task::into_stream(app.update(send(A::Copy(id)))).is_none());

    apply(&mut app, A::Ignore(true));
    let task = app.update(send(A::Analyze));
    complete(&mut app, task).await;
    assert_eq!(app.tools.sequence.windows.len(), 2);
    assert!(
        app.tools
            .sequence
            .windows
            .values()
            .any(|win| matches!(win.status, AnalysisStatus::Ready(_)))
    );
}

#[tokio::test]
async fn cancelled_analysis_cannot_publish_a_ready_result() {
    let mut app = workspace();
    paste(&mut app, Some("sample\n".repeat(100))).await;
    let task = app.update(send(A::Analyze));
    let id = app.project_windows().next().unwrap();
    apply(&mut app, A::Cancel(id));
    assert!(app.tools.sequence.windows[&id].stop.load(Ordering::Relaxed));
    complete(&mut app, task).await;
    assert!(matches!(
        app.tools.sequence.windows[&id].status,
        AnalysisStatus::Cancelled
    ));
    assert!(iced_runtime::task::into_stream(app.update(send(A::Copy(id)))).is_none());
}

#[tokio::test]
async fn cancel_from_result_window_works_while_main_window_has_a_dialog() {
    use iced_runtime::{Action, window};

    let mut app = workspace();
    paste(&mut app, Some("sample\n".repeat(100))).await;
    let task = app.update(send(A::Analyze));
    let mut stream = iced_runtime::task::into_stream(task).unwrap();
    let Some(Action::Window(window::Action::Open(id, _, ready))) = stream.next().await else {
        panic!("expected analysis window to open");
    };
    ready.send(id).unwrap();
    let Some(Action::Output(M::Ignore)) = stream.next().await else {
        panic!("expected open acknowledgement");
    };
    app.choose_project(None);
    for expected in [
        AnalysisPhase::Preparing,
        AnalysisPhase::Characters,
        AnalysisPhase::Bits,
    ] {
        let Some(Action::Output(message @ M::Sequence(A::Finished(Completion::Phase(_, _, _))))) =
            stream.next().await
        else {
            panic!("expected a progress update from the running worker");
        };
        let _ = app.update(message);
        assert_eq!(app.tools.sequence.windows[&id].phase, expected);
        assert_eq!(app.popup, Some(crate::Popup::ChooseProject));
    }
    let Some(Action::Output(message @ M::Sequence(A::Finished(Completion::Analysis(_, _, Ok(_)))))) =
        stream.next().await
    else {
        panic!("expected successful worker output");
    };

    apply(&mut app, A::Cancel(id));
    assert!(matches!(
        app.tools.sequence.windows[&id].status,
        AnalysisStatus::Cancelling
    ));
    let _ = app.update(message);
    assert!(matches!(
        app.tools.sequence.windows[&id].status,
        AnalysisStatus::Cancelled
    ));
    assert_eq!(app.popup, Some(crate::Popup::ChooseProject));
}

#[tokio::test]
async fn pending_file_import_does_not_repopulate_a_cleared_sample() {
    let mut app = workspace();
    paste(&mut app, Some("first".into())).await;
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), "late").unwrap();
    let task = app.import_samples(std::future::ready(Some(file.path().to_owned())));
    assert_eq!(app.tools.sequence.sample.tokens()[0].as_ref(), "first");
    apply(&mut app, A::Clear);
    complete(&mut app, task).await;
    assert!(app.tools.sequence.sample.tokens().is_empty());
    assert!(app.tools.sequence.notice.is_empty());
}

#[tokio::test]
async fn closing_cancels_analysis_and_late_results_are_ignored() {
    let mut app = workspace();
    paste(&mut app, Some("sample\n".repeat(100))).await;
    let task = app.update(send(A::Analyze));
    let id = app.project_windows().next().unwrap();
    let stop = app.tools.sequence.windows[&id].stop.clone();
    assert!(!stop.load(Ordering::Relaxed));
    let _ = app.update(M::Close(id));
    assert!(stop.load(Ordering::Relaxed));
    complete(&mut app, task).await;
    assert!(app.project_windows().next().is_none());
}
#[tokio::test]
async fn preview_cannot_overwrite_full_import() {
    let mut app = workspace();
    paste(&mut app, Some("x\n".repeat(10_001))).await;
    assert!(app.tools.sequence.preview);
    let _ = app.update(M::Edit(
        1,
        text_editor::Action::Edit(text_editor::Edit::Insert('y')),
    ));
    assert_eq!(app.tools.sequence.sample.tokens().len(), 10_001);
    assert_eq!(app.editors[1].line_count(), 10_000);
    apply(&mut app, A::Clear);
    assert!(!app.tools.sequence.preview);
    assert_eq!(app.tools.sequence.sample.lengths(), None);
}

#[tokio::test]
async fn preview_byte_budget_includes_line_separators() {
    let mut app = workspace();
    let large = "x".repeat(1024 * 1024 - 1);
    paste(&mut app, Some(format!("{large}\ny"))).await;
    assert_eq!(app.tools.sequence.sample.tokens()[1].as_ref(), "y");
    assert!(app.tools.sequence.preview);
    assert_eq!(app.editors[1].text(), large);
}

#[tokio::test]
async fn send_to_sequencer_and_live_capture_preserve_manual_samples_separately() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    listener.set_nonblocking(true).expect("set nonblocking");
    let port = listener.local_addr().unwrap().port();
    let seq = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let seq_srv = Arc::clone(&seq);
    let stop_srv = Arc::clone(&stop);

    let srv = std::thread::spawn(move || {
        while !stop_srv.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                    let mut buf = [0u8; 2048];
                    let _ = stream.read(&mut buf);
                    let n = seq_srv.fetch_add(1, Ordering::AcqRel);
                    let body = format!("<input type=hidden name=csrf value=\"f{n}\">");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nSet-Cookie: sid=live{n:04}; HttpOnly\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let mut app = workspace();
    paste(&mut app, Some("m1\nm2\nm3".into())).await;
    assert_eq!(app.tools.sequence.sample.tokens().len(), 3);

    // Send a Proxy/History exchange to Sequencer; UI switches to Live capture (page 0).
    let har = format!(
        r#"{{"log":{{"entries":[{{"request":{{"method":"GET","url":"http://127.0.0.1:{port}/login","headers":[{{"name":"Host","value":"127.0.0.1:{port}"}}]}},"response":{{"status":200,"headers":[{{"name":"Set-Cookie","value":"sid=seed0; Path=/"}}],"content":{{"text":"<input name=csrf value=\"c0\">"}}}}}}]}}}}"#
    );
    app.project = kibo::Project::from_har(har.as_bytes()).unwrap();
    let _ = app.update(M::Traffic(crate::traffic::Event::ToSequencer(0)));
    assert_eq!(app.tab, Tab::Sequencer);
    assert_eq!(app.page(), 0);
    assert_eq!(app.tools.sequence.live.requests.len(), 1);
    assert_eq!(app.tools.sequence.live.requests[0].cookies, ["sid=seed0"]);
    assert_eq!(app.tools.sequence.live.requests[0].form_fields, ["csrf=c0"]);
    assert_eq!(app.tools.sequence.live.location_kind, LocationKind::Custom);

    apply(&mut app, A::LiveThreads("2".into()));
    apply(&mut app, A::LocationKind(LocationKind::Cookie));
    apply(&mut app, A::LiveMaxSamples("20".into()));
    let start = app.update(send(A::StartLive));
    complete(&mut app, start).await;
    let analysis_id = app
        .tools
        .sequence
        .live
        .analysis_window
        .expect("live result window");
    assert!(
        app.tools.sequence.windows[&analysis_id]
            .title
            .contains("live capture #1")
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while app.tools.sequence.live.handle.is_some() && std::time::Instant::now() < deadline {
        let tick = app.update(send(A::LiveTick));
        complete(&mut app, tick).await;
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    stop.store(true, Ordering::Release);
    let _ = srv.join();

    assert_eq!(app.tools.sequence.live.tokens.len(), 20);
    let AnalysisStatus::Ready(live_report) = &app.tools.sequence.windows[&analysis_id].status
    else {
        panic!("expected automatic live report");
    };
    assert!(live_report.summary.starts_with("live capture analysis\n"));
    assert!(live_report.summary.contains("tokens analysed : 20"));
    // Switching back to Manual load keeps the original 3 manual tokens untouched.
    app.go(Tab::Sequencer, 1);
    assert_eq!(app.tools.sequence.sample.tokens().len(), 3);
    let manual_tokens: Vec<_> = app
        .tools
        .sequence
        .sample
        .tokens()
        .iter()
        .map(AsRef::as_ref)
        .collect();
    assert_eq!(manual_tokens, ["m1", "m2", "m3"]);

    // Render views for Live capture, Manual load, and Sequencer settings cleanly.
    app.go(Tab::Sequencer, 0);
    drop(app.window_view(app.main_window));
    app.go(Tab::Sequencer, 1);
    drop(app.window_view(app.main_window));
    drop(app.sequence_settings());
}

#[tokio::test]
async fn redo_analysis_preserves_raw_samples_and_isolates_windows() {
    let mut app = workspace();
    let mut sample = "aaaaaaaa\n".repeat(100);
    sample.push_str("bb\n");
    sample.push_str(&"c".repeat(20));
    sample.push('\n');
    paste(&mut app, Some(sample)).await;
    assert_eq!(app.tools.sequence.sample.tokens().len(), 102);

    apply(&mut app, A::Ignore(true));
    apply(&mut app, A::Deviation("2".into()));
    let task1 = app.update(send(A::Analyze));
    let id1 = app.project_windows().next().unwrap();
    complete(&mut app, task1).await;
    let AnalysisStatus::Ready(r1) = &app.tools.sequence.windows[&id1].status else {
        panic!("expected initial report");
    };
    assert!(r1.summary.contains("tokens analysed : 100"));

    // Open a second independent analysis window with different options (ignore_outliers=false).
    apply(&mut app, A::Ignore(false));
    let task2 = app.update(send(A::Analyze));
    let id2 = app
        .project_windows()
        .find(|&id| id != id1)
        .expect("second window");
    complete(&mut app, task2).await;

    // Toggle ignore_outliers back off for window 1's Redo analysis without touching window 2.
    let task_redo = app.update(send(A::Redo(id1)));
    assert_eq!(app.tools.sequence.windows[&id1].revision, 2);
    complete(&mut app, task_redo).await;

    let AnalysisStatus::Ready(r1_redo) = &app.tools.sequence.windows[&id1].status else {
        panic!("expected redo report");
    };
    assert!(r1_redo.summary.contains("tokens analysed : 102"));
    assert!(matches!(
        app.tools.sequence.windows[&id2].status,
        AnalysisStatus::Ready(_)
    ));
}

#[tokio::test]
async fn sequencer_results_window_supports_export_min_sample_and_200_token_consistency() {
    let mut app = workspace();
    paste(&mut app, Some("single_token".into())).await;
    apply(&mut app, A::Analyze);
    assert!(app.tools.sequence.notice.contains("100"));
    assert!(app.tools.sequence.windows.is_empty());

    let mut prng = 0x517c_c1b7_2722_0a95_u64;
    let mut lines = Vec::with_capacity(200);
    for _ in 0..200 {
        let mut tok = String::with_capacity(12);
        for _ in 0..12 {
            prng ^= prng << 13;
            prng ^= prng >> 7;
            prng ^= prng << 17;
            tok.push(char::from(b'A' + ((prng % 26) as u8)));
        }
        lines.push(tok);
    }
    apply(&mut app, A::Clear);
    paste(&mut app, Some(lines.join("\n"))).await;
    let task = app.update(send(A::Analyze));
    let id = app.project_windows().next().unwrap();
    complete(&mut app, task).await;

    for tab in [0, 1, 2] {
        apply(&mut app, A::Tab(id, tab));
        let text = app.tools.sequence.windows[&id].content[tab].text();
        assert!(!text.is_empty());
        assert!(!text.contains("NaN"));
        assert!(!text.contains("Infinity"));
    }

    let _ = app.update(send(A::CopyTokens(id)));

    let dir = std::env::temp_dir().join(format!(
        "kibo_seq_export_{}_{}",
        std::process::id(),
        app.tools.sequence.windows[&id].revision
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let tokens_path = dir.join("tokens.txt");
    let report_path = dir.join("report.txt");

    let joined = app.tools.sequence.windows[&id]
        .raw
        .iter()
        .map(|s| s.as_ref())
        .collect::<Vec<_>>()
        .join("\n");
    let save_task = app.export_analysis_text_with(id, joined, {
        let p = tokens_path.clone();
        async move { Some(p) }
    });
    complete(&mut app, save_task).await;
    assert_eq!(
        std::fs::read_to_string(&tokens_path)
            .expect("read saved tokens")
            .lines()
            .count(),
        200
    );

    let report_body = match &app.tools.sequence.windows[&id].status {
        AnalysisStatus::Ready(rep) => {
            App::format_full_report(&app.tools.sequence.windows[&id].title, rep)
        }
        _ => panic!("expected ready analysis"),
    };
    let export_task = app.export_analysis_text_with(id, report_body, {
        let p = report_path.clone();
        async move { Some(p) }
    });
    complete(&mut app, export_task).await;
    let exported = std::fs::read_to_string(&report_path).expect("read exported report");
    assert!(exported.contains("=== Summary ==="));
    assert!(exported.contains("=== Character-level analysis ==="));
    assert!(exported.contains("=== Bit-level analysis ==="));
    assert!(
        app.tools.sequence.windows[&id]
            .export_notice
            .as_deref()
            .is_some_and(|msg| msg.contains("Saved to"))
    );
    drop(app.tools.sequence.windows[&id].view(id));

    let _ = std::fs::remove_dir_all(&dir);
}
