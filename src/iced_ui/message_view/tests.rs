use super::document::MAX_HITS;
use super::*;

#[test]
fn repeater_keys_and_values_match_across_headers_parameters_and_tables() {
    let mut pane = Pane::default();
    pane.style = EditorStyle::Repeater;
    pane.prefs.highlight[pane.side] = true;
    let headers = "GET /?page=2 HTTP/1.1\r\nLanguage: English\r\n\r\n";
    pane.document.text = headers.into();
    let syntax = Syntax::new(headers, "", false);
    let mut offset = 0;
    for (i, line) in headers.lines().enumerate() {
        syntax.color_line(i, line, offset, &mut pane.document.colors);
        offset += line.len() + 2;
    }
    let at = |s: &str| {
        let start = headers.find(s).unwrap();
        start..start + s.len()
    };
    for (dark, key, value) in [
        (false, Color::from_rgb8(11, 53, 122), Color::BLACK),
        (
            true,
            Color::from_rgb8(105, 230, 156),
            Color::from_rgb8(255, 250, 240),
        ),
    ] {
        pane.prefs.dark = dark;
        for s in ["page", "Language"] {
            assert_eq!(pane.spans(at(s))[0].color, Some(key));
        }
        for s in ["2", "English"] {
            assert_eq!(pane.spans(at(s))[0].color, Some(value));
        }
        assert_eq!(
            pane.spans_with_ink(at("GET"), document::NAME)[0].color,
            Some(key)
        );
    }
    pane.selected_text = Some(at("Language"));
    assert_eq!(pane.spans(at("Language"))[0].color, Some(Color::WHITE));
    pane.selected_text = None;
    pane.prefs.highlight[pane.side] = false;
    assert_eq!(
        pane.spans(at("page"))[0].color,
        pane.spans(at("2"))[0].color
    );
}

#[test]
fn repeater_json_colours_distinguish_types_without_changing_standard_views() {
    let json = r#"{"name":"true","items":[-1.25e3,true,false,null]}"#;
    let mut tokens = Vec::new();
    Syntax::new("", json, true).color_line(0, json, 0, &mut tokens);
    let ink = |token: &str| {
        tokens
            .iter()
            .find(|(r, _)| &json[r.clone()] == token)
            .unwrap()
            .1
    };
    for dark in [false, true] {
        let palette = [r#""name""#, r#""true""#, "-1.25e3", "true", "null"]
            .map(|token| repeater_ink(ink(token), dark));
        for (i, color) in palette.iter().enumerate() {
            assert!(!palette[..i].contains(color));
        }
        assert_eq!(repeater_ink(ink("false"), dark), palette[3]);
        for token in ["true", "false", "null"] {
            assert_eq!(
                standard_ink(ink(token), dark),
                standard_ink(ink("-1.25e3"), dark)
            );
        }
    }
}

#[test]
fn repeater_typography_stays_local_to_the_tab() {
    let mut app = crate::App::default();
    let _ = app.update(M::Go(crate::Tab::Repeater, 0));
    for pane in &app.panes {
        assert!(pane.style == EditorStyle::Repeater);
        assert_eq!(pane.style.line_height(14.), 19.);
    }
    let _ = app.update(M::Go(crate::Tab::Dashboard, 0));
    for pane in &app.panes {
        assert!(pane.style == EditorStyle::Standard);
        assert_eq!(pane.style.line_height(14.), 17.);
    }
}

#[test]
fn parallel_highlighting_matches_serial_colours_and_utf8_offsets() {
    let header = "Title: Café\r\n\r\n";
    let body = format!(
        "[\n{}null\n]",
        "  {\"title\":\"雪 et café\",\"page\":42,\"visible\":true},\n".repeat(6800)
    );
    let syntax = Syntax::new(header, &body, false);
    let mut doc = Document::default();
    doc.text = format!("{header}{body}");
    doc.highlight(Some(syntax), || false);
    assert!(!doc.colors.is_empty());
    for workers in 2..=4 {
        let chunks = syntax.chunks(&doc.text, workers);
        assert_eq!(chunks.len(), workers);
        let spans = chunks.into_iter().flat_map(|(range, first_line)| {
            let start = range.start;
            syntax.highlight_lines(&doc.text[range], start, first_line, || false)
        });
        assert!(spans.eq(doc.colors.iter().cloned()));
    }
    assert!(syntax.chunks(&doc.text, 1).is_empty());
    assert!(syntax.chunks("[1,2]", 4).is_empty());
    assert!(syntax.chunks(&body.replace('\n', ""), 4).is_empty());
}

#[test]
fn cancelled_highlighting_stops_before_processing_the_rest_of_the_document() {
    let mut doc = Document::default();
    doc.text = format!("[\n{}  null\n]", "  \"Café\",\n".repeat(512));
    let syntax = Syntax::new("", &doc.text, true);
    let checks = std::cell::Cell::new(0);
    doc.highlight(Some(syntax), || {
        checks.set(checks.get() + 1);
        checks.get() > 1
    });
    assert!(!doc.colors.is_empty());
    assert!(doc.colors.len() < 512);
    assert!(
        doc.colors
            .iter()
            .all(|(r, _)| &doc.text[r.clone()] == "\"Café\"")
    );
}

#[test]
fn minified_json_can_be_cancelled_within_a_single_line() {
    let mut doc = Document::default();
    doc.text = format!("[{}null]", "true,".repeat(4096));
    let syntax = Syntax::new("", &doc.text, true);
    let started = std::cell::Cell::new(false);
    doc.highlight(Some(syntax), || started.replace(true));
    assert!(!doc.colors.is_empty());
    assert!(doc.colors.len() < 4096);
}

#[test]
fn background_layout_uses_latest_width_and_discards_closed_panes() {
    let width = Arc::new(AtomicUsize::new(80));
    let pane = Arc::downgrade(&width);
    let text = || {
        let mut doc = Document::default();
        doc.text = "123456789".into();
        doc
    };
    width.store(4, Ordering::Relaxed);
    let (columns, result) = Prepared::layout(text(), None, &pane).unwrap();
    assert_eq!(columns, 4);
    let doc = result.0.lock().unwrap().take().unwrap();
    assert_eq!(doc.lines.len(), 3);
    assert_eq!(doc.lines[2].range, 8..9);

    drop(width);
    assert!(Prepared::layout(text(), None, &pane).is_none());
}

#[test]
fn enabling_highlighting_rebuilds_an_uncoloured_background_preview() {
    use iced::futures::StreamExt;
    let runtime = iced::executor::Default::new().unwrap();
    let mut pane = Pane::default();
    let mut prefs = pane.prefs.clone();
    prefs.highlight[0] = false;
    pane.configure(0, &prefs, None);
    let raw = format!(
        "[\n{}null\n]",
        "  \"Sample title for display\",\n".repeat(8200)
    );
    let render = |pane: &mut Pane| {
        let (changed, task) = pane.sync_frame_copy_async(7, &raw, PayloadEncoding::Utf8, 500., 0);
        assert!(changed);
        let mut stream = iced_runtime::task::into_stream(task).unwrap();
        let Some(iced_runtime::Action::Output(M::DocumentReady(_, token, columns, result))) =
            runtime.block_on(stream.next())
        else {
            panic!("missing preview");
        };
        pane.prepared(token, columns, result).unwrap();
    };
    render(&mut pane);
    assert!(pane.document.colors.is_empty());
    let text = pane.document.text.clone();
    let mut enabled = prefs.clone();
    enabled.highlight[0] = true;
    pane.configure(0, &enabled, Some(&prefs));
    render(&mut pane);
    assert_eq!(pane.document.text, text);
    assert_eq!(pane.document.colors.len(), 8201);
}

#[test]
fn large_history_document_respects_latest_selection_and_width() {
    use iced::futures::StreamExt;
    let mut pane = Pane::default();
    let raw = format!("GET / HTTP/1.1\r\n\r\n{}", "abc".repeat(32 * 1024));
    let runtime = iced::executor::Default::new().unwrap();
    let render = |pane: &mut Pane, id| {
        let (_, task) = pane.sync_history(
            id,
            &raw,
            PayloadEncoding::Utf8,
            HttpSource::History,
            500.,
            0,
        );
        assert!(pane.pending.is_some());
        let mut stream = iced_runtime::task::into_stream(task).unwrap();
        let Some(iced_runtime::Action::Output(M::DocumentReady(_, token, columns, result))) =
            runtime.block_on(stream.next())
        else {
            panic!("missing document")
        };
        (token, columns, result)
    };
    let (old, cols, result) = render(&mut pane, 1);
    pane.sync_http(2, "new", PayloadEncoding::Utf8, HttpSource::History, 500.);
    pane.prepared(old, cols, result).unwrap();
    assert_eq!(pane.document.text, "new");
    let (token, cols, result) = render(&mut pane, 3);
    let _ = pane.sync_history(3, &raw, PayloadEncoding::Utf8, HttpSource::History, 240., 0);
    pane.prepared(token, cols, result).unwrap();
    assert!(pane.pending.is_none());
    assert!(pane.document.text.ends_with("abc"));
    assert!(pane.document.lines.len() > 1000);
}

#[test]
fn large_intercept_frame_and_clear_preview_cancel_stale_worker() {
    use iced::futures::StreamExt;
    let mut pane = Pane::detached();
    let large_ws = format!("{{\"payload\":\"{}\"}}", "x".repeat(64 * 1024));
    let (changed, task) = pane.sync_frame_copy_async(7, &large_ws, PayloadEncoding::Utf8, 500., 3);
    assert!(changed);
    assert!(pane.pending.is_some());

    let runtime = iced::executor::Default::new().unwrap();
    let mut stream = iced_runtime::task::into_stream(task).unwrap();
    let Some(iced_runtime::Action::Output(M::DocumentReady(target, token, columns, result))) =
        runtime.block_on(stream.next())
    else {
        panic!("missing offloaded frame document");
    };
    assert_eq!(target, 3);

    // Switching rows clears the pending preview token so late worker output is ignored.
    pane.clear_preview();
    assert!(pane.pending.is_none());
    pane.prepared(token, columns, result).unwrap();
    assert!(pane.document.text.is_empty());

    // Normal arrival applies the formatted payload onto the active preview pane.
    let (_, task) = pane.sync_frame_copy_async(8, &large_ws, PayloadEncoding::Utf8, 500., 3);
    let mut stream = iced_runtime::task::into_stream(task).unwrap();
    let Some(iced_runtime::Action::Output(M::DocumentReady(3, token, columns, result))) =
        runtime.block_on(stream.next())
    else {
        panic!("missing offloaded frame document");
    };
    pane.prepared(token, columns, result).unwrap();
    assert!(pane.pending.is_none());
    assert!(pane.document.text.contains("\"payload\""));
}

#[test]
fn proxy_intercept_copy_has_no_history_menu_or_stale_frame_selection() {
    let mut pane = Pane::default();
    assert!(pane.sync_socket((0, 0), "original", PayloadEncoding::Utf8, 500.));
    let _ = pane.handle(false, Action::Select(0..4));
    assert!(pane.sync_frame_copy(0, "copy", PayloadEncoding::Utf8, 500.));
    assert_eq!(pane.selection(), None);
    assert!(matches!(
        pane.source.frame_menu(),
        Some(Popup::Intercept(traffic::intercept::Menu::More))
    ));
    assert!(pane.sync_socket((0, 0), "original", PayloadEncoding::Utf8, 500.));
    assert!(matches!(
        pane.source.frame_menu(),
        Some(Popup::Editor(crate::edit_menu::Menu::Frame((0, 0))))
    ));
}

#[test]
fn search_handles_overlapping_unicode_and_cycles_both_ways() {
    let mut results = Matches::search("Ééé.", "éé", false, false);
    assert_eq!(results.ranges, [0..4, 2..6]);
    assert_eq!(results.step(false), Some(2));
    assert_eq!(results.step(true), Some(0));
    assert_eq!(results.step(true), Some(2));
    assert_eq!(
        Matches::search("Ééé.", "éé", true, false).ranges,
        vec![2..6]
    );
    assert_eq!(
        Matches::search("Ééé.", ".", false, false).ranges,
        vec![6..7]
    );
    assert!(Matches::search("a", "[", false, true).invalid);
    assert!(
        Matches::search("a😊b", "^|$", false, true)
            .ranges
            .is_empty()
    );
    assert_eq!(
        Matches::search("X75 x8", r"x\d+", false, true).ranges,
        [0..3, 4..6]
    );
    let hits = Matches::search(&"a".repeat(MAX_HITS + 1), "a", false, false);
    assert_eq!(hits.ranges.len(), MAX_HITS);
    assert!(hits.capped);
}

#[test]
fn render_uses_visible_text_only() {
    let raw = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<head><title>private</title></head><body><script>hidden</script><style>hidden</style><p>Welcome &amp; hello</p><div hidden>hidden</div><img src='https://example.invalid/'><p>世界</p></body>";
    let doc = Document::new(
        raw,
        &Options {
            mode: Mode::Render,
            ..Default::default()
        },
    );
    assert_eq!(doc.text, "Welcome & hello\n世界");
    let pretty = Document::new(raw, &Options::default());
    let tokens: Vec<_> = pretty
        .colors
        .iter()
        .map(|(r, _)| &pretty.text[r.clone()])
        .collect();
    assert!(
        tokens.contains(&"Content-Type")
            && tokens.contains(&"src")
            && tokens.contains(&"https://example.invalid/")
    );
}

#[test]
fn formats_preserve_byte_offsets_and_header_boundary() {
    let raw = "HTTP/1.1 200 OK\r\nX-Info: é\r\n\r\n{\"clé\":true,\"n\":42}\r\n";
    let mut opts = Options::default();
    let pretty = Document::new(raw, &opts);
    let tokens: Vec<_> = pretty
        .colors
        .iter()
        .map(|(r, _)| &pretty.text[r.clone()])
        .collect();
    assert_eq!(tokens, ["X-Info", "\"clé\"", "true", "\"n\"", "42"]);
    opts.mode = Mode::Raw;
    opts.body_only = true;
    opts.endings = true;
    assert_eq!(
        Document::new(raw, &opts).text,
        "{\"clé\":true,\"n\":42}␍␊\n"
    );
    opts.mode = Mode::Hex;
    let hex = Document::new(raw, &opts);
    assert!(hex.text.starts_with("00000000  7b 22 63 6c c3 a9"));
    assert!(hex.text.contains("\n00000010  "));
}

#[test]
fn navigation_brings_an_offscreen_match_into_view_and_resets_on_entry_change() {
    let mut pane = Pane::default();
    let text = "alpha\n".repeat(620) + "needle";
    assert!(pane.sync(Some(0), &text, 330.));
    let _ = pane.handle(true, Action::Find("needle".into()));
    let _ = pane.handle(true, Action::Next(true));
    assert_eq!(pane.first, 618);
    assert!(pane.rendered_rows().contains(&620));
    assert_eq!(pane.matches.active, Some(0));
    assert!(!pane.sync(Some(0), &text, 600.));
    assert!(pane.sync(Some(1), "beta", 330.));
    assert_eq!(pane.first, 0);
    assert!(pane.matches.ranges.is_empty());
    assert_eq!(pane.query, "needle");
    pane.sync(None, "", 330.);
    assert!(pane.document.text.is_empty());
}

#[test]
fn reflow_wraps_unicode_without_losing_text_and_bounds_large_previews() {
    let raw = "🦀".repeat(140_000);
    let mut doc = Document::new(&raw, &Options::default());
    assert!(doc.truncated);
    doc.reflow(80);
    assert_eq!(doc.lines[0].number, Some(1));
    assert_eq!(doc.lines[1].number, None);
    assert_eq!(
        doc.lines
            .iter()
            .map(|l| &doc.text[l.range.clone()])
            .collect::<String>(),
        doc.text
    );
    assert!(raw.starts_with(&doc.text));
}

#[test]
fn selections_survive_soft_wraps_but_do_not_leak_between_exchanges() {
    let mut pane = Pane::default();
    let raw = "one two three four five six seven eight nine ten";
    pane.options.mode = Mode::Raw;
    pane.sync(Some(1), raw, 140.);
    assert!(pane.document.lines.len() > 1);
    let _ = pane.handle(false, Action::Select(4..33));
    assert_eq!(pane.copied(raw), &raw[4..33]);
    pane.sync(Some(1), raw, 900.);
    assert_eq!(pane.copied(raw), &raw[4..33]);
    pane.sync(Some(2), "replacement", 900.);
    assert!(pane.selection().is_none());
    assert_eq!(pane.copied("replacement"), "replacement");
}

#[test]
fn pretty_keeps_json_tokens_and_maps_continuations_to_the_source() {
    let raw = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"z\":1.00,\"a\":\"日本\",\"z\":2e3}\r\n";
    let mut doc = Document::new(raw, &Options::default());
    assert_eq!(
        doc.text,
        "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\n  \"z\":1.00,\n  \"a\":\"日本\",\n  \"z\":2e3\n}\n"
    );
    doc.reflow(100);
    let numbers = doc.lines.iter().map(|line| line.number).collect::<Vec<_>>();
    assert_eq!(
        numbers,
        [
            Some(1),
            Some(2),
            Some(3),
            Some(4),
            None,
            None,
            None,
            None,
            Some(5)
        ]
    );
    assert_eq!(doc.highest_number, 5);
    doc.reflow(5);
    assert_eq!(
        doc.lines
            .iter()
            .filter_map(|line| line.number)
            .collect::<Vec<_>>(),
        [1, 2, 3, 4, 5]
    );
    let mut pane = Pane::default();
    pane.sync(Some(0), raw, 400.);
    assert_eq!(pane.copied(raw), raw);
    let _ = pane.handle(true, Action::Find("2e3".into()));
    let _ = pane.handle(true, Action::Next(true));
    assert_eq!(pane.selection(), Some("2e3"));
}

#[test]
fn pretty_formats_markup_and_handles_source_line_endings_and_blank_views() {
    let raw = "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\n\r\n<doc><item>雪</item></doc>";
    let mut doc = Document::new(
        raw,
        &Options {
            endings: true,
            ..Default::default()
        },
    );
    assert!(doc.text.contains("<doc>␊\n  <item>␊\n    雪"));
    doc.reflow(80);
    assert_eq!(
        doc.lines
            .iter()
            .filter_map(|l| l.number)
            .collect::<Vec<_>>(),
        [1, 2, 3, 4]
    );
    let mut pane = Pane::default();
    pane.sync(Some(1), "", 400.);
    assert!(pane.document.lines.is_empty());
    assert_eq!(pane.text_inset(), 0.);
    let _ = pane.contents(false);
}

#[test]
fn line_numbers_scale_with_the_font_and_do_not_affect_selection() {
    let mut pane = Pane::default();
    pane.sync(Some(1), "abc", 300.);
    let two_digits = pane.text_inset();
    pane.sync(Some(2), &"abc\n".repeat(999), 300.);
    assert!(pane.text_inset() > two_digits);
    let four_digits = pane.text_inset();
    pane.prefs.editor_size = 22;
    assert!(pane.text_inset() > four_digits);
    let _ = pane.handle(false, Action::Select(0..3));
    let _ = pane.handle(
        false,
        Action::Scroll {
            first: 407,
            rows: 20,
            x: 0.,
        },
    );
    assert_eq!(pane.selection(), Some("abc"));
    let range = pane.rendered_rows();
    assert!(range.contains(&407) && range.contains(&426));
    assert_eq!(range.len(), 20 + 2 * OVERSCAN);
    pane.prefs.line_numbers = false;
    assert_eq!(pane.text_inset(), 0.);
    let _ = pane.handle(
        false,
        Action::Scroll {
            first: 995,
            rows: 20,
            x: 0.,
        },
    );
    assert_eq!(pane.rendered_rows().end, 1000);
}

#[test]
fn pretty_highlights_query_cookies_and_form_fields_on_utf8_character_boundaries() {
    let raw = "POST /local?tag=雪&flat&k=v=2 HTTP/2\r\nCookie: a=1; café=été; empty=\r\nContent-Type: application/x-www-form-urlencoded; charset=utf-8\r\n\r\nname=Démo&sort=asc";
    for endings in [false, true] {
        let opts = Options {
            endings,
            ..Default::default()
        };
        let doc = Document::new(raw, &opts);
        let tokens = doc
            .colors
            .iter()
            .map(|(r, _)| &doc.text[r.clone()])
            .collect::<Vec<_>>();
        assert_eq!(
            tokens,
            [
                "tag",
                "雪",
                "flat",
                "k",
                "v=2",
                "Cookie",
                "a",
                "1",
                "café",
                "été",
                "empty",
                "Content-Type",
                "name",
                "Démo",
                "sort",
                "asc"
            ]
        );
        assert!(doc.colors.windows(2).all(|w| w[0].0.end <= w[1].0.start));
        assert_ne!(doc.colors[0].1, doc.colors[1].1);
        let body = Document::new(
            raw,
            &Options {
                body_only: true,
                ..opts
            },
        );
        assert_eq!(
            body.colors
                .iter()
                .map(|(r, _)| &body.text[r.clone()])
                .collect::<Vec<_>>(),
            ["name", "Démo", "sort", "asc"]
        );
    }
    let raw_view = Document::new(
        raw,
        &Options {
            mode: Mode::Raw,
            ..Default::default()
        },
    );
    assert!(raw_view.colors.is_empty());
}

#[test]
fn duplicate_x_note_headers_and_invalid_utf8_bytes_survive_raw_and_pretty_views() {
    use kibo::core::bytes::{self, PayloadEncoding};

    // Example (01-http.md): two X-Note headers with different values,
    // toggle Raw -> Pretty and verify order, values, and raw bytes remain intact.
    let raw_msg = "GET /items HTTP/1.1\r\nHost: example.com\r\nX-Note: first value\r\nX-Note: second value\r\n\r\n{\"a\":1}";
    let mut pane = Pane::default();
    assert!(pane.sync(Some(10), raw_msg, 600.));
    assert_eq!(pane.options.mode, Mode::Pretty);
    assert!(
        pane.document
            .text
            .contains("X-Note: first value\nX-Note: second value")
    );

    let _ = pane.handle(false, Action::Mode(Mode::Raw));
    assert!(
        pane.document
            .text
            .contains("X-Note: first value\nX-Note: second value")
    );

    let _ = pane.handle(false, Action::Mode(Mode::Pretty));
    let first_pos = pane
        .document
        .text
        .find("X-Note: first value")
        .expect("first X-Note");
    let second_pos = pane
        .document
        .text
        .find("X-Note: second value")
        .expect("second X-Note");
    assert!(first_pos < second_pos);
    assert_eq!(pane.copied(raw_msg), raw_msg);
    assert_eq!(
        parts::field_text(Mode::Headers, raw_msg),
        "Host\texample.com\nX-Note\tfirst value\nX-Note\tsecond value"
    );

    // Acceptance criteria: invalid UTF-8 bytes under declared charset=UTF-8
    // retain raw Latin-1 bytes without lossy replacement.
    let mut raw_bytes =
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Length: 4\r\n\r\n"
            .to_vec();
    raw_bytes.extend_from_slice(&[0xFF, 0xFE, b'o', b'k']);
    let (stored, encoding) = PayloadEncoding::decode(raw_bytes.clone());
    assert_eq!(encoding, PayloadEncoding::Latin1);
    let shown = BodyCharset::default().display_http(&stored, encoding);
    assert_eq!(bytes::bytes(shown.as_ref()), raw_bytes);
}

#[test]
fn editor_01_mode_switches_pretty_raw_hex_preserve_utf8_crlf_source_bytes_and_skip_redundant_rebuilds()
 {
    let raw_req = "POST /api?q=café HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/json; charset=utf-8\r\n\r\n{\"msg\":\"こんにちは 😀\",\"ok\":true}\r\n";
    let raw_resp =
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>Halo 世界</p>\r\n";
    let req_bytes = raw_req.as_bytes().to_vec();
    let resp_bytes = raw_resp.as_bytes().to_vec();

    // 1. Direct Pane verification: switching Pretty -> Raw -> Hex -> Pretty skips redundant syncs
    // and keeps original UTF-8 + CRLF bytes untouched.
    let mut pane = Pane::default();
    assert!(pane.sync_http(1, raw_req, PayloadEncoding::Utf8, HttpSource::History, 600.));
    assert!(!pane.sync_http(1, raw_req, PayloadEncoding::Utf8, HttpSource::History, 600.));
    assert_eq!(pane.copied(raw_req).as_bytes(), req_bytes.as_slice());

    for mode in [Mode::Pretty, Mode::Raw, Mode::Hex, Mode::Pretty] {
        let _ = pane.handle(false, Action::Mode(mode));
        assert!(pane.sync_http(1, raw_req, PayloadEncoding::Utf8, HttpSource::History, 600.));
        assert_eq!(pane.copied(raw_req).as_bytes(), req_bytes.as_slice());
        let _ = pane.handle(false, Action::SelectAll);
        assert_eq!(
            pane.clipboard_text(raw_req, false).as_bytes(),
            req_bytes.as_slice()
        );
        assert_eq!(
            pane.saved_file_selection(raw_req).map(str::as_bytes),
            Some(req_bytes.as_slice())
        );
        if mode == Mode::Hex {
            // CRLF (\r\n = 0d 0a) and UTF-8 bytes of "café" (c3 at byte 15, a9 at byte 16) stay exact in Hex view.
            assert!(pane.document.text.contains("0d 0a"));
            assert!(
                pane.document.text.contains("c3 ") && pane.document.text.contains("00000010  a9 ")
            );
        }
    }

    // 2. Iced App verification: switching modes in Proxy History preserves project Entry bytes.
    let mut app = crate::App {
        project: kibo::Project::from_har(br#"{"log":{"entries":[
            {"request":{"method":"POST","url":"https://example.com/api?q=caf%C3%A9"},"response":{"status":200,"content":{"text":"Halo"}}}
        ]}}"#).unwrap(),
        ..crate::App::default()
    };
    app.project.entries[0].request = raw_req.into();
    app.project.entries[0].response = raw_resp.into();
    app.dirty = false;
    app.go(crate::Tab::Proxy, 1);
    let _ = app.update(M::Traffic(crate::traffic::Event::Select(0)));
    for mode in [Mode::Pretty, Mode::Raw, Mode::Hex, Mode::Pretty] {
        let _ = app.update(M::Pane(false, Action::Mode(mode)));
        assert_eq!(
            app.project.entries[0].request.as_bytes(),
            req_bytes.as_slice()
        );
    }
    for mode in [
        Mode::Pretty,
        Mode::Raw,
        Mode::Hex,
        Mode::Render,
        Mode::Pretty,
    ] {
        let _ = app.update(M::Pane(true, Action::Mode(mode)));
        assert_eq!(
            app.project.entries[0].response.as_bytes(),
            resp_bytes.as_slice()
        );
    }
    assert!(!app.dirty);
}

#[test]
fn editor_01_editor_search_test_cases_and_empty_markup_attribute_color_bounds() {
    // Cases from EditorSearchTest
    assert_eq!(
        Matches::search("Host: host HOST", "host", false, false).ranges,
        [0..4, 6..10, 11..15]
    );
    assert_eq!(
        Matches::search("Host: host HOST", "host", true, false).ranges,
        [6..10]
    );
    assert_eq!(
        Matches::search("aaa", "aa", true, false).ranges,
        [0..2, 1..3]
    );
    assert!(Matches::search("abc", "", false, false).ranges.is_empty());

    assert_eq!(
        Matches::search("id=12&uid=345", r"\d+", false, true).ranges,
        [3..5, 10..13]
    );
    assert_eq!(Matches::search("a.b", "a.b", false, false).ranges, [0..3]);
    assert!(Matches::search("abc", "(", false, true).invalid);
    assert!(Matches::search("abc", "x*", false, true).ranges.is_empty());

    // Deep alternation regex must terminate without overflowing stack.
    assert_eq!(
        Matches::search("ab\ncd", r"(.|\n)*", false, true).ranges,
        [0..5]
    );
    let large = "x".repeat(50_000);
    assert_eq!(
        Matches::search(&large, r"(.|\n)*", false, true).ranges,
        [0..50_000]
    );

    // Empty HTML attribute values must not produce empty color ranges.
    let html_raw =
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<a href=\"\" title=\"ok\">link</a>";
    let doc = Document::new(html_raw, &Options::default());
    assert!(doc.colors.iter().all(|(r, _)| !r.is_empty()));
}

#[test]
fn javascript_mime_responses_prettify_and_highlight_distinct_tokens() {
    for mime in [
        "application/x-javascript",
        "application/javascript; charset=utf-8",
        "text/javascript",
    ] {
        let raw = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\n\r\n// header\n/* multi\nline */function run(x){{const re=/a;b}}/gi;const msg=`hi ${{x}}!`;if(x!==null&&true){{eval(msg);return helper(42);}}}}"
        );
        let doc = Document::new(&raw, &Options::default());
        assert!(doc.text.contains("function run(x) {\n  const re=/a;b}/gi;\n"), "{mime}: {}", doc.text);
        assert!(doc.text.contains("if (x!==null&&true) {\n"), "{mime}");
        let color_of = |needle: &str| {
            doc.colors
                .iter()
                .find(|(r, _)| &doc.text[r.clone()] == needle)
                .map(|(_, c)| *c)
                .unwrap_or_else(|| panic!("missing token {needle:?} in {mime}: {:?}", doc.colors.iter().map(|(r, c)| (&doc.text[r.clone()], c)).collect::<Vec<_>>()))
        };
        assert_eq!(color_of("function"), color_of("const"));
        assert_eq!(color_of("if"), color_of("return"));
        assert_ne!(color_of("function"), color_of("42"));
        assert_ne!(color_of("function"), color_of("eval"));
        assert_ne!(color_of("eval"), color_of("helper"));
        assert_ne!(color_of("helper"), color_of("/a;b}/gi"));
        assert_ne!(color_of("const"), color_of("// header"));
        assert_ne!(color_of("true"), color_of("null"));
        assert!(doc.colors.iter().any(|(r, _)| doc.text[r.clone()].contains("multi")));
        assert!(doc.colors.iter().any(|(r, _)| doc.text[r.clone()].contains("hi ")));
        // Ensure every color span is non-empty and sorted without overlap.
        assert!(doc.colors.iter().all(|(r, _)| !r.is_empty()));
        assert!(doc.colors.windows(2).all(|w| w[0].0.end <= w[1].0.start));
        // Distinct palette in both light & dark modes for standard and repeater skins.
        for dark in [false, true] {
            let tokens = [
                color_of("function"),
                color_of("// header"),
                color_of("helper"),
                color_of("/a;b}/gi"),
                color_of("eval"),
                color_of("42"),
                color_of("true"),
                color_of("null"),
                doc.colors.iter().find(|(r, _)| doc.text[r.clone()].contains("hi ")).unwrap().1,
            ];
            let rep: Vec<_> = tokens.iter().map(|&c| repeater_ink(c, dark)).collect();
            for (i, c) in rep.iter().enumerate() {
                assert!(!rep[..i].contains(c), "duplicate repeater ink at {i} (dark={dark})");
            }
            let std_tokens = [
                color_of("function"),
                color_of("// header"),
                color_of("helper"),
                color_of("/a;b}/gi"),
                color_of("eval"),
                color_of("42"),
                doc.colors.iter().find(|(r, _)| doc.text[r.clone()].contains("hi ")).unwrap().1,
            ];
            let std_palette: Vec<_> = std_tokens.iter().map(|&c| standard_ink(c, dark)).collect();
            for (i, c) in std_palette.iter().enumerate() {
                assert!(!std_palette[..i].contains(c), "duplicate standard ink at {i} (dark={dark})");
            }
        }
    }
}

#[test]
fn inline_html_script_uses_js_highlighting_and_disables_unsafe_chunk_splits() {
    let raw = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><script>const ok=true;eval('x');</script></html>";
    let doc = Document::new(raw, &Options::default());
    assert!(doc.text.contains("const ok=true;\n"));
    let tokens: Vec<_> = doc.colors.iter().map(|(r, _)| &doc.text[r.clone()]).collect();
    assert!(tokens.contains(&"const"), "{tokens:?}");
    assert!(tokens.contains(&"eval"), "{tokens:?}");
    assert!(tokens.contains(&"'x'"), "{tokens:?}");
    let syntax = Syntax::new("Content-Type: text/html\r\n\r\n", "<html><script>", false);
    assert!(syntax.chunks(&"<html><script>\n".repeat(6000), 4).is_empty());
}
