use kibo::comparer::diff::{Kind, Mode, compare, differences};
use kibo::core::{http_message::HttpMessage, http_service::HttpService};
use kibo::csrf::csrf_poc::{CsrfEncoding, CsrfOptions, generate as generate_csrf};
use kibo::sequencer::sequencer_tool::{
    ANALYSES, CaptureContext, LiveCaptureConfig, LiveCaptureHandle, MIN_SAMPLE,
    Options as SequencerOptions, SequencerTool, TokenLocation, chi_square_report,
    compression_report, erfc_approx, extract_token, form_fields, pad_char, prepare_sample,
    serial_correlation_report, set_cookies, spectral_report, transition_entropies,
};

#[test]
fn csrf_poc_escapes_inputs_and_supports_auto_submit() {
    let svc = HttpService::new("app.example", 443, true);
    let req = HttpMessage::new(
        b"POST /transfer HTTP/1.1\r\nHost: app.example\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nto=bob&note=%22%3Cscript%3E"
            .to_vec(),
    );
    let html = generate_csrf(
        &svc,
        &req,
        &CsrfOptions {
            auto_submit: true,
            encoding: CsrfEncoding::UrlEncoded,
        },
    );
    assert!(html.contains("https://app.example/transfer"));
    assert!(html.contains("method=\"POST\""));
    assert!(html.contains("name=\"to\""));
    assert!(html.contains("value=\"bob\""));
    assert!(html.contains("&quot;&lt;script&gt;"));
    assert!(html.contains("submit()"));
}

#[test]
fn diff_handles_single_line_edits_and_large_identical_prefix_suffix() {
    let left = b"alpha beta gamma delta";
    let right = b"alpha BETA gamma delta";
    let blocks = compare(left, right, Mode::Words);
    assert_eq!(differences(&blocks), 1);
    assert!(blocks.iter().any(|b| b.kind == Kind::Modified));

    let big_a = format!("{}MIDDLE_A{}", "x".repeat(30_000), "y".repeat(30_000));
    let big_b = format!("{}MIDDLE_B{}", "x".repeat(30_000), "y".repeat(30_000));
    let single_line = compare(big_a.as_bytes(), big_b.as_bytes(), Mode::Bytes);
    assert_eq!(differences(&single_line), 1);
}

#[test]
fn sequencer_analyzes_samples_and_rejects_short_sample_batches() {
    assert_eq!(pad_char("41"), 0x41);
    assert_eq!(pad_char("Z"), u16::from(b'Z'));

    let mut tool = SequencerTool::default();
    let short: String = (0..10).map(|i| format!("tok{i:04}\n")).collect();
    assert_eq!(tool.append(&short).unwrap(), 10);
    assert!(tool.analyze_now().is_err());

    tool.clear();
    let samples: String = (0..150)
        .map(|i| {
            format!(
                "tok{:02x}{:02x}{:02x}{:02x}\n",
                i,
                (i * 7) % 256,
                (i * 13) % 256,
                (i * 29) % 256
            )
        })
        .collect();
    assert_eq!(tool.append(&samples).unwrap(), 150);
    let report = tool.analyze_now().unwrap();
    assert!(report.summary.contains("manual load analysis"));
    assert!(report.summary.contains("tokens analysed : 150"));
    assert!(report.characters.contains("per-position Shannon entropy"));
    assert!(report.bits.contains("FIPS monobit"));
}

#[test]
fn sequencer_form_field_scan_handles_quotes_order_and_40k_unclosed_tags() {
    let ordinary = form_fields("<form><input type=hidden name=csrf value=\"abc123\"></form>");
    assert_eq!(ordinary, ["csrf=abc123"]);

    let quoted = form_fields(
        "<INPUT value='b' name='x'><input name=y value=2><input name=\"z\"><input value=q><inputs name=w>",
    );
    assert_eq!(quoted, ["x=b", "y=2", "z="]);

    let hostile_280kb = "<input ".repeat(40_000);
    let started = std::time::Instant::now();
    let none = form_fields(&hostile_280kb);
    assert!(none.is_empty());
    assert!(
        started.elapsed() < std::time::Duration::from_secs(3),
        "scanning 280 KB of unclosed <input tags must stay linear-time"
    );
}

#[test]
fn sequencer_live_capture_collects_real_http_tokens_from_loopback_server() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    use std::time::{Duration, Instant};

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    listener.set_nonblocking(true).expect("set nonblocking");
    let port = listener.local_addr().unwrap().port();
    let seq = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let seq_srv = Arc::clone(&seq);
    let stop_srv = Arc::clone(&stop);

    let srv = std::thread::spawn(move || {
        while !stop_srv.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 2048];
                    let _ = stream.read(&mut buf);
                    let n = seq_srv.fetch_add(1, Ordering::AcqRel);
                    let body = format!("<form><input type=hidden name=csrf value=\"c{n}\"></form>");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nSet-Cookie: sid=tok{n:04}; Path=/; HttpOnly\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let sample_resp = HttpMessage::new(
        b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=seed; HttpOnly\r\n\r\n<input name=csrf value=\"v0\">"
            .to_vec(),
    );
    assert_eq!(set_cookies(&sample_resp), ["sid=seed"]);
    assert_eq!(
        extract_token(&sample_resp, &TokenLocation::Cookie("sid".into())).as_deref(),
        Some("seed")
    );
    assert_eq!(
        extract_token(&sample_resp, &TokenLocation::FormField("csrf".into())).as_deref(),
        Some("v0")
    );
    assert_eq!(
        extract_token(
            &sample_resp,
            &TokenLocation::Custom {
                start: "value=\"".into(),
                end: "\"".into()
            }
        )
        .as_deref(),
        Some("v0")
    );

    let svc = HttpService::new("127.0.0.1", port, false);
    let req = HttpMessage::new(
        format!("GET /token HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")
            .into_bytes(),
    );
    let handle = LiveCaptureHandle::start(
        svc,
        req,
        TokenLocation::Cookie("sid".into()),
        LiveCaptureConfig {
            threads: 2,
            throttle_ms: 0,
            max_samples: 20,
        },
        CaptureContext::default(),
    )
    .expect("start live capture");

    let deadline = Instant::now() + Duration::from_secs(10);
    while handle.is_running() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(15));
    }
    let snap = handle.snapshot();
    let tokens = handle.tokens_snapshot();
    drop(handle);

    stop.store(true, Ordering::Release);
    let _ = srv.join();

    assert!(!snap.running);
    assert_eq!(snap.errors, 0);
    assert_eq!(tokens.len(), 20);
    assert!(tokens.iter().all(|t| t.starts_with("tok")));
}

#[test]
fn sequencer_token_handling_port_matches_pad_outliers_base64_and_spectral() {
    use std::sync::{Arc, atomic::AtomicBool};

    let stop = AtomicBool::new(false);
    let raw = |items: &[&str]| -> Vec<Arc<str>> { items.iter().map(|&s| Arc::from(s)).collect() };

    // 1. Short tokens padded at start
    let start_pad = prepare_sample(
        &raw(&["abcd", "ab"]),
        &SequencerOptions {
            ignore_outliers: false,
            pad_start: true,
            pad: "0".into(),
            ..Default::default()
        },
        &stop,
    )
    .expect("start pad");
    assert_eq!(start_pad.tokens, ["abcd", "00ab"]);
    assert_eq!((start_pad.accepted, start_pad.rejected), (2, 0));

    // 2. Short tokens padded at end
    let end_pad = prepare_sample(
        &raw(&["abcd", "ab"]),
        &SequencerOptions {
            ignore_outliers: false,
            pad_start: false,
            pad: "x".into(),
            ..Default::default()
        },
        &stop,
    )
    .expect("end pad");
    assert_eq!(end_pad.tokens, ["abcd", "abxx"]);

    // 3. Outlier filtering (deviation = 5, 0, and negative)
    let filtered = prepare_sample(
        &raw(&["aaaaaaaa", "bbbbbbbb", "cccccccc", "d"]),
        &SequencerOptions {
            ignore_outliers: true,
            deviation: 5,
            pad_start: true,
            pad: "0".into(),
            ..Default::default()
        },
        &stop,
    )
    .expect("outlier drop");
    assert_eq!((filtered.accepted, filtered.rejected), (3, 1));
    assert!(!filtered.tokens.iter().any(|t| t == "0000000d"));

    let exact_len = prepare_sample(
        &raw(&["aaaa", "bbbb", "ccccc"]),
        &SequencerOptions {
            ignore_outliers: true,
            deviation: 0,
            ..Default::default()
        },
        &stop,
    )
    .expect("zero deviation");
    assert_eq!((exact_len.accepted, exact_len.rejected), (2, 1));

    let neg_dev = prepare_sample(
        &raw(&["aaaa", "b"]),
        &SequencerOptions {
            ignore_outliers: true,
            deviation: -1,
            pad_start: true,
            pad: "41".into(),
            ..Default::default()
        },
        &stop,
    )
    .expect("negative deviation keeps all");
    assert_eq!(neg_dev.tokens, ["aaaa", "AAAb"]);

    // 4. Base64 decode + invalid Base64 (1-char quantum) retains raw text without panic
    let b64 = prepare_sample(
        &raw(&["aGVsbG8=", "a"]),
        &SequencerOptions {
            decode: true,
            ignore_outliers: false,
            pad_start: false,
            pad: "0".into(),
            ..Default::default()
        },
        &stop,
    )
    .expect("base64 decode");
    assert_eq!(b64.tokens, ["hello", "a0000"]);

    // 5. pad_char hex, single char, empty fallback
    assert_eq!(pad_char("41"), u16::from(b'A'));
    assert_eq!(pad_char("x"), u16::from(b'x'));
    assert_eq!(pad_char(""), u16::from(b'0'));

    // 6. Spectral test passes pseudo-random bits and fails periodic stream
    let mut state = 0x1234_5678_9abc_def0_u64;
    let mut random_bits = Vec::with_capacity(4096);
    let mut periodic_bits = Vec::with_capacity(4096);
    for i in 0..4096 {
        // xorshift64
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        random_bits.push((state & 1) != 0);
        periodic_bits.push((i % 4) < 2);
    }
    assert!(spectral_report(&random_bits).contains("PASS"));
    assert!(spectral_report(&periodic_bits).contains("FAIL"));
}

#[test]
fn sequencer_character_transitions_match_rust_formula() {
    use std::sync::Arc;

    let raw = |items: &[&str]| -> Vec<Arc<str>> { items.iter().map(|&s| Arc::from(s)).collect() };

    let deterministic = transition_entropies(&raw(&["ab", "ba"]));
    assert_eq!(deterministic.len(), 1);
    assert!(deterministic[0].abs() < 1e-9);

    let uniform = transition_entropies(&raw(&["aa", "ab", "ba", "bb"]));
    assert_eq!(uniform.len(), 1);
    assert!((uniform[0] - 1.0).abs() < 1e-9);

    let three_char = transition_entropies(&raw(&["abc", "bca"]));
    assert_eq!(three_char.len(), 2);
    assert!(three_char[0].abs() < 1e-9);
    assert!(three_char[1].abs() < 1e-9);

    let mut alternating = Vec::with_capacity(200);
    for i in 0..200 {
        alternating.push(if i % 2 == 0 { "ab" } else { "ba" });
    }
    let alt_entropies = transition_entropies(&raw(&alternating));
    assert_eq!(alt_entropies.len(), 1);
    assert!(alt_entropies[0].abs() < 1e-9);
}

#[test]
fn sequencer_stats_erfc_chi_square_correlation_and_compression() {
    use std::sync::Arc;

    assert!((erfc_approx(0.0) - 1.0).abs() < 0.01);
    assert!(erfc_approx(3.0) < 0.001);
    assert!(erfc_approx(-3.0) > 1.99);

    let zeros = vec![false; 100];
    assert!(chi_square_report(&zeros).contains("FAIL"));

    let alternating: Vec<bool> = (0..100).map(|i| i % 2 == 0).collect();
    assert!(chi_square_report(&alternating).contains("PASS"));
    assert!(serial_correlation_report(&alternating).contains("review"));

    let constant_tokens: Vec<Arc<str>> = vec![Arc::from("AAAAAAAA"); 300];
    let comp = compression_report(&constant_tokens).expect("compression report");
    assert!(comp.contains("Compression"));
    assert!(comp.contains("review"));
}

#[test]
fn sequencer_handles_below_min_sample_constant_and_200_random_without_nan() {
    let mut small = SequencerTool::default();
    small.append("only_one_token").expect("append 1 token");
    let err = small
        .analyze_now()
        .expect_err("below MIN_SAMPLE must error");
    assert!(err.contains(&MIN_SAMPLE.to_string()));

    let mut constant = SequencerTool::default();
    let const_input = vec!["AAAAAAAA"; MIN_SAMPLE].join("\n");
    constant.append(&const_input).expect("append constant");
    let const_report = constant.analyze_now().expect("constant report");
    for section in [
        &const_report.summary,
        &const_report.characters,
        &const_report.bits,
    ] {
        assert!(!section.contains("NaN"));
        assert!(!section.contains("Infinity"));
        assert!(!section.contains("inf "));
    }

    let mut prng = 0x9e37_79b9_7f4a_7c15_u64;
    let mut random_tokens = Vec::with_capacity(200);
    for _ in 0..200 {
        let mut tok = String::with_capacity(16);
        for _ in 0..16 {
            prng ^= prng << 13;
            prng ^= prng >> 7;
            prng ^= prng << 17;
            tok.push(char::from(b'a' + ((prng % 26) as u8)));
        }
        random_tokens.push(tok);
    }
    let mut random_tool = SequencerTool::default();
    random_tool
        .append(&random_tokens.join("\n"))
        .expect("append 200 random");
    let report = random_tool.analyze_now().expect("200-token report");
    assert_eq!(ANALYSES.len(), 10);
    assert!(report.summary.contains("tokens analysed : 200"));
    assert!(report.characters.contains("Character count analysis"));
    assert!(report.characters.contains("Character transition analysis"));
    for marker in [
        "FIPS monobit",
        "FIPS poker",
        "FIPS runs",
        "FIPS long run",
        "Spectral",
        "Serial correlation",
        "Compression",
        "Chi-square",
    ] {
        assert!(report.bits.contains(marker), "missing {marker} in bits");
    }
    for section in [&report.summary, &report.characters, &report.bits] {
        assert!(!section.contains("NaN"));
        assert!(!section.contains("Infinity"));
    }
}

#[test]
fn mcp_bearer_token_uses_csprng_and_differs_across_instances() {
    use kibo::mcp::mcp_server::McpServer;
    use std::sync::Arc;
    let l: Arc<dyn Fn(&str, bool) + Send + Sync> = Arc::new(|_: &str, _: bool| {});
    let a = McpServer::bind_text_tools(0, Arc::clone(&l)).expect("bind server a");
    let b = McpServer::bind_text_tools(0, l).expect("bind server b");
    assert_eq!(a.token().len(), 43);
    assert_eq!(b.token().len(), 43);
    assert_ne!(a.token(), b.token());
    assert!(
        a.token()
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    );
    a.close();
    b.close();
}
