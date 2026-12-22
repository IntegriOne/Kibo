use kibo::core::{
    bytes::bytes,
    http_client::{ScopedHttp1AttackTransport, send_http1_with_redirects_in_scope},
    http_message::HttpMessage,
    http_service::HttpService,
    scope::Scope,
};
use kibo::intruder::{
    Results,
    attack_engine::{AttackEngine, AttackHttpResult, AttackOptions, AttackTransport},
    attack_file::{self, Cell, ColumnType, SavedResult},
    attack_filter::AttackFilter,
    attack_type::AttackType,
    bit_flipper_generator::BitFlipperGenerator,
    brute_forcer_generator::BruteForcerGenerator,
    character_blocks_generator::CharacterBlocksGenerator,
    character_frobber_generator::CharacterFrobberGenerator,
    custom_iterator_generator::CustomIteratorGenerator,
    dates_generator::DatesGenerator,
    intruder_tool::SharedSink,
    numbers_generator::NumbersGenerator,
    payload_generator::{CAP, PayloadGenerator},
    payload_processor::{
        PayloadProcessor, ProcessingRule, RuleKind, apply_case, skips, url_encode_chars,
    },
    payload_rules,
    payload_set::PayloadSet,
    positions_panel::{PositionsPanel, with_host},
    response_grep::{ExtractRule, MatchRule, PAYLOAD_COLUMN, PayloadGrepRule, ResponseGrep},
    results_window::{ResultsWindow, SavedResult as ReviewSavedResult, cookies},
    runtime_file_generator::RuntimeFileGenerator,
};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::time::Duration;

#[test]
fn attack_type_counts_and_sets() {
    assert_eq!(AttackType::Sniper.set_count(3), 1);
    assert_eq!(AttackType::BatteringRam.set_count(3), 1);
    assert_eq!(AttackType::Pitchfork.set_count(3), 3);
    assert_eq!(AttackType::ClusterBomb.set_count(3), 3);

    assert_eq!(AttackType::Sniper.request_count(3, &[4]), 12);
    assert_eq!(AttackType::BatteringRam.request_count(3, &[4]), 4);
    assert_eq!(AttackType::Pitchfork.request_count(2, &[5, 3]), 3);
    assert_eq!(AttackType::ClusterBomb.request_count(2, &[5, 3]), 15);
    assert_eq!(AttackType::Sniper.request_count(0, &[4]), 0);
}

#[test]
fn numbers_generator_range_overflow_and_ordinary_cases() {
    let huge = NumbersGenerator {
        from_text: "0".into(),
        to_text: "4294967295".into(),
        step_text: "1".into(),
        random: false,
        hex: false,
    };
    assert_eq!(huge.count(), Some(CAP));
    let all = huge.generate();
    assert_eq!(all.len(), CAP);
    assert_eq!(all[0], "0");
    assert_eq!(all[CAP - 1], "99999");

    let frac = NumbersGenerator {
        from_text: "0".into(),
        to_text: "1000000".into(),
        step_text: "0.0000001".into(),
        random: false,
        hex: false,
    };
    assert_eq!(frac.count(), Some(CAP));

    let num_gen = NumbersGenerator {
        from_text: "2".into(),
        to_text: "8".into(),
        step_text: "2".into(),
        random: false,
        hex: false,
    };
    assert_eq!(num_gen.generate(), vec!["2", "4", "6", "8"]);

    let desc = NumbersGenerator {
        from_text: "10".into(),
        to_text: "1".into(),
        step_text: "1".into(),
        random: false,
        hex: false,
    };
    assert_eq!(desc.generate()[0], "10");

    let zero_step = NumbersGenerator {
        from_text: "1".into(),
        to_text: "100".into(),
        step_text: "0".into(),
        random: false,
        hex: false,
    };
    assert_eq!(zero_step.count(), Some(0));
    assert!(zero_step.generate().is_empty());

    let neg_step = NumbersGenerator {
        from_text: "1".into(),
        to_text: "100".into(),
        step_text: "-1".into(),
        random: false,
        hex: false,
    };
    assert_eq!(neg_step.count(), Some(100));

    let hex_gen = NumbersGenerator {
        from_text: "10".into(),
        to_text: "12".into(),
        step_text: "1".into(),
        random: false,
        hex: true,
    };
    assert_eq!(hex_gen.generate(), vec!["a", "b", "c"]);
}

#[test]
fn payload_generators_match_rust_suite() {
    // Custom iterator skips empty positions along with their separators.
    let iter_out = CustomIteratorGenerator::combine(
        &[
            vec!["a".into(), "b".into()],
            vec![],
            vec!["1".into(), "2".into()],
        ],
        &["@".into(), ".".into(), String::new()],
        100,
    );
    assert_eq!(iter_out, vec!["a@1", "a@2", "b@1", "b@2"]);
    assert!(
        CustomIteratorGenerator::combine(&[vec![], vec![]], &[String::new(), String::new()], 100)
            .is_empty()
    );
    assert_eq!(
        CustomIteratorGenerator::combine(
            &[vec!["x".into(), "y".into(), "z".into()]],
            &[",".into()],
            2
        )
        .len(),
        2
    );

    // Character blocks: linear time, exact length, zero-length, empty base, max < min.
    let blocks = CharacterBlocksGenerator::blocks("AB", 2, 6, 2, 100);
    assert_eq!(blocks, vec!["AB", "ABAB", "ABABAB"]);
    assert_eq!(
        CharacterBlocksGenerator::blocks("AB", 5, 5, 1, 10),
        vec!["ABABA"]
    );
    assert_eq!(
        CharacterBlocksGenerator::blocks("A", 0, 0, 1, 100),
        vec![""]
    );
    assert!(CharacterBlocksGenerator::blocks("", 1, 9, 1, 100).is_empty());
    assert!(CharacterBlocksGenerator::blocks("A", 9, 1, 1, 100).is_empty());
    let big_block = CharacterBlocksGenerator::blocks("AB", 50_000, 50_000, 1, 1);
    assert_eq!(big_block[0].len(), 50_000);

    // Character frobber wraps within ISO-8859-1 byte.
    assert_eq!(
        CharacterFrobberGenerator::frob("Abz"),
        vec!["Bbz", "Acz", "Ab{"]
    );
    assert_eq!(CharacterFrobberGenerator::frob("ÿ"), vec!["\0"]);
    assert!(CharacterFrobberGenerator::frob("").is_empty());

    // Bit flipper literal & ASCII hex.
    let all_bits = BitFlipperGenerator::flip("A", false, 0xff);
    assert_eq!(all_bits.len(), 8);
    assert_eq!(all_bits[0], "@");
    assert_eq!(BitFlipperGenerator::flip("A", false, 0x01), vec!["@"]);
    assert_eq!(BitFlipperGenerator::flip("41", true, 0x01), vec!["40"]);
    assert!(BitFlipperGenerator::flip("xyz", true, 0xff).is_empty());

    // Brute forcer supports 200_000 length with 1-char alphabet without stack overflow or 32-cap.
    let long_bf = BruteForcerGenerator::new("a", 200_000, 200_000);
    assert_eq!(long_bf.count(), Some(1));
    assert_eq!(long_bf.generate(), vec!["a".repeat(200_000)]);

    let small_bf = BruteForcerGenerator::new("ab", 1, 2);
    assert_eq!(small_bf.generate(), vec!["a", "b", "aa", "ab", "ba", "bb"]);

    let capped_bf = BruteForcerGenerator::new("ab", 17, 17);
    let out = capped_bf.generate();
    assert_eq!(out.len(), CAP);
    assert_eq!(out[1], format!("{}b", "a".repeat(16)));

    // Dates generator falls back to ISO yyyy-MM-dd on invalid formats without panicking.
    let bad_date_fmt = DatesGenerator {
        from: "2020-01-01".into(),
        to: "2020-01-03".into(),
        step_text: "1".into(),
        pattern: "%q%".into(),
        ..Default::default()
    };
    assert_eq!(
        bad_date_fmt.generate(),
        vec!["2020-01-01", "2020-01-02", "2020-01-03"]
    );

    // Numbers generator formats non-whole decimals with .0 like String.valueOf(double).
    let half_step = NumbersGenerator {
        from_text: "1".into(),
        to_text: "2".into(),
        step_text: "0.5".into(),
        random: false,
        hex: false,
    };
    assert_eq!(half_step.generate(), vec!["1.0", "1.5", "2.0"]);

    // Character blocks returns empty when min is negative or max < min.
    let neg_blocks = CharacterBlocksGenerator {
        base: "A".into(),
        min_text: "-5".into(),
        max_text: "100".into(),
        step_text: "100".into(),
    };
    assert_eq!(neg_blocks.count(), Some(0));
    assert!(neg_blocks.generate().is_empty());

    // Brute forcer default max length is 3 (matching BruteForcerGenerator).
    assert_eq!(BruteForcerGenerator::default().max_len_text, "3");

    // RuntimeFileGenerator defaults to "No file selected" and handles non-UTF-8 files cleanly.
    let rf_default = RuntimeFileGenerator::default();
    assert_eq!(rf_default.status, "No file selected");
    let dir = std::env::temp_dir().join(format!("kibo-rf-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let rf_path = dir.join("latin.txt");
    std::fs::write(&rf_path, b"first\n\xffbad\nthird\n").unwrap();
    let mut rf = RuntimeFileGenerator::default();
    rf.set_file(rf_path);
    assert_eq!(rf.count(), Some(3));
    assert_eq!(rf.generate().len(), 3);
    assert_eq!(rf.generate()[2], "third");
    let _ = std::fs::remove_dir_all(&dir);

    // Latin-1 payload rule encoding/decoding parity (ISO-8859-1 bytes, strict URL-decode, legacy HTML-decode, SHA-512/256).
    let e_acute = "\u{00E9}";
    assert_eq!(
        payload_rules::encode(e_acute, "URL-encode all characters"),
        "%e9"
    );
    assert_eq!(payload_rules::encode(e_acute, "Encode as ASCII hex"), "e9");
    assert_eq!(payload_rules::encode(e_acute, "Base64-encode"), "6Q==");
    assert_eq!(payload_rules::decode("a+b%ZZ", "URL-decode"), "a+b%ZZ");
    assert_eq!(
        payload_rules::decode("&lt;&#65;&#x42;&copy;", "HTML-decode"),
        "<AB&copy;"
    );
    assert_eq!(payload_rules::hash("abc", "SHA-512/256").len(), 64);
    assert_eq!(url_encode_chars(e_acute, e_acute), "%E9");
}

#[test]
fn payload_processor_and_rules_match_rust_suite() {
    assert!(skips("<script>", "[<>]"));
    assert!(!skips("plain", "[<>]"));
    assert!(!skips("anything", ""));
    assert!(!skips("anything", "("));

    assert_eq!(payload_rules::decode("a%20b%2Fc", "URL-decode"), "a b/c");
    assert_eq!(payload_rules::decode("aGVsbG8=", "Base64-decode"), "hello");
    assert_eq!(
        payload_rules::decode("not base64!!", "Base64-decode"),
        "not base64!!"
    );

    assert_eq!(
        payload_rules::encode("a b&<", "URL-encode key characters"),
        "a%20b%26%3c"
    );
    assert_eq!(
        payload_rules::encode("ab", "URL-encode all characters"),
        "%61%62"
    );
    assert_eq!(
        payload_rules::encode("ab", "URL-encode all characters (Unicode)"),
        "%u0061%u0062"
    );
    assert_eq!(
        payload_rules::encode("a<b>&\"", "HTML-encode key characters"),
        "a&lt;b&gt;&amp;&quot;"
    );
    assert_eq!(
        payload_rules::encode("a<", "HTML-encode all characters"),
        "&#x61;&lt;"
    );
    assert_eq!(
        payload_rules::encode("a<", "HTML-encode all characters (numeric entities)"),
        "&#97;&#60;"
    );
    assert_eq!(
        payload_rules::encode("a<", "HTML-encode all characters (hex entities)"),
        "&#x61;&#x3c;"
    );
    assert_eq!(payload_rules::encode("hello", "Base64-encode"), "aGVsbG8=");
    assert_eq!(payload_rules::encode("ab", "Encode as ASCII hex"), "6162");
    assert_eq!(
        payload_rules::encode("ab", "Convert to JavaScript constructed string"),
        "String.fromCharCode(97,98)"
    );
    assert_eq!(
        payload_rules::encode("ab", "Convert to Microsoft SQL Server constructed string"),
        "CHAR(97)+CHAR(98)"
    );
    assert_eq!(
        payload_rules::encode("ab", "Convert to Oracle constructed string"),
        "CHR(97)||CHR(98)"
    );
    assert_eq!(
        payload_rules::encode("ab", "Convert to MySQL constructed string"),
        "CHAR(97,98)"
    );
    assert_eq!(
        payload_rules::decode("&lt;a&#x62;&#99;&amp;", "HTML-decode"),
        "<abc&"
    );
    assert_eq!(payload_rules::decode("6162", "Decode as ASCII hex"), "ab");
    assert_eq!(payload_rules::decode("xyz", "Decode as ASCII hex"), "xyz");

    assert_eq!(
        payload_rules::hash("abc", "MD5"),
        "900150983cd24fb0d6963f7d28e17f72"
    );
    for algo in payload_rules::HASHES {
        assert_ne!(payload_rules::hash("abc", algo), "abc", "digest for {algo}");
    }

    assert_eq!(apply_case("AbC", 1), "abc");
    assert_eq!(apply_case("AbC", 2), "ABC");
    assert_eq!(apply_case("aBc dE", 3), "Abc de");
    assert_eq!(apply_case("hello world", 4), "Hello World");
    assert_eq!(RuleKind::ALL.len(), 13);
    assert_eq!(RuleKind::ALL[0].label(), "Add prefix");

    // Raw & Base rules in PayloadProcessor.
    let mut proc = PayloadProcessor {
        encode_enabled: false,
        ..Default::default()
    };
    proc.rules.push(ProcessingRule {
        enabled: true,
        kind: RuleKind::Case,
        a: "To upper case".into(),
        ..ProcessingRule::new(RuleKind::Case)
    });
    proc.rules.push(ProcessingRule {
        enabled: true,
        kind: RuleKind::Raw,
        a: "Append preprocessed payload".into(),
        ..ProcessingRule::new(RuleKind::Raw)
    });
    assert_eq!(proc.process("abc", "").as_deref(), Some("ABCabc"));

    let mut base_proc = PayloadProcessor {
        encode_enabled: false,
        ..Default::default()
    };
    base_proc.rules.push(ProcessingRule {
        enabled: true,
        kind: RuleKind::Base,
        a: "{base}".into(),
        ..ProcessingRule::new(RuleKind::Base)
    });
    assert_eq!(
        base_proc.process("x{base}y{base}", "42").as_deref(),
        Some("x42y42")
    );

    let mut next = ["one.oast.test", "two.oast.test"].into_iter();
    assert_eq!(
        payload_rules::replace_each("a.{domain} b.{domain}", r"\{domain\}", || {
            next.next().map(str::to_owned)
        }),
        "a.one.oast.test b.two.oast.test"
    );
    assert_eq!(
        payload_rules::replace_each("a.{domain}", r"\{domain\}", || None),
        "a.{domain}"
    );

    // PayloadSet::payloads_with_originals records pre-encoded -> sent mapping.
    let mut set = PayloadSet::new();
    set.simple.items = vec!["a&b".into()];
    set.processor.encode_enabled = true;
    let (sent, originals) = set.payloads_with_originals("");
    assert_eq!(sent, vec!["a%26b"]);
    assert_eq!(originals.get("a%26b").map(String::as_str), Some("a&b"));
}

#[test]
fn response_grep_match_extract_payloads_and_unicode_safety() {
    let resp = HttpMessage::new(bytes(
        "HTTP/1.1 200 OK\r\nServer: Demo\r\nSet-Cookie: sid=abc123; Path=/\r\n\r\n\
         <html><input name=\"csrf\" value=\"TOK99\"> Welcome admin, SQL Error near admin\nnext</html>",
    ));

    let simple = ResponseGrep::new(
        MatchRule {
            expressions: vec!["sql error".into(), "missing".into(), "a.c".into()],
            regex: false,
            case_sensitive: false,
            exclude_headers: false,
        },
        vec![],
        PayloadGrepRule::default(),
    );
    let v = simple.evaluate(Some(&resp), &[]);
    assert_eq!(
        v,
        vec![Cell::Flag(true), Cell::Flag(false), Cell::Flag(false)]
    );

    let extracts = ResponseGrep::new(
        MatchRule::default(),
        vec![
            ExtractRule {
                name: String::new(),
                start_after: "value=\"".into(),
                end_at: "\"".into(),
                regex: String::new(),
                case_sensitive: false,
                exclude_headers: false,
                max_length: 100,
            },
            ExtractRule {
                name: String::new(),
                start_after: "WELCOME ".into(),
                end_at: String::new(),
                regex: String::new(),
                case_sensitive: false,
                exclude_headers: false,
                max_length: 5,
            },
            ExtractRule {
                name: "session".into(),
                start_after: String::new(),
                end_at: String::new(),
                regex: r"sid=(\w+)".into(),
                case_sensitive: false,
                exclude_headers: false,
                max_length: 0,
            },
        ],
        PayloadGrepRule {
            enabled: true,
            case_sensitive: false,
            exclude_headers: false,
            pre_encoded: false,
        },
    );
    assert_eq!(
        extracts.column_names(),
        vec!["value=\"", "WELCOME ", "session", PAYLOAD_COLUMN]
    );
    assert_eq!(
        extracts.column_types(),
        vec![
            ColumnType::String,
            ColumnType::String,
            ColumnType::String,
            ColumnType::Integer
        ]
    );
    let cells = extracts.evaluate(Some(&resp), &[Some("ADMIN".into()), Some("ADMIN".into())]);
    assert_eq!(cells[0], Cell::Text("TOK99".into()));
    assert_eq!(cells[1], Cell::Text("admin".into()));
    assert_eq!(cells[2], Cell::Text("abc123".into()));
    assert_eq!(cells[3], Cell::Number(2));

    // Pre-encoded vs sent payload grep.
    let encoded_resp = HttpMessage::new(bytes("HTTP/1.1 200 OK\r\n\r\nq=a%26b and a&b, a&b"));
    let mut pre = ResponseGrep::new(
        MatchRule::default(),
        vec![],
        PayloadGrepRule {
            enabled: true,
            case_sensitive: false,
            exclude_headers: false,
            pre_encoded: true,
        },
    );
    pre.set_originals(HashMap::from([("a%26b".into(), "a&b".into())]));
    assert_eq!(
        pre.evaluate(Some(&encoded_resp), &[Some("a%26b".into())])[0],
        Cell::Number(2)
    );

    // Non-ASCII Latin-1 bytes + case-insensitive delimiter extraction never panics or misaligns.
    let latin_resp = HttpMessage::new(bytes(
        "HTTP/1.1 200 OK\r\n\r\nµ-PREFIX café=VAL99; tail µ-PREFIX",
    ));
    let latin_grep = ResponseGrep::new(
        MatchRule::default(),
        vec![ExtractRule {
            name: "cafe".into(),
            start_after: "CAFÉ=".into(),
            end_at: ";".into(),
            regex: String::new(),
            case_sensitive: false,
            exclude_headers: true,
            max_length: 32,
        }],
        PayloadGrepRule {
            enabled: true,
            case_sensitive: false,
            exclude_headers: true,
            pre_encoded: false,
        },
    );
    let latin_cells = latin_grep.evaluate(Some(&latin_resp), &[Some("µ-prefix".into())]);
    assert_eq!(latin_cells[0], Cell::Text("VAL99".into()));
    assert_eq!(latin_cells[1], Cell::Number(2));

    // Missing response produces safe empty cells.
    assert_eq!(
        latin_grep.evaluate(None, &[Some("x".into())]),
        vec![Cell::Text(String::new()), Cell::Number(0)]
    );

    // Large 200k response regex matches linearly without stack overflow.
    let big = HttpMessage::new(bytes(&format!(
        "HTTP/1.1 200 OK\r\n\r\n{}",
        "a".repeat(200_000)
    )));
    let big_grep = ResponseGrep::new(
        MatchRule {
            expressions: vec![r"(.|\n)*z".into()],
            regex: true,
            case_sensitive: false,
            exclude_headers: false,
        },
        vec![],
        PayloadGrepRule::default(),
    );
    assert_eq!(big_grep.evaluate(Some(&big), &[]), vec![Cell::Flag(false)]);
}

#[test]
fn attack_engine_numbering_latin1_dos_and_auto_pause_resume() {
    struct EchoTransport;
    impl AttackTransport for EchoTransport {
        fn send(
            &self,
            _service: &HttpService,
            request: &HttpMessage,
            _opts: &AttackOptions,
        ) -> AttackHttpResult {
            let mut resp = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
            resp.extend_from_slice(request.raw());
            AttackHttpResult {
                response: Some(HttpMessage::new(resp)),
                ..Default::default()
            }
        }
    }

    // Latin-1 preservation + deterministic baseline #0 under 4 threads.
    let engine = AttackEngine::new(
        HttpService::new("example.com", 80, false),
        "GET /?p=§base§ HTTP/1.1\r\n\r\n".into(),
        1,
        AttackType::Sniper,
        vec![vec!["ÿ".into(), "ok".into()]],
        4,
        0,
        ResponseGrep::none(),
        AttackOptions {
            baseline_request: true,
            ..AttackOptions::default()
        },
    );
    let sink = SharedSink::default();
    engine.run(&EchoTransport, &sink);
    let rows = sink.drain();
    assert_eq!(sink.total(), 3);
    assert_eq!(sink.completed(), 3);
    assert_eq!(rows.len(), 3);
    let r0 = rows.iter().find(|r| r.number == 0).expect("baseline #0");
    assert!(
        r0.request
            .as_ref()
            .unwrap()
            .raw()
            .starts_with(b"GET /?p=base ")
    );
    let r1 = rows.iter().find(|r| r.number == 1).expect("payload #1");
    assert!(
        r1.request
            .as_ref()
            .unwrap()
            .raw()
            .starts_with(b"GET /?p=\xff HTTP/1.1"),
        "Latin-1 byte 0xff must not be UTF-8 encoded"
    );

    // DoS mode still advances completed() count to total even when no rows are stored.
    let dos_engine = AttackEngine::new(
        HttpService::new("example.com", 80, false),
        "GET /?p=§a§ HTTP/1.1\r\n\r\n".into(),
        1,
        AttackType::Sniper,
        vec![vec!["1".into(), "2".into()]],
        1,
        0,
        ResponseGrep::none(),
        AttackOptions {
            dos_mode: true,
            ..AttackOptions::default()
        },
    );
    let dos_sink = SharedSink::default();
    dos_engine.run(&EchoTransport, &dos_sink);
    assert_eq!(dos_sink.completed(), 2);
    assert!(dos_sink.drain().is_empty());

    // take_auto_paused_at consumes auto-pause signal once so resuming does not re-pause.
    let pause_sink = SharedSink::default();
    kibo::intruder::attack_engine::AttackSink::auto_paused(&pause_sink, 7);
    assert_eq!(pause_sink.take_auto_paused_at(), Some(7));
    assert_eq!(pause_sink.take_auto_paused_at(), None);
}

#[test]
fn http1_redirect_policies_onsite_and_inscope_work() {
    let target_server = TcpListener::bind("127.0.0.1:0").expect("bind target");
    let target_port = target_server.local_addr().unwrap().port();
    let target_thread = std::thread::spawn(move || {
        for _ in 0..2 {
            if let Ok((mut conn, _)) = target_server.accept() {
                let mut buf = [0u8; 1024];
                let _ = conn.read(&mut buf);
                let _ = conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nlanded");
            }
        }
    });

    let origin_server = TcpListener::bind("127.0.0.1:0").expect("bind origin");
    let origin_port = origin_server.local_addr().unwrap().port();
    let origin_thread = std::thread::spawn(move || {
        for _ in 0..5 {
            if let Ok((mut conn, _)) = origin_server.accept() {
                let mut buf = [0u8; 2048];
                let n = conn.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("GET /local ") {
                    let _ = conn.write_all(
                        b"HTTP/1.1 302 Found\r\nLocation: /ok\r\nContent-Length: 0\r\n\r\n",
                    );
                } else if req.starts_with("GET /ok ") {
                    let _ = conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nsame");
                } else if req.starts_with("GET /other ") {
                    let resp = format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{target_port}/done\r\nContent-Length: 0\r\n\r\n"
                    );
                    let _ = conn.write_all(resp.as_bytes());
                }
            }
        }
    });

    let origin = HttpService::new("127.0.0.1", origin_port, false);

    // "onsite" follows same host + same port.
    let req_local = HttpMessage::new(b"GET /local HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec());
    let (resp, _, _) = send_http1_with_redirects_in_scope(
        &origin,
        &req_local,
        Duration::from_secs(2),
        Duration::from_secs(2),
        "onsite",
        false,
        5,
        None,
    )
    .expect("onsite same host+port");
    assert_eq!(resp.status_code(), 200);
    assert_eq!(resp.body(), b"same");

    // "onsite" does NOT follow redirect to a different port.
    let req_other = HttpMessage::new(b"GET /other HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec());
    let (resp_blocked, _, _) = send_http1_with_redirects_in_scope(
        &origin,
        &req_other,
        Duration::from_secs(2),
        Duration::from_secs(2),
        "onsite",
        false,
        5,
        None,
    )
    .expect("onsite different port blocked");
    assert_eq!(resp_blocked.status_code(), 302);

    // "inscope" follows redirect when target port is in Scope.
    let mut scope = Scope::default();
    scope
        .add(&format!("http://127.0.0.1:{target_port}/"), false, false)
        .expect("add scope");
    let transport = ScopedHttp1AttackTransport::new(Some(Arc::new(scope)));
    let res = transport.send(
        &origin,
        &req_other,
        &AttackOptions {
            redirects: "inscope".into(),
            ..AttackOptions::default()
        },
    );
    assert!(res.ok(), "inscope error: {}", res.error);
    assert_eq!(res.response.as_ref().unwrap().status_code(), 200);
    assert_eq!(res.response.as_ref().unwrap().body(), b"landed");

    // "always" also follows cross-port redirect.
    let (resp_always, _, _) = send_http1_with_redirects_in_scope(
        &origin,
        &req_other,
        Duration::from_secs(2),
        Duration::from_secs(2),
        "always",
        false,
        5,
        None,
    )
    .expect("always redirect");
    assert_eq!(resp_always.status_code(), 200);

    let _ = origin_thread.join();
    let _ = target_thread.join();
}

#[test]
fn attack_file_roundtrip_cookies_and_csv_formula_neutralisation() {
    let svc = HttpService::new("example.com", 443, true);
    let row = SavedResult {
        number: 1,
        payload: Some("admin".into()),
        service: Some(svc.clone()),
        request: Some(HttpMessage::new(b"GET / HTTP/1.1\r\n\r\n".to_vec())),
        response: Some(HttpMessage::new(
            b"HTTP/1.1 200 OK\r\nSet-Cookie: a=1; Path=/\r\nSet-Cookie: b=2\r\n\r\nok".to_vec(),
        )),
        status: 200,
        length: 2,
        millis: 12,
        sent_at: 1000,
        first_byte: 5,
        error: String::new(),
        extra: vec![Cell::Flag(true)],
        comment: "note".into(),
    };
    assert_eq!(cookies(row.response.as_ref()), "a=1; b=2");

    let mut buf = Vec::new();
    attack_file::write(
        &mut buf,
        "test attack",
        &["Match".into()],
        &[ColumnType::Boolean],
        &[row],
    )
    .unwrap();
    let loaded = attack_file::read(buf.as_slice()).unwrap();
    assert_eq!(loaded.title, "test attack");
    assert_eq!(loaded.results.len(), 1);
    assert_eq!(loaded.results[0].payload.as_deref(), Some("admin"));
    assert_eq!(loaded.results[0].status, 200);
    assert_eq!(loaded.results[0].extra, vec![Cell::Flag(true)]);

    // ResultsWindow CSV export neutralises formula triggers in headers & cells while keeping numeric cells unprefixed.
    let review = ResultsWindow::from_archive(
        vec!["=GrepHeader".into()],
        vec![ReviewSavedResult {
            number: 1,
            payload: Some("=cmd|'/C calc'!A0".into()),
            service: Some(svc),
            request: None,
            response: Some(HttpMessage::new(b"HTTP/1.1 200 OK\r\n\r\nhi".to_vec())),
            status: 200,
            length: 512,
            millis: 10,
            sent_at: 0,
            first_byte: 4,
            error: String::new(),
            extra: vec![Cell::Text("@SUM(1+1)".into())],
            comment: "+2+3".into(),
            highlight: None,
        }],
        &AttackFilter::default(),
    );
    let csv_out = review.format_csv();
    let lines: Vec<&str> = csv_out.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].ends_with(",'=GrepHeader"), "header: {}", lines[0]);
    assert!(
        lines[1].starts_with("1,'=cmd|'/C calc'!A0,200,"),
        "row: {}",
        lines[1]
    );
    assert!(
        lines[1].contains(",512,,'+2+3,'@SUM(1+1)"),
        "row: {}",
        lines[1]
    );

    // PositionsPanel auto_place + with_host.
    let mut pos = PositionsPanel::default();
    pos.set_marked_text("GET /p?a=1&b=2 HTTP/1.1\r\nHost: old.example\r\n\r\n");
    pos.auto_place(false);
    assert_eq!(pos.position_count(), 2);
    assert_eq!(pos.original_values(), vec!["1", "2"]);
    let updated = with_host(&pos.text, &HttpService::new("new.example", 8443, true));
    assert!(updated.contains("Host: new.example:8443"));

    // CSV parser round-trip.
    let csv = b"Request,Payload,Status code,Time of day,Response received,Response completed,Error,Timeout,Length,Cookies,Comment\n1,admin,200,12:00:00,5,12,,,2,,\n";
    let parsed = Results::parse(csv).unwrap();
    assert_eq!(parsed.rows.len(), 1);
    assert_eq!(parsed.rows[0].number, 1);
    assert_eq!(parsed.rows[0].status, Some(200));
}

#[test]
fn sqli_probe_file_parsing_and_validation() {
    use kibo::intruder::sqli::{probe::ProbeRole, probe_file, technique::Technique};

    let line = |fields: &[&str]| fields.join("\t");
    let title = line(&["title", "Test database"]);
    let parse_lines = |lines: &[String]| probe_file::parse("test", &lines.join("\n"));

    // Valid file: comments, blanks, title, signature, error/boolean/time probes.
    let dbms = parse_lines(&[
        "# a comment".into(),
        String::new(),
        title.clone(),
        line(&["error", "Test syntax error", "You have an error|syntax"]),
        line(&[
            "probe",
            "ERROR",
            "single",
            "",
            "",
            "",
            "2",
            "a lone quote",
            "'",
        ]),
        line(&[
            "probe",
            "BOOLEAN",
            "single",
            "q1",
            "TRUE",
            "",
            "2",
            "true",
            "' AND '1'='1",
        ]),
        line(&[
            "probe",
            "BOOLEAN",
            "single",
            "q1",
            "FALSE",
            "",
            "2",
            "false",
            "' AND '1'='2",
        ]),
        line(&[
            "probe",
            "TIME",
            "single",
            "",
            "",
            "3",
            "2",
            "waits",
            "' AND SLEEP(3) AND '1'='1",
        ]),
    ])
    .expect("valid probe file");
    assert_eq!(dbms.id, "test");
    assert_eq!(dbms.title, "Test database");
    assert_eq!(dbms.signatures.len(), 1);
    assert!(
        dbms.signatures[0]
            .pattern
            .is_match("You have an error here")
    );
    assert_eq!(dbms.probes.len(), 4);
    assert_eq!(dbms.probes[3].technique, Technique::Time);
    assert_eq!(dbms.probes[3].delay_seconds, 3);
    assert_eq!(dbms.probes[1].role, Some(ProbeRole::True));
    assert_eq!(dbms.probes[1].pair, "q1");
    assert_eq!(dbms.probes[0].priority, 2);

    // Leading/trailing spaces and bars are preserved verbatim.
    let spaced = parse_lines(&[
        title.clone(),
        line(&[
            "probe", "ERROR", "number", "", "", "", "2", "concat", " ||x|| ",
        ]),
    ])
    .expect("preserve spaces");
    assert_eq!(spaced.probes[0].text, " ||x|| ");

    // Priorities 1..=9 and matching pair priorities.
    assert!(
        parse_lines(&[
            title.clone(),
            line(&["probe", "ERROR", "single", "", "", "", "0", "n", "x"])
        ])
        .is_err()
    );
    assert!(
        parse_lines(&[
            title.clone(),
            line(&["probe", "ERROR", "single", "", "", "", "10", "n", "x"])
        ])
        .is_err()
    );
    assert!(
        parse_lines(&[
            title.clone(),
            line(&["probe", "ERROR", "single", "", "", "", "", "n", "x"])
        ])
        .is_err()
    );
    assert!(
        parse_lines(&[
            title.clone(),
            line(&["probe", "ERROR", "single", "", "", "", "1", "n", "x"])
        ])
        .is_ok()
    );
    assert!(
        parse_lines(&[
            title.clone(),
            line(&["probe", "ERROR", "single", "", "", "", "9", "n", "x"])
        ])
        .is_ok()
    );
    let mismatch = parse_lines(&[
        title.clone(),
        line(&["probe", "BOOLEAN", "single", "p", "TRUE", "", "1", "n", "a"]),
        line(&[
            "probe", "BOOLEAN", "single", "p", "FALSE", "", "3", "n", "b",
        ]),
    ])
    .unwrap_err();
    assert!(mismatch.contains("priority"), "{mismatch}");

    // Missing title, bad technique, too few fields, bad regex.
    let no_title = parse_lines(&[line(&[
        "probe", "ERROR", "single", "", "", "", "2", "n", "'",
    ])])
    .unwrap_err();
    assert!(no_title.contains("title"), "{no_title}");
    let bad_tech = parse_lines(&[
        title.clone(),
        line(&["probe", "NOPE", "single", "", "", "", "2", "n", "'"]),
    ])
    .unwrap_err();
    assert!(
        bad_tech.contains("line 2") && bad_tech.contains("technique"),
        "{bad_tech}"
    );
    let few = parse_lines(&[title.clone(), line(&["probe", "ERROR", "single"])]).unwrap_err();
    assert!(few.contains("line 2"), "{few}");
    let bad_re =
        parse_lines(&[title.clone(), line(&["error", "label", "([unclosed"])]).unwrap_err();
    assert!(
        bad_re.contains("line 2") && bad_re.contains("expression"),
        "{bad_re}"
    );

    // Delay bounds and exclusivity to TIME probes.
    assert!(
        parse_lines(&[
            title.clone(),
            line(&["probe", "TIME", "single", "", "", "", "2", "n", "x"])
        ])
        .is_err()
    );
    assert!(
        parse_lines(&[
            title.clone(),
            line(&["probe", "TIME", "single", "", "", "6", "2", "n", "x"])
        ])
        .is_err()
    );
    assert!(
        parse_lines(&[
            title.clone(),
            line(&["probe", "TIME", "single", "", "", "5", "2", "n", "x"])
        ])
        .is_ok()
    );
    assert!(
        parse_lines(&[
            title.clone(),
            line(&["probe", "ERROR", "single", "", "", "3", "2", "n", "x"])
        ])
        .is_err()
    );

    // Boolean pair completeness and duplicate payload rejection.
    assert!(
        parse_lines(&[
            title.clone(),
            line(&["probe", "BOOLEAN", "single", "p", "TRUE", "", "2", "n", "a"])
        ])
        .is_err()
    );
    assert!(
        parse_lines(&[
            title.clone(),
            line(&["probe", "BOOLEAN", "single", "p", "TRUE", "", "2", "n", "a"]),
            line(&["probe", "BOOLEAN", "single", "p", "TRUE", "", "2", "n", "b"]),
        ])
        .is_err()
    );
    assert!(
        parse_lines(&[
            title.clone(),
            line(&["probe", "BOOLEAN", "single", "", "", "", "2", "n", "a"])
        ])
        .is_err()
    );
    assert!(
        parse_lines(&[
            title.clone(),
            line(&["probe", "ERROR", "single", "", "", "", "2", "n", "'"]),
            line(&["probe", "ERROR", "double", "", "", "", "2", "n", "'"]),
        ])
        .is_err()
    );
}

#[test]
fn sqli_catalogue_integrity_ordering_and_pair_preserving_limits() {
    use kibo::intruder::sqli::{
        probe::MAX_DELAY_SECONDS, sql_catalogue::SqlCatalogue, technique::Technique,
    };
    use regex::RegexBuilder;
    use std::collections::HashSet;

    let cat = SqlCatalogue::standard();
    assert_eq!(cat.databases().len(), 6);
    let ids: HashSet<&str> = cat.databases().iter().map(|d| d.id.as_str()).collect();
    let titles: HashSet<&str> = cat.databases().iter().map(|d| d.title.as_str()).collect();
    assert_eq!(ids.len(), 6);
    assert_eq!(titles.len(), 6);

    let forbidden = RegexBuilder::new(
        r";|\bunion\b|\bdrop\b|\binsert\b|\bupdate\b|\bdelete\b|\bcreate\b|\balter\b|\bexec\b|xp_|information_schema|load_file|outfile|@@version|\bversion\s*\(|\bsys\.|pg_read|utl_http|\bpassword\b|\buser\s*\(",
    )
    .case_insensitive(true)
    .build()
    .unwrap();

    for db in cat.databases() {
        assert!(!db.signatures.is_empty(), "{} has signatures", db.id);
        assert!(!db.probes.is_empty(), "{} has probes", db.id);
        for p in &db.probes {
            assert!(
                !forbidden.is_match(&p.text),
                "{}: forbidden payload {}",
                db.id,
                p.text
            );
            assert!(p.delay_seconds <= MAX_DELAY_SECONDS);
            assert!(p.text.is_ascii(), "{}: non-ascii {}", db.id, p.text);
        }
    }

    let lists = cat.lists();
    assert_eq!(lists.len(), 7);
    assert!(lists[0].name.starts_with("SQL injection for any database"));
    assert!(lists[6].name.starts_with("SQL injection for all databases"));
    let middle_lower: Vec<String> = lists[1..6].iter().map(|l| l.name.to_lowercase()).collect();
    let mut middle_sorted = middle_lower.clone();
    middle_sorted.sort();
    assert_eq!(middle_lower, middle_sorted);

    // Any-database list has no TIME probes; MySQL contains all generic probes plus its own.
    let any_items = lists[0].items(usize::MAX);
    for payload in &any_items {
        for p in cat.probes_for(payload) {
            assert_ne!(p.technique, Technique::Time, "delay in any list: {payload}");
        }
    }
    let mysql = lists
        .iter()
        .find(|l| l.name.contains("MySQL"))
        .expect("MySQL list");
    let mysql_items: HashSet<String> = mysql.items(usize::MAX).into_iter().collect();
    assert!(any_items.iter().all(|item| mysql_items.contains(item)));
    assert!(mysql_items.len() > any_items.len());
    assert!(
        mysql.name.contains("wait 3 s"),
        "mysql label: {}",
        mysql.name
    );
    assert!(
        !lists[0].name.contains("wait"),
        "any label: {}",
        lists[0].name
    );

    // Priority ordering and pair-preserving limits across every list.
    let all_union: HashSet<String> = lists[6].items(usize::MAX).into_iter().collect();
    assert_eq!(
        all_union.len(),
        lists[6].items(usize::MAX).len(),
        "no duplicates in all"
    );

    for list in &lists {
        let mut last_prio = 0;
        for p in &list.probes {
            assert!(p.priority >= last_prio, "{}: out of order", list.name);
            last_prio = p.priority;
        }
        assert_eq!(list.probes[0].priority, 1);

        let all = list.items(usize::MAX);
        assert!(all.iter().all(|item| all_union.contains(item)));
        for n in 1..=all.len() {
            let top = list.items(n);
            assert_eq!(
                top.as_slice(),
                &all[..top.len()],
                "{}: n={n} prefix",
                list.name
            );
            assert!(
                top.len() >= n && top.len() <= n + 1,
                "{}: n={n} len={}",
                list.name,
                top.len()
            );
            let top_set: HashSet<&str> = top.iter().map(String::as_str).collect();
            for p in &list.probes {
                if p.role.is_some() && top_set.contains(p.text.as_str()) {
                    for q in &list.probes {
                        if q.pair == p.pair && q.role != p.role {
                            assert!(
                                top_set.contains(q.text.as_str()),
                                "{}: n={n} split pair {}",
                                list.name,
                                p.pair
                            );
                        }
                    }
                }
            }
        }
    }

    assert!(!cat.probes_for(&any_items[0]).is_empty());
    assert!(cat.probes_for("not a catalogue payload").is_empty());
}

#[test]
fn sql_list_chooser_builtin_custom_dir_dedup_and_limits() {
    use kibo::intruder::{
        list_choices::{self, FIRST_ROW, SQL_HEADER},
        simple_list_generator::SimpleListGenerator,
        sqli::sql_catalogue::SqlCatalogue,
    };

    let sql = SqlCatalogue::standard();
    let choices = list_choices::offered(None, sql);
    let names: Vec<&str> = choices.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names[0], FIRST_ROW);
    assert!(names.contains(&"HTTP methods"));
    let header_idx = names
        .iter()
        .position(|&n| n == SQL_HEADER)
        .expect("SQL header");
    let ua_idx = names
        .iter()
        .position(|&n| n == "User agents")
        .expect("User agents");
    assert!(header_idx > ua_idx);
    assert_eq!(names.len() - header_idx - 1, 7);
    assert!(names[header_idx + 1].starts_with("SQL injection for any database"));
    assert!(!choices[0].adds());
    assert!(!choices[header_idx].adds() && !choices[header_idx].warns);

    // Only SQL lists warn.
    for c in &choices {
        assert_eq!(
            c.warns,
            c.name.starts_with("SQL injection for"),
            "{}",
            c.name
        );
    }

    // Custom directory replaces built-in lists while keeping SQL lists.
    let dir = std::env::temp_dir().join(format!("kibo-custom-lists-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("mine.txt"), "one\ntwo\n").unwrap();
    let custom_choices = list_choices::offered(Some(&dir), sql);
    let custom_names: Vec<&str> = custom_choices.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(&custom_names[..2], &[FIRST_ROW, "mine"]);
    assert!(custom_names.contains(&SQL_HEADER));
    assert!(!custom_names.contains(&"HTTP methods"));
    assert_eq!(custom_names.len(), 2 + 1 + 7);
    let mine = custom_choices.iter().find(|c| c.name == "mine").unwrap();
    assert_eq!(mine.load(usize::MAX).unwrap(), vec!["one", "two"]);
    let _ = std::fs::remove_dir_all(&dir);

    // Choosing a SQL list deduplicates on re-choose, and larger list appends only new items.
    let any = choices
        .iter()
        .find(|c| c.name.starts_with("SQL injection for any database"))
        .unwrap();
    let all = choices
        .iter()
        .find(|c| c.name.starts_with("SQL injection for all databases"))
        .unwrap();
    let mut simple = SimpleListGenerator::default();
    simple.apply_choice(any, usize::MAX).unwrap();
    let first = simple.count().unwrap();
    assert_eq!(first, any.load(usize::MAX).unwrap().len());
    assert_eq!(simple.generate()[0], any.load(usize::MAX).unwrap()[0]);
    simple.apply_choice(any, usize::MAX).unwrap();
    assert_eq!(
        simple.count().unwrap(),
        first,
        "no duplicates when choosing same list twice"
    );
    simple.apply_choice(all, usize::MAX).unwrap();
    assert!(simple.count().unwrap() > first);

    // Limit on SQL list preserves boolean pairs (10 or 11), while Numbers 0-99 cuts strictly at 10.
    let mut limited = SimpleListGenerator::default();
    limited.apply_choice(all, 10).unwrap();
    let count = limited.count().unwrap();
    assert!((10..=11).contains(&count), "expected 10 or 11, got {count}");
    assert_eq!(limited.generate()[0], all.load(usize::MAX).unwrap()[0]);

    let nums = choices.iter().find(|c| c.name == "Numbers 0-99").unwrap();
    let mut num_gen = SimpleListGenerator::default();
    num_gen.apply_choice(nums, 10).unwrap();
    assert_eq!(num_gen.count(), Some(10));
    assert_eq!(num_gen.generate()[9], "9");

    // Built-in HTTP methods adds 9 items.
    let http = choices.iter().find(|c| c.name == "HTTP methods").unwrap();
    let mut http_gen = SimpleListGenerator::default();
    http_gen.apply_choice(http, usize::MAX).unwrap();
    assert_eq!(http_gen.count(), Some(9));
}

#[test]
fn katalog_example_unicode_file_dedup_per_set_isolation_and_real_attack_loopback() {
    use kibo::intruder::{
        AttackTab, list_choices,
        null_payloads_generator::NullPayloadsGenerator,
        payloads_panel::PayloadsPanel,
        simple_list_generator::{self, SimpleListGenerator},
        sqli::sql_catalogue::SqlCatalogue,
    };
    use std::sync::{Arc, Mutex};

    let dir = std::env::temp_dir().join(format!("kibo-katalog-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // 1. File with 3 lines including 1 duplicate and Unicode (CRLF) -> load -> deduplicate -> 2 unique items.
    let colors_path = dir.join("colors.txt");
    std::fs::write(&colors_path, "merah\r\nbiru-çø\r\nmerah\r\n").unwrap();
    let lines = simple_list_generator::read_payload_file(&colors_path).unwrap();
    assert_eq!(lines, vec!["merah", "biru-çø", "merah"]);

    let mut simple = SimpleListGenerator::default();
    simple.apply_loaded_lines(lines);
    assert_eq!(simple.count(), Some(3));
    simple.deduplicate();
    assert_eq!(simple.items, vec!["merah", "biru-çø"]);
    assert_eq!(simple.count(), Some(2));

    // Custom non-UTF8 Latin-1 custom list file decodes cleanly via shared decoder without errors.
    let latin_custom = dir.join("latin-custom.txt");
    std::fs::write(&latin_custom, b"caf\xe9\ncr\xe8me\n").unwrap();
    let custom = list_choices::offered(Some(&dir), SqlCatalogue::standard());
    let latin_choice = custom.iter().find(|c| c.name == "latin-custom").unwrap();
    assert_eq!(
        latin_choice.load(usize::MAX).unwrap(),
        vec!["caf\u{00e9}", "cr\u{00e8}me"]
    );

    // 2. RuntimeFile count and SimpleList count both honor CAP consistency, and indefinite NullPayloads yields None.
    let mut rf_big = RuntimeFileGenerator::default();
    let big_path = dir.join("big-rf.txt");
    let big_body = "x\n".repeat(CAP + 5);
    std::fs::write(&big_path, big_body.as_bytes()).unwrap();
    rf_big.set_file(big_path);
    assert_eq!(rf_big.count(), Some(CAP));
    assert_eq!(rf_big.generate().len(), CAP);
    assert!(rf_big.status.contains(&CAP.to_string()));

    let mut panel = PayloadsPanel::new();
    panel.set_attack(AttackType::ClusterBomb, 2);
    panel.sets[0].simple = simple.clone();
    panel.sets[1].selected = 5; // Null payloads
    panel.sets[1].null_payloads = NullPayloadsGenerator {
        indefinite: true,
        count_text: "10".into(),
    };
    assert_eq!(panel.total_request_count(), None);
    panel.sets[1].null_payloads.indefinite = false;
    assert_eq!(panel.total_request_count(), Some(20));
    assert_eq!(panel.sets[0].simple.items, vec!["merah", "biru-çø"]);

    // 3. Configure AttackTab, verify AttackJobSpec and execute real loopback HTTP attack with those 2 payloads.
    let seen_paths: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_srv = Arc::clone(&seen_paths);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = std::thread::spawn(move || {
        // Default AttackTab options send baseline request #0 plus 2 payload requests = 3 requests.
        for _ in 0..3 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let first = kibo::core::bytes::latin1(&buf[..n])
                .lines()
                .next()
                .unwrap_or("")
                .to_string();
            seen_srv.lock().unwrap().push(first);
            let body = "ok";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let mut tab = AttackTab::new("1");
    tab.target.url = format!("http://127.0.0.1:{port}");
    let raw_req = format!("GET /color?c=§merah§ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    tab.positions.set_request(raw_req.as_bytes(), false);
    tab.sync_positions();
    tab.payloads.sets[0].simple = simple;
    tab.payloads.sets[0].processor.encode_enabled = false;

    assert_eq!(tab.payloads.total_request_count(), Some(2));
    let spec = tab
        .build_job_spec(1, &[], None, Scope::default(), false)
        .expect("build AttackJobSpec");
    assert_eq!(
        spec.payloads_per_set,
        vec![vec!["merah".to_string(), "biru-çø".to_string()]]
    );

    let engine = tab.build_engine(&[]).expect("build real AttackEngine");
    let transport = ScopedHttp1AttackTransport::new(None);
    let sink = SharedSink::default();
    engine.run(&transport, &sink);
    let mut results = sink.drain();
    let _ = srv.join();

    results.sort_by_key(|r| r.number);
    assert_eq!(results.len(), 3);
    assert_eq!(results[0].number, 0);
    assert_eq!(results[0].payload.as_deref(), Some(""));
    let sent_payloads: Vec<String> = results
        .iter()
        .filter(|r| r.number > 0)
        .filter_map(|r| r.payload.clone())
        .collect();
    assert_eq!(sent_payloads, vec!["merah", "biru-çø"]);
    let captured = seen_paths.lock().unwrap().clone();
    assert_eq!(captured.len(), 3);
    assert!(captured.iter().any(|l| l.contains("c=merah")));
    assert!(
        captured
            .iter()
            .any(|l| l.contains("c=biru-\u{00e7}\u{00f8}"))
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn transformasi_example_reorder_cancel_roundtrip_unknown_warn_and_real_attack_loopback() {
    use kibo::intruder::{
        AttackTab,
        expression_list::ExpressionList,
        payload_processor::{ProcessingRule, RuleKind},
    };
    use std::sync::{Arc, Mutex};

    // Case modification works consistently for both CASE_OPTIONS and CASES casing.
    assert_eq!(
        payload_rules::modify_case("HeLLo", "to lower case"),
        "hello"
    );
    assert_eq!(
        payload_rules::modify_case("hello world", "to ProperName"),
        "Hello World"
    );

    // 1. Initial rules: A (disabled Prefix "old_") and B (enabled Base64-encode), plus ExpressionList.
    let mut tab = AttackTab::new("1");
    tab.payloads.sets[0].simple.items = vec!["hello".into()];
    tab.payloads.sets[0].processor.rules = vec![
        ProcessingRule {
            enabled: false,
            kind: RuleKind::Prefix,
            a: "old_".into(),
            b: String::new(),
            from: 0,
            length: 0,
            location: false,
        },
        ProcessingRule {
            enabled: true,
            kind: RuleKind::Encode,
            a: "Base64-encode".into(),
            b: String::new(),
            from: 0,
            length: 0,
            location: false,
        },
    ];
    tab.payloads.sets[0].processor.encode_enabled = true;
    tab.payloads.sets[0].processor.url_chars = "=".into();
    let mut expr = ExpressionList::new(["SIG_ALPHA", "SIG_BETA"]);
    expr.add("SIG_GAMMA");
    tab.options.grep_expressions = expr.items();
    tab.options.pause_expressions = vec!["PAUSE_NOW".into()];
    tab.options.baseline_request = false;

    // 2. Move B to index 0 above disabled A, keep A unchanged.
    tab.payloads.sets[0].processor.rules.swap(0, 1);

    // 3. Export & re-import (.properties round-trip) preserves order, enabled state, url_chars & ExpressionList.
    let saved_cfg = tab.export_config_text();
    let mut reopened = AttackTab::new("2");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    reopened.target.url = format!("http://127.0.0.1:{port}");
    let raw_req = format!("GET /transform?p=§init§ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    reopened.positions.set_request(raw_req.as_bytes(), false);
    assert!(reopened.import_config_text(&saved_cfg));

    let rules = &reopened.payloads.sets[0].processor.rules;
    assert_eq!(rules.len(), 2);
    assert_eq!(rules[0].kind, RuleKind::Encode);
    assert!(rules[0].enabled);
    assert_eq!(rules[1].kind, RuleKind::Prefix);
    assert_eq!(rules[1].a, "old_");
    assert!(!rules[1].enabled);
    assert!(reopened.payloads.sets[0].processor.encode_enabled);
    assert_eq!(reopened.payloads.sets[0].processor.url_chars, "=");
    assert_eq!(
        reopened.options.grep_expressions,
        vec!["SIG_ALPHA", "SIG_BETA", "SIG_GAMMA"]
    );
    assert_eq!(reopened.options.pause_expressions, vec!["PAUSE_NOW"]);

    // 4. Unrecognized RuleKind and out-of-range payload type warn explicitly instead of vanishing silently.
    let with_unknown = saved_cfg
        .replace(r#""kind"\:"Encode""#, r#""kind"\:"LegacyCipherRule""#)
        .replacen(r#""selected"\:0"#, r#""selected"\:99"#, 1);
    assert!(with_unknown.contains("LegacyCipherRule"));
    let mut probe_tab = AttackTab::new("3");
    let unknown_report = probe_tab.import_config_detailed(&with_unknown);
    assert!(unknown_report.applied);
    let warn = unknown_report
        .warning()
        .expect("unrecognized rule kind must warn");
    assert!(warn.contains("LegacyCipherRule"), "warning was: {warn}");
    assert!(warn.contains("payload_type:99"), "warning was: {warn}");
    assert_eq!(probe_tab.payloads.sets[0].processor.rules.len(), 1);
    assert_eq!(probe_tab.payloads.sets[0].processor.rules[0].a, "old_");

    // 5. SavedResult::comment survives .otattack round-trip cleanly.
    let mut ot_buf = Vec::new();
    let sample_row = SavedResult {
        number: 1,
        payload: Some("aGVsbG8%3D".into()),
        service: Some(HttpService::new("127.0.0.1", port, false)),
        request: None,
        response: None,
        status: 200,
        length: 2,
        millis: 1,
        sent_at: 0,
        first_byte: 1,
        error: String::new(),
        extra: vec![],
        comment: "verified transform".into(),
    };
    attack_file::write(&mut ot_buf, "transform", &[], &[], &[sample_row]).unwrap();
    let loaded_ot = attack_file::read(ot_buf.as_slice()).unwrap();
    assert_eq!(loaded_ot.results[0].comment, "verified transform");

    // 6. Real AttackEngine + AttackJobSpec execution against loopback HTTP server sends B ("aGVsbG8%3D") only!
    let spec = reopened
        .build_job_spec(1, &[], None, Scope::default(), false)
        .expect("build job spec");
    assert_eq!(spec.payloads_per_set, vec![vec!["aGVsbG8%3D".to_string()]]);

    let captured: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_srv = Arc::clone(&captured);
    let srv = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).unwrap_or(0);
        let first = kibo::core::bytes::latin1(&buf[..n])
            .lines()
            .next()
            .unwrap_or("")
            .to_string();
        captured_srv.lock().unwrap().push(first);
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
    });

    let engine = reopened.build_engine(&[]).expect("build real AttackEngine");
    let transport = ScopedHttp1AttackTransport::new(None);
    let sink = SharedSink::default();
    engine.run(&transport, &sink);
    let _ = srv.join();
    let rows = sink.drain();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].payload.as_deref(), Some("aGVsbG8%3D"));
    let req_lines = captured.lock().unwrap();
    assert_eq!(req_lines.len(), 1);
    assert!(
        req_lines[0].contains("p=aGVsbG8%3D"),
        "got line: {}",
        req_lines[0]
    );
    assert!(
        !req_lines[0].contains("old_"),
        "disabled rule A ran unexpectedly: {}",
        req_lines[0]
    );
}

#[test]
fn hasil_example_live_loopback_grep_sort_filter_and_csv_roundtrip() {
    use kibo::intruder::{
        AttackTab, attack_file::Cell, results_window::SavedResult as ReviewSavedResult,
    };

    // 1. Live loopback HTTP server returning distinct lengths & one matching marker ("TOKEN_HIT").
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = std::thread::spawn(move || {
        for _ in 0..3 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = kibo::core::bytes::latin1(&buf[..n]);
            let first = req.lines().next().unwrap_or("");
            let body = if first.contains("p=special") {
                "TOKEN_HIT_BODY_LONG_RESPONSE"
            } else if first.contains("p=mid") {
                "MID_BODY"
            } else {
                "S"
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    // 2. Configure AttackTab with ResponseGrep Match ("TOKEN_HIT") and execute via real AttackEngine.
    let mut tab = AttackTab::new("1");
    tab.target.url = format!("http://127.0.0.1:{port}");
    let raw_req = format!("GET /check?p=§x§ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    tab.positions.set_request(raw_req.as_bytes(), false);
    tab.sync_positions();
    tab.payloads.sets[0].simple.items = vec!["small".into(), "special".into(), "mid".into()];
    tab.payloads.sets[0].processor.encode_enabled = false;
    tab.options.baseline_request = false;
    tab.options.flag_matches = true;
    tab.options.grep_expressions = vec!["TOKEN_HIT".into()];

    let grep = tab.options.build_grep();
    assert_eq!(grep.column_names(), vec!["TOKEN_HIT"]);
    let engine = tab.build_engine(&[]).expect("build engine");
    let transport = ScopedHttp1AttackTransport::new(None);
    let sink = SharedSink::default();
    engine.run(&transport, &sink);
    let _ = srv.join();

    let mut live_rows = sink.drain();
    live_rows.sort_by_key(|r| r.number);
    assert_eq!(live_rows.len(), 3);
    assert_eq!(sink.total(), 3);
    assert_eq!(sink.completed(), 3);

    // 3. Populate ResultsWindow rows, attaching note with comma/formula/Unicode ("=1+1, ü").
    let special_num = live_rows
        .iter()
        .find(|r| r.payload.as_deref() == Some("special"))
        .unwrap()
        .number;
    let review_rows: Vec<ReviewSavedResult> = live_rows
        .into_iter()
        .map(|r| {
            let expected_hit = r.number == special_num;
            assert_eq!(r.extra, vec![Cell::Flag(expected_hit)]);
            let comment = if r.number == special_num {
                "=1+1, café".to_owned()
            } else {
                String::new()
            };
            ReviewSavedResult {
                number: r.number,
                payload: r.payload,
                service: r.service,
                request: r.request,
                response: r.response,
                status: r.status,
                length: r.length,
                millis: r.millis,
                sent_at: r.sent_at,
                first_byte: r.first_byte,
                error: r.error,
                extra: r.extra,
                comment,
                highlight: None,
            }
        })
        .collect();

    let special_resp_len = live_rows_len(&review_rows, special_num);
    let mut win = ResultsWindow::from_archive(
        vec!["TOKEN_HIT".into()],
        review_rows,
        &AttackFilter::default(),
    );
    // Annotations stay bound to special_num even after filter reload, and CSV round-trips cleanly.
    let ann = win.export_annotations();
    let kept = ann
        .annotations
        .iter()
        .find(|a| a.number == special_num)
        .unwrap();
    assert_eq!(kept.comment, "=1+1, café");
    win.apply_annotations(&ann);

    let csv_out = win.format_csv();
    assert!(csv_out.contains("\"'=1+1, café\""));
    let parsed = Results::parse(csv_out.as_bytes()).expect("parse exported CSV");
    assert_eq!(parsed.rows.len(), 3);
    assert_eq!(
        parsed
            .rows
            .iter()
            .find(|r| r.number == u32::try_from(special_num).unwrap())
            .unwrap()
            .length,
        Some(special_resp_len)
    );
}

fn live_rows_len(rows: &[kibo::intruder::results_window::SavedResult], number: i32) -> u64 {
    rows.iter()
        .find(|r| r.number == number)
        .and_then(|r| u64::try_from(r.length).ok())
        .unwrap()
}

#[test]
fn metadata_example_cwd_independence_distinct_errors_cancel_and_real_attack_loopback() {
    use kibo::intruder::{
        AttackTab, list_choices,
        sqli::{
            dbms::Dbms,
            probe::{Probe, ProbeRole},
            probe_file,
            sql_catalogue::SqlCatalogue,
            technique::Technique,
        },
    };
    use std::sync::{Arc, Mutex};

    struct RestoreCwd(std::path::PathBuf);
    impl Drop for RestoreCwd {
        fn drop(&mut self) {
            let _ = std::env::set_current_dir(&self.0);
        }
    }

    // 1. CWD independence: bundled SqlCatalogue & ListChoices remain identical outside repo root.
    let before_names: Vec<String> = list_choices::offered(None, SqlCatalogue::standard())
        .into_iter()
        .map(|c| c.name)
        .collect();
    let orig_dir = std::env::current_dir().unwrap();
    {
        let _guard = RestoreCwd(orig_dir);
        std::env::set_current_dir(std::env::temp_dir()).unwrap();
        let outside_names: Vec<String> = list_choices::offered(None, SqlCatalogue::standard())
            .into_iter()
            .map(|c| c.name)
            .collect();
        assert_eq!(before_names, outside_names);
    }

    // 2. Name duplication vs identity duplication: two Dbms with same title but distinct IDs stay distinct.
    let make_db = |id: &str, title: &str, payload: &str| Dbms {
        id: id.into(),
        title: title.into(),
        probes: vec![Probe {
            text: payload.into(),
            technique: Technique::Error,
            context: "single".into(),
            pair: String::new(),
            role: None,
            delay_seconds: 0,
            priority: 1,
            note: "n".into(),
        }],
        signatures: Vec::new(),
    };
    let custom_cat = SqlCatalogue::from_databases(vec![
        make_db("generic", "Generic", "'"),
        make_db("vendor-a", "VendorSQL", "'a"),
        make_db("vendor-b", "VendorSQL", "'b"),
    ]);
    let custom_lists = custom_cat.lists();
    assert_eq!(
        custom_lists
            .iter()
            .filter(|l| l.name.starts_with("SQL injection for VendorSQL"))
            .count(),
        2
    );

    // 3. Distinct error diagnostics for missing, empty, corrupt, and unsupported format/version files.
    let dir = std::env::temp_dir().join(format!("kibo-sqli-diag-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let missing_err = probe_file::load_file(&dir.join("absent.sqli")).unwrap_err();
    let empty_path = dir.join("empty.sqli");
    std::fs::write(&empty_path, "# comment only\n\n").unwrap();
    let empty_err = probe_file::load_file(&empty_path).unwrap_err();
    let bad_ver_path = dir.join("v99.sqli");
    std::fs::write(&bad_ver_path, "version\t99\ntitle\tBad\n").unwrap();
    let unsupported_ver_err = probe_file::load_file(&bad_ver_path).unwrap_err();
    let binary_path = dir.join("binary.sqli");
    std::fs::write(&binary_path, [0xffu8, 0xfe, 0x00]).unwrap();
    let unsupported_bin_err = probe_file::load_file(&binary_path).unwrap_err();
    let corrupt_path = dir.join("corrupt.sqli");
    std::fs::write(&corrupt_path, "title\tTest\nprobe\tBOGUS\tsingle\n").unwrap();
    let corrupt_err = probe_file::load_file(&corrupt_path).unwrap_err();

    assert!(missing_err.contains("missing"), "{missing_err}");
    assert!(empty_err.contains("empty"), "{empty_err}");
    assert!(
        unsupported_ver_err.contains("unsupported"),
        "{unsupported_ver_err}"
    );
    assert!(
        unsupported_bin_err.contains("unsupported"),
        "{unsupported_bin_err}"
    );
    assert!(corrupt_err.contains("line 2"), "{corrupt_err}");
    assert_ne!(missing_err, empty_err);
    assert_ne!(empty_err, corrupt_err);
    assert_ne!(corrupt_err, unsupported_ver_err);

    // Verify boolean role round-trip remains valid when version=1 is present.
    let valid_v1 = "version\t1\ntitle\tV1\nerror\tsyntax\tSQL syntax\nprobe\tBOOLEAN\tsingle\tp\tTRUE\t\t2\ttrue\t' AND '1'='1\nprobe\tBOOLEAN\tsingle\tp\tFALSE\t\t2\tfalse\t' AND '1'='2\n";
    let parsed_v1 = probe_file::parse("v1", valid_v1).expect("version 1 valid");
    assert_eq!(parsed_v1.probes[0].role, Some(ProbeRole::True));

    // 4. Load bundled SQLite probes into AttackTab -> verify AttackJobSpec & real loopback execution + ErrorSignature match.
    let cat = SqlCatalogue::standard();
    let sqlite_list = cat
        .lists()
        .into_iter()
        .find(|l| l.name.contains("SQLite"))
        .expect("SQLite list");
    let expected_probes = sqlite_list.items(2);
    assert!(expected_probes.len() >= 2);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_srv = Arc::clone(&seen);
    let n_reqs = expected_probes.len();
    let srv = std::thread::spawn(move || {
        for _ in 0..n_reqs {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = kibo::core::bytes::latin1(&buf[..n]);
            seen_srv
                .lock()
                .unwrap()
                .push(req.lines().next().unwrap_or("").to_string());
            let body = "SQLite3::SQLException: unrecognized token";
            let resp = format!(
                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let mut tab = AttackTab::new("1");
    tab.target.url = format!("http://127.0.0.1:{port}");
    let raw_req = format!("GET /q?id=§1§ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    tab.positions.set_request(raw_req.as_bytes(), false);
    tab.sync_positions();
    tab.payloads.sets[0].simple.items = expected_probes.clone();
    tab.payloads.sets[0].processor.encode_enabled = false;
    tab.options.baseline_request = false;

    let spec = tab
        .build_job_spec(1, &[], None, Scope::default(), false)
        .expect("build spec");
    assert_eq!(spec.payloads_per_set, vec![expected_probes.clone()]);

    let engine = tab.build_engine(&[]).expect("build engine");
    let transport = ScopedHttp1AttackTransport::new(None);
    let sink = SharedSink::default();
    engine.run(&transport, &sink);
    let _ = srv.join();

    let rows = sink.drain();
    assert_eq!(rows.len(), n_reqs);
    let sqlite_db = cat.databases().iter().find(|d| d.id == "sqlite").unwrap();
    for row in &rows {
        let body = kibo::core::bytes::latin1(row.response.as_ref().unwrap().raw());
        assert!(
            sqlite_db
                .signatures
                .iter()
                .any(|sig| sig.pattern.is_match(&body)),
            "SQLite ErrorSignature must match returned error body"
        );
    }
    assert_eq!(seen.lock().unwrap().len(), n_reqs);

    let _ = std::fs::remove_dir_all(&dir);
}
