use kibo::core::http_message::HttpMessage;
use kibo::race::{
    h2::hpack::{Decoder, Encoder},
    outcome::{CapturedResult, Outcome},
    race_analysis,
    race_request::HttpMode,
    release_strategy::all_strategies,
    rendezvous::Rendezvous,
    round::Round,
    signature::{Signature, status_length_body},
};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use std::thread;
use std::time::Duration;

fn hex_bytes(s: &str) -> Vec<u8> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).expect("valid hex"))
        .collect()
}

#[test]
fn hpack_rfc7541_representations_and_roundtrip() {
    let mut d = Decoder::new(4096);
    assert_eq!(
        d.decode(&hex_bytes(
            "400a637573746f6d2d6b65790d637573746f6d2d686561646572"
        ))
        .unwrap(),
        vec![("custom-key".into(), "custom-header".into())]
    );
    assert_eq!(
        Decoder::new(4096)
            .decode(&hex_bytes("040c2f73616d706c652f70617468"))
            .unwrap(),
        vec![(":path".into(), "/sample/path".into())]
    );
    assert_eq!(
        Decoder::new(4096)
            .decode(&hex_bytes("100870617373776f726406736563726574"))
            .unwrap(),
        vec![("password".into(), "secret".into())]
    );
    assert_eq!(
        Decoder::new(4096).decode(&hex_bytes("82")).unwrap(),
        vec![(":method".into(), "GET".into())]
    );
    assert_eq!(
        Decoder::new(4096).decode(&hex_bytes("bd")).unwrap(),
        vec![("www-authenticate".into(), "".into())]
    );

    let enc = Encoder::new(4096);
    let block = enc
        .encode(&[
            ("custom-key", "custom-header"),
            (":path", "/sample/path"),
            ("password", "secret"),
            (":method", "GET"),
        ])
        .unwrap();
    assert_eq!(block[0], 0x00);
    let decoded = Decoder::new(4096).decode(&block).unwrap();
    assert_eq!(
        decoded,
        vec![
            ("custom-key".into(), "custom-header".into()),
            (":path".into(), "/sample/path".into()),
            ("password".into(), "secret".into()),
            (":method".into(), "GET".into()),
        ]
    );
}

#[test]
fn hpack_rejects_oversized_table_update_and_late_table_update() {
    let mut d = Decoder::new(4096);
    assert!(d.decode(&hex_bytes("3fe21f")).is_err());
    assert!(d.decode(&hex_bytes("8220")).is_err());
}

fn outcome(i: i32, status: u16, body: &str) -> Outcome {
    let raw = format!(
        "HTTP/1.1 {status} X\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes();
    Outcome {
        round: 1,
        index: i,
        label: format!("tab {}", i + 1),
        result: Some(CapturedResult {
            response: Some(HttpMessage::new(raw)),
            ..Default::default()
        }),
        error: String::new(),
        order: i + 1,
        millis: 5,
    }
}

fn failure(i: i32, why: &str) -> Outcome {
    Outcome {
        round: 1,
        index: i,
        label: format!("tab {}", i + 1),
        result: None,
        error: why.into(),
        order: 0,
        millis: 0,
    }
}

struct StatusOnlySig;
impl Signature for StatusOnlySig {
    fn key(&self, result: Option<&CapturedResult>) -> String {
        match result {
            Some(r) if r.ok() => r
                .response
                .as_ref()
                .map_or("none".into(), |m| m.status_code().to_string()),
            _ => "none".into(),
        }
    }
    fn label(&self, result: Option<&CapturedResult>) -> String {
        self.key(result)
    }
}

#[test]
fn race_analysis_groups_by_signature_and_failures() {
    let os = vec![
        outcome(0, 409, "no"),
        outcome(1, 200, "yes"),
        outcome(2, 200, "yes"),
        outcome(3, 200, "yes"),
    ];
    let round = Round {
        number: 1,
        outcomes: os.clone(),
        timed_out: false,
        spread_nanos: 1000,
    };
    let g = race_analysis::groups(&round, &status_length_body());
    assert_eq!(g.len(), 2);
    assert_eq!(g[0].count(), 3);
    assert_eq!(g[1].count(), 1);

    let diff_body = Round {
        number: 1,
        outcomes: vec![outcome(0, 200, "aaa"), outcome(1, 200, "bbb")],
        timed_out: false,
        spread_nanos: 0,
    };
    assert_eq!(
        race_analysis::groups(&diff_body, &status_length_body()).len(),
        2
    );

    let mixed = Round {
        number: 1,
        outcomes: vec![
            failure(0, "timeout"),
            failure(1, "timeout"),
            failure(2, "failed to connect"),
            outcome(3, 200, "x"),
        ],
        timed_out: false,
        spread_nanos: 0,
    };
    let g2 = race_analysis::groups(&mixed, &status_length_body());
    assert_eq!(g2.len(), 3);
    assert_eq!(g2[0].label, "timeout");
    assert_eq!(race_analysis::groups(&mixed, &StatusOnlySig).len(), 2);
}

#[test]
fn rendezvous_parks_releases_in_index_order_withdraws_and_aborts() {
    let rv = Arc::new(Rendezvous::new(3, 5000).unwrap());
    let order = Arc::new(Mutex::new(Vec::new()));
    let returned = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    for i in (0..3).rev() {
        let rv = Arc::clone(&rv);
        let order = Arc::clone(&order);
        let returned = Arc::clone(&returned);
        handles.push(thread::spawn(move || {
            rv.park(
                i,
                Box::new(move || {
                    order.lock().unwrap().push(i);
                }),
            )
            .unwrap();
            returned.fetch_add(1, Ordering::SeqCst);
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(*order.lock().unwrap(), vec![0, 1, 2]);
    assert_eq!(returned.load(Ordering::SeqCst), 3);

    // Withdrawal lets parked parties go
    let rv2 = Arc::new(Rendezvous::new(3, 5000).unwrap());
    let ran = Arc::new(AtomicUsize::new(0));
    let mut h2 = Vec::new();
    for i in 0..2 {
        let rv2 = Arc::clone(&rv2);
        let ran = Arc::clone(&ran);
        h2.push(thread::spawn(move || {
            rv2.park(
                i,
                Box::new(move || {
                    ran.fetch_add(1, Ordering::SeqCst);
                }),
            )
            .unwrap();
        }));
    }
    thread::sleep(Duration::from_millis(80));
    rv2.withdraw(2);
    rv2.withdraw(2);
    for h in h2 {
        h.join().unwrap();
    }
    assert_eq!(ran.load(Ordering::SeqCst), 2);

    // Abort wakes parked parties with error
    let rv3 = Arc::new(Rendezvous::new(3, 5000).unwrap());
    let aborted = Arc::new(AtomicUsize::new(0));
    let mut h3 = Vec::new();
    for i in 0..2 {
        let rv3 = Arc::clone(&rv3);
        let aborted = Arc::clone(&aborted);
        h3.push(thread::spawn(move || {
            if rv3.park(i, Box::new(|| {})).is_err() {
                aborted.fetch_add(1, Ordering::SeqCst);
            }
        }));
    }
    thread::sleep(Duration::from_millis(80));
    rv3.abort();
    for h in h3 {
        h.join().unwrap();
    }
    assert_eq!(aborted.load(Ordering::SeqCst), 2);
}

#[test]
fn release_strategies_write_whole_requests_and_report_support() {
    for strategy in all_strategies() {
        assert!(strategy.supports(HttpMode::Http1));
        assert!(!strategy.id().is_empty());
        assert!(!strategy.title().is_empty());
        assert!(!strategy.help().is_empty());

        let rv = Arc::new(Rendezvous::new(2, 3000).unwrap());
        let sent = Arc::new(Mutex::new(vec![Vec::new(), Vec::new()]));
        let mut handles = Vec::new();
        for i in 0..2 {
            let hold = strategy.hold(Arc::clone(&rv), i);
            let sent = Arc::clone(&sent);
            let req = format!("GET /{i} HTTP/1.1\r\nHost: x\r\n\r\n").into_bytes();
            handles.push(thread::spawn(move || {
                if let Some(gate) = hold.gate.as_ref() {
                    gate().unwrap();
                }
                let mut buf = Vec::new();
                if let Some(writer) = hold.writer.as_ref() {
                    writer(&mut buf, &req).unwrap();
                } else {
                    std::io::Write::write_all(&mut buf, &req).unwrap();
                }
                sent.lock().unwrap()[i] = buf;
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let guard = sent.lock().unwrap();
        assert_eq!(guard[0], b"GET /0 HTTP/1.1\r\nHost: x\r\n\r\n");
        assert_eq!(guard[1], b"GET /1 HTTP/1.1\r\nHost: x\r\n\r\n");
    }
}

#[test]
fn race_report_sorts_real_rounds_by_duration_without_zeroing_failed_outcomes() {
    use kibo::core::{http_client::Http1RaceSender, http_service::HttpService};
    use kibo::race::{
        last_byte_release::LastByteRelease,
        outcome::OutcomeStatus,
        race_report::{RaceReport, ReportStatus},
        race_request::{RaceRequest, RaceSendOptions},
        race_runner::RaceRunner,
        round::RoundStatus,
    };
    use std::io::{Read, Write};
    use std::net::TcpListener;

    // Round 1 server: handles two real HTTP/1 requests (first delayed 70ms, second immediate).
    let r1_listener = TcpListener::bind("127.0.0.1:0").expect("bind r1");
    let r1_port = r1_listener.local_addr().expect("addr").port();
    let r1_srv = thread::spawn(move || {
        let mut workers = Vec::new();
        for _ in 0..2 {
            let (mut conn, _) = r1_listener.accept().expect("accept r1");
            workers.push(thread::spawn(move || {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 512];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = conn.read(&mut tmp).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let text = String::from_utf8_lossy(&buf);
                let slow = text.starts_with("GET /slow");
                if slow {
                    thread::sleep(Duration::from_millis(70));
                }
                let body = if slow { "slow-body" } else { "fast-body" };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = conn.write_all(resp.as_bytes());
                let _ = conn.flush();
            }));
        }
        for w in workers {
            let _ = w.join();
        }
    });

    // Round 2 server: accepts and immediately shuts down socket without responding (real error).
    let r2_listener = TcpListener::bind("127.0.0.1:0").expect("bind r2");
    let r2_port = r2_listener.local_addr().expect("addr").port();
    let r2_srv = thread::spawn(move || {
        let (conn, _) = r2_listener.accept().expect("accept r2");
        let _ = conn.shutdown(std::net::Shutdown::Both);
        drop(conn);
    });

    let runner1 = RaceRunner::new(
        Arc::new(Http1RaceSender),
        None,
        Box::new(LastByteRelease),
        5_000,
        5_000,
    );
    let r1_svc = HttpService::new("127.0.0.1", r1_port, false);
    let r1_reqs = vec![
        RaceRequest::new(
            "slow",
            r1_svc.clone(),
            HttpMessage::new(b"GET /slow HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec()),
            RaceSendOptions::default(),
        ),
        RaceRequest::new(
            "fast",
            r1_svc,
            HttpMessage::new(b"GET /fast HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec()),
            RaceSendOptions::default(),
        ),
    ];
    let rep1 = runner1.run(&r1_reqs, 1, None);
    let _ = r1_srv.join();

    let runner2 = RaceRunner::new(
        Arc::new(Http1RaceSender),
        None,
        Box::new(LastByteRelease),
        5_000,
        5_000,
    );
    let r2_svc = HttpService::new("127.0.0.1", r2_port, false);
    let r2_reqs = vec![RaceRequest::new(
        "broken",
        r2_svc,
        HttpMessage::new(b"GET /broken HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec()),
        RaceSendOptions::default(),
    )];
    let mut rep2 = runner2.run(&r2_reqs, 1, None);
    let _ = r2_srv.join();

    // Assign Round 2 identity as executed round #2 and assemble the full report.
    let mut r2 = rep2.rounds.remove(0);
    r2.number = 2;
    for o in &mut r2.outcomes {
        o.round = 2;
    }
    let report = RaceReport {
        rounds: vec![rep1.rounds[0].clone(), r2],
        cancelled: false,
    };

    assert_eq!(report.status(), ReportStatus::HasFailures);
    let summaries = report.summaries();
    assert_eq!(summaries.len(), 2);
    assert_eq!(summaries[0].round, 1);
    assert_eq!(summaries[0].status, RoundStatus::Completed);
    assert_eq!(summaries[0].answered, 2);
    assert_eq!(summaries[1].round, 2);
    assert_eq!(summaries[1].status, RoundStatus::Failed);
    assert_eq!(summaries[1].failed, 1);
    assert_eq!(summaries[1].min_millis, None);

    // Selecting outcomes preserves origin identity and round.
    assert_eq!(
        report
            .round(1)
            .and_then(|r| r.select_outcome(0))
            .map(|o| o.label.as_str()),
        Some("slow")
    );
    assert_eq!(
        report
            .round(2)
            .and_then(|r| r.select_outcome(0))
            .map(|o| o.label.as_str()),
        Some("broken")
    );

    // Sorting by duration keeps round IDs intact and never converts the Round 2 error into 0 ms.
    let sorted = report.outcomes_by_duration();
    assert_eq!(sorted.len(), 3);
    assert_eq!(sorted[0].round, 1);
    assert_eq!(sorted[0].outcome.label, "fast");
    assert_eq!(sorted[0].status, OutcomeStatus::Answered);
    assert!(sorted[0].duration_millis.is_some());
    assert_eq!(sorted[1].round, 1);
    assert_eq!(sorted[1].outcome.label, "slow");
    assert_eq!(sorted[1].status, OutcomeStatus::Answered);
    assert!(sorted[1].duration_millis >= sorted[0].duration_millis);
    assert_eq!(sorted[2].round, 2);
    assert_eq!(sorted[2].outcome.label, "broken");
    assert_eq!(sorted[2].status, OutcomeStatus::Failed);
    assert_eq!(sorted[2].duration_millis, None);
    assert!(sorted[2].outcome.failure_message().is_some());
}

#[test]
fn hpack_c3_c4_c5_c6_dynamic_table_huffman_and_validation_match_rust_test() {
    // RFC 7541 Appendix C.3 & C.4 (dynamic table across requests, with/without Huffman).
    let mut d3 = Decoder::new(4096);
    assert_eq!(
        d3.decode(&hex_bytes(
            "8286 8441 0f77 7777 2e65 7861 6d70 6c65 2e63 6f6d"
        ))
        .unwrap(),
        vec![
            (":method".into(), "GET".into()),
            (":scheme".into(), "http".into()),
            (":path".into(), "/".into()),
            (":authority".into(), "www.example.com".into()),
        ]
    );
    assert_eq!(
        d3.decode(&hex_bytes("8286 84be 5808 6e6f 2d63 6163 6865"))
            .unwrap(),
        vec![
            (":method".into(), "GET".into()),
            (":scheme".into(), "http".into()),
            (":path".into(), "/".into()),
            (":authority".into(), "www.example.com".into()),
            ("cache-control".into(), "no-cache".into()),
        ]
    );

    let mut d4 = Decoder::new(4096);
    assert_eq!(
        d4.decode(&hex_bytes("8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff"))
            .unwrap(),
        vec![
            (":method".into(), "GET".into()),
            (":scheme".into(), "http".into()),
            (":path".into(), "/".into()),
            (":authority".into(), "www.example.com".into()),
        ]
    );
    assert_eq!(
        d4.decode(&hex_bytes("8286 84be 5886 a8eb 1064 9cbf"))
            .unwrap(),
        vec![
            (":method".into(), "GET".into()),
            (":scheme".into(), "http".into()),
            (":path".into(), "/".into()),
            (":authority".into(), "www.example.com".into()),
            ("cache-control".into(), "no-cache".into()),
        ]
    );
    assert_eq!(
        d4.decode(&hex_bytes(
            "8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf"
        ))
        .unwrap(),
        vec![
            (":method".into(), "GET".into()),
            (":scheme".into(), "https".into()),
            (":path".into(), "/index.html".into()),
            (":authority".into(), "www.example.com".into()),
            ("custom-key".into(), "custom-value".into()),
        ]
    );

    // Dynamic table size update evicts oldest entries (HpackTest).
    let mut d_evict = Decoder::new(4096);
    d_evict.decode(&hex_bytes("4001610131")).unwrap();
    d_evict.decode(&hex_bytes("4001620132")).unwrap();
    d_evict.decode(&hex_bytes("4001630133")).unwrap();
    assert_eq!(
        d_evict.decode(&hex_bytes("3f45be")).unwrap(),
        vec![("c".into(), "3".into())]
    );
    assert!(d_evict.decode(&hex_bytes("c0")).is_err());

    // Invalid indices, bad Huffman padding / EOS, and truncated blocks must be refused.
    assert!(Decoder::new(4096).decode(&hex_bytes("be")).is_err());
    assert!(Decoder::new(4096).decode(&hex_bytes("80")).is_err());
    assert!(Decoder::new(4096).decode(&hex_bytes("00016181ff")).is_err());
    assert!(
        Decoder::new(4096)
            .decode(&hex_bytes("00016184ffffffff"))
            .is_err()
    );
    assert!(Decoder::new(4096).decode(&hex_bytes("00")).is_err());
    assert!(Decoder::new(4096).decode(&hex_bytes("0005616263")).is_err());
    assert!(Decoder::new(4096).decode(&hex_bytes("ff")).is_err());

    // Long field value length continuation (>=127 octets) round-trips.
    let long_val = "a".repeat(200);
    let enc = Encoder::new(4096);
    let block = enc
        .encode(&[(":method", "GET"), ("x-long", &long_val)])
        .unwrap();
    assert_eq!(
        Decoder::new(4096).decode(&block).unwrap(),
        vec![
            (":method".into(), "GET".into()),
            ("x-long".into(), long_val)
        ]
    );
}
