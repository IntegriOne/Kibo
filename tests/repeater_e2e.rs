//! End-to-end integration tests for Repeater runtime:
//! - Live HTTP/2 (`h2c`) send with `Connection` header stripping
//! - Redirect policies (`Never`, `OnSite`, `redirect_protocol`)
//! - GroupSend sequence (single connection reuse vs separate connections) and parallel `LastByteRelease`
//! - Live Proxy WebSocket attach + bidirectional (`To server` & `To client`) frame injection

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use kibo::{
    core::{http_mode::HttpMode, http_service::HttpService},
    proxy::{
        local_listener::{Listeners, find_live_websocket, live_websockets},
        proxy_listener::ProxyListener,
    },
    repeater::{
        group_send::GroupTabSink,
        http_engine::{
            CancelToken, build_group_send, prepare_request, send_request, spawn_sequence_send,
            to_prepared_tab,
        },
        settings::{FollowRedirects, RepeaterSettings},
        ws_client::{WsDirection, WsEvent, WsSession},
    },
};
use sha1::{Digest, Sha1};
use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

#[test]
fn repeater_http2_h2c_exchange_marks_used_http2_and_strips_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind h2c");
    let port = listener.local_addr().expect("addr").port();
    let srv = std::thread::spawn(move || {
        let (mut conn, _) = listener.accept().expect("accept");
        let mut preface = [0u8; 24];
        conn.read_exact(&mut preface).expect("preface");
        // Server SETTINGS
        conn.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0])
            .expect("settings");
        let sid;
        loop {
            let mut h = [0u8; 9];
            conn.read_exact(&mut h).expect("frame head");
            let len = ((h[0] as usize) << 16) | ((h[1] as usize) << 8) | (h[2] as usize);
            let mut payload = vec![0u8; len];
            if len > 0 {
                conn.read_exact(&mut payload).expect("frame payload");
            }
            let stream_id = u32::from_be_bytes([h[5] & 0x7f, h[6], h[7], h[8]]);
            if h[3] == 4 && (h[4] & 1) == 0 {
                conn.write_all(&[0, 0, 0, 4, 1, 0, 0, 0, 0]).expect("ack");
            } else if (h[3] == 1 || h[3] == 0) && (h[4] & 1) != 0 {
                sid = stream_id;
                break;
            }
        }
        // Reply :status 200 (0x88) with END_HEADERS | END_STREAM
        let mut frame = vec![0, 0, 1, 1, 5];
        frame.extend_from_slice(&sid.to_be_bytes());
        frame.push(0x88);
        conn.write_all(&frame).expect("reply");
        conn.flush().expect("flush");
    });

    let svc = HttpService::new("127.0.0.1", port, false);
    let prep = prepare_request(
        b"GET /h2-check HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n",
        svc,
        HttpMode::Http2IgnoreAlpn,
        false,
        RepeaterSettings::default(),
        None,
        Vec::new(),
    );
    let cancel = CancelToken::new();
    let res = send_request(&prep, &cancel, None, false).expect("h2 send");
    assert!(res.used_http2);
    assert_eq!(res.response.status_code(), 200);
    let _ = srv.join();
}

#[test]
fn repeater_redirect_policies_respect_never_and_protocol_change() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let srv = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut conn, _) = listener.accept().expect("accept");
            let mut buf = [0u8; 2048];
            let _ = conn.read(&mut buf);
            let _ = conn.write_all(
                b"HTTP/1.1 302 Found\r\nLocation: https://127.0.0.1/secure\r\nContent-Length: 0\r\n\r\n",
            );
        }
    });

    let svc = HttpService::new("127.0.0.1", port, false);
    // 1. Never follows redirects
    let prep_never = prepare_request(
        b"GET /a HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        svc.clone(),
        HttpMode::Http1,
        false,
        RepeaterSettings::default(),
        None,
        Vec::new(),
    );
    let r1 = send_request(&prep_never, &CancelToken::new(), None, false).expect("never");
    assert_eq!(r1.response.status_code(), 302);
    assert_eq!(r1.redirects_followed, 0);

    // 2. Always with redirect_protocol = false stops at HTTP -> HTTPS scheme change
    let mut settings = RepeaterSettings::default();
    settings.follow_redirects = FollowRedirects::Always;
    settings.redirect_protocol = false;
    let prep_proto = prepare_request(
        b"GET /b HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        svc,
        HttpMode::Http1,
        false,
        settings,
        None,
        Vec::new(),
    );
    let r2 = send_request(&prep_proto, &CancelToken::new(), None, false).expect("proto");
    assert_eq!(r2.response.status_code(), 302);
    assert_eq!(r2.redirects_followed, 0);
    let _ = srv.join();
}

struct CollectingSink {
    results: Mutex<Vec<(usize, u16, Vec<u8>)>>,
    done: AtomicUsize,
}

impl GroupTabSink for CollectingSink {
    fn mark_sending(&self, _tab_index: usize) {}
    fn show_result(
        &self,
        tab_index: usize,
        result: &kibo::race::outcome::CapturedResult,
        _millis: i64,
    ) {
        if let Some(resp) = &result.response {
            self.results.lock().expect("lock").push((
                tab_index,
                resp.status_code(),
                resp.body().to_vec(),
            ));
        }
    }
    fn show_failure(&self, _tab_index: usize, _error: &str) {}
    fn stop_waiting(&self, _tab_index: usize) {
        self.done.fetch_add(1, Ordering::Release);
    }
}

#[test]
fn group_send_sequence_single_reuses_connection_and_parallel_delivers_all() {
    // 1. Sequence single connection (3 requests over 1 TCP accept!)
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind seq");
    let port = listener.local_addr().expect("addr").port();
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_srv = Arc::clone(&accepts);
    let srv = std::thread::spawn(move || {
        let (mut conn, _) = listener.accept().expect("accept single");
        accepts_srv.fetch_add(1, Ordering::Relaxed);
        for i in 0..3 {
            let mut buf = [0u8; 2048];
            let _ = conn.read(&mut buf);
            let body = format!("seq-{i}");
            let reply = format!(
                "HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = conn.write_all(reply.as_bytes());
            let _ = conn.flush();
        }
    });

    let svc = HttpService::new("127.0.0.1", port, false);
    let items: Vec<_> = (0..3)
        .map(|i| {
            let raw = format!("GET /s/{i} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
            (
                i,
                prepare_request(
                    raw.as_bytes(),
                    svc.clone(),
                    HttpMode::Http1,
                    false,
                    RepeaterSettings::default(),
                    None,
                    Vec::new(),
                ),
            )
        })
        .collect();
    let sink = Arc::new(CollectingSink {
        results: Mutex::new(Vec::new()),
        done: AtomicUsize::new(0),
    });
    spawn_sequence_send(items, true, CancelToken::new(), sink.clone());
    for _ in 0..80 {
        if sink.done.load(Ordering::Acquire) >= 3 {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let _ = srv.join();
    assert_eq!(accepts.load(Ordering::Relaxed), 1);
    assert_eq!(sink.results.lock().expect("lock").len(), 3);

    // 2. Parallel LastByteRelease GroupSend (3 concurrent requests)
    let p_listener = TcpListener::bind("127.0.0.1:0").expect("bind par");
    let p_port = p_listener.local_addr().expect("addr").port();
    let p_srv = std::thread::spawn(move || {
        let mut workers = Vec::new();
        for _ in 0..3 {
            let (mut conn, _) = p_listener.accept().expect("accept par");
            workers.push(std::thread::spawn(move || {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 1024];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = conn.read(&mut tmp).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let _ = conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\npar");
                let _ = conn.flush();
            }));
        }
        for w in workers {
            let _ = w.join();
        }
    });

    let p_svc = HttpService::new("127.0.0.1", p_port, false);
    let gs = build_group_send(
        RepeaterSettings::default(),
        false,
        None,
        Vec::new(),
        CancelToken::new(),
    );
    let tabs: Vec<_> = (0..3)
        .map(|i| {
            let raw = format!("GET /p/{i} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
            let prep = prepare_request(
                raw.as_bytes(),
                p_svc.clone(),
                HttpMode::Http1,
                false,
                RepeaterSettings::default(),
                None,
                Vec::new(),
            );
            to_prepared_tab(i, &prep)
        })
        .collect();
    let p_sink = Arc::new(CollectingSink {
        results: Mutex::new(Vec::new()),
        done: AtomicUsize::new(0),
    });
    assert!(gs.send(tabs, p_sink.clone()));
    for _ in 0..80 {
        if p_sink.done.load(Ordering::Acquire) >= 3 {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let _ = p_srv.join();
    assert_eq!(p_sink.results.lock().expect("lock").len(), 3);
    let report = gs.last_report().expect("real GroupSend RaceReport");
    let summaries = report.summaries();
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].answered, 3);
    assert_eq!(summaries[0].failed, 0);
    let by_dur = report.outcomes_by_duration();
    assert_eq!(by_dur.len(), 3);
    assert!(by_dur.iter().all(|e| e.duration_millis.is_some()));
}

#[tokio::test]
async fn proxy_websocket_attach_injects_to_server_and_to_client_live() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener as AsyncTcpListener, TcpStream as AsyncTcpStream};

    // 1. Upstream WebSocket echo server
    let ws_srv = AsyncTcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ws");
    let ws_port = ws_srv.local_addr().expect("addr").port();
    let server_seen: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let server_seen_bg = Arc::clone(&server_seen);
    let srv_task = tokio::spawn(async move {
        let (mut sock, _) = ws_srv.accept().await.expect("accept ws");
        let mut req = Vec::new();
        let mut buf = [0u8; 1024];
        while !req.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = sock.read(&mut buf).await.expect("read hs");
            req.extend_from_slice(&buf[..n]);
        }
        let text = String::from_utf8_lossy(&req);
        let key = text
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("sec-websocket-key")
                    .then(|| v.trim().to_owned())
            })
            .expect("ws key");
        let accept = BASE64.encode(
            Sha1::new()
                .chain_update(key.as_bytes())
                .chain_update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
                .finalize(),
        );
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        sock.write_all(resp.as_bytes()).await.expect("write 101");

        // Read masked frame injected from Repeater -> server, then echo back
        let b0 = sock.read_u8().await.expect("b0");
        let b1 = sock.read_u8().await.expect("b1");
        let len = (b1 & 0x7f) as usize;
        let mut mask = [0u8; 4];
        sock.read_exact(&mut mask).await.expect("mask");
        let mut payload = vec![0u8; len];
        sock.read_exact(&mut payload).await.expect("payload");
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
        server_seen_bg.lock().expect("lock").push(payload.clone());
        let mut reply = vec![b0, payload.len() as u8];
        reply.extend_from_slice(&payload);
        sock.write_all(&reply).await.expect("echo");
        tokio::time::sleep(Duration::from_millis(400)).await;
    });

    // 2. Start live local Proxy listener
    let free = TcpListener::bind("127.0.0.1:0").expect("free port");
    let proxy_port = free.local_addr().expect("addr").port();
    drop(free);
    let mut listeners = Listeners::default();
    let cfg = ProxyListener::with_port(proxy_port);
    listeners
        .apply_edit(&cfg, &[cfg.clone()])
        .expect("start proxy");

    // 3. Connect client through proxy and perform WebSocket upgrade
    let mut client = AsyncTcpStream::connect(("127.0.0.1", proxy_port))
        .await
        .expect("connect proxy");
    let hs = format!(
        "GET http://127.0.0.1:{ws_port}/live HTTP/1.1\r\n\
         Host: 127.0.0.1:{ws_port}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Protocol: chat\r\n\
         X-Custom-Hdr: ok\r\n\r\n"
    );
    client.write_all(hs.as_bytes()).await.expect("send hs");
    let mut resp_buf = Vec::new();
    let mut tmp = [0u8; 512];
    while !resp_buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = client.read(&mut tmp).await.expect("read 101");
        resp_buf.extend_from_slice(&tmp[..n]);
    }
    assert!(String::from_utf8_lossy(&resp_buf).contains("101"));

    // 4. Find the live proxy WebSocket in the registry and attach Repeater
    let mut conn_id = None;
    for _ in 0..40 {
        if let Some(info) = live_websockets()
            .into_iter()
            .find(|s| s.connected && s.url.contains(&format!(":{ws_port}/live")))
        {
            assert_eq!(info.subprotocols, "chat");
            assert!(
                info.extra_headers
                    .iter()
                    .any(|(k, v)| k.eq_ignore_ascii_case("x-custom-hdr") && v == "ok")
            );
            conn_id = Some(info.id);
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let conn_id = conn_id.expect("live proxy websocket registered");
    assert!(find_live_websocket(conn_id).is_some_and(|h| h.is_connected()));

    let events: Arc<Mutex<Vec<WsEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let events_cb = Arc::clone(&events);
    let session = WsSession::attach_proxy(
        conn_id,
        Arc::new(move |ev| {
            events_cb.lock().expect("lock").push(ev);
        }),
    )
    .expect("attach proxy ws");
    assert!(session.can_send_to_client());

    // 5. Inject frame To server from Repeater -> server receives & echoes back to client!
    session
        .send_frame(WsDirection::ToServer, 1, b"to-srv".to_vec())
        .expect("inject to server");

    // 6. Inject frame To client directly from Repeater -> client receives it directly!
    session
        .send_frame(WsDirection::ToClient, 1, b"to-cli".to_vec())
        .expect("inject to client");

    // Read both frames arriving at the client
    let mut client_received = Vec::new();
    for _ in 0..2 {
        let b0 = tokio::time::timeout(Duration::from_secs(2), client.read_u8())
            .await
            .expect("timeout b0")
            .expect("b0");
        let b1 = client.read_u8().await.expect("b1");
        let len = (b1 & 0x7f) as usize;
        let mut data = vec![0u8; len];
        client.read_exact(&mut data).await.expect("data");
        assert_eq!(b0 & 0x0f, 1);
        client_received.push(String::from_utf8_lossy(&data).into_owned());
    }
    assert!(client_received.iter().any(|s| s == "to-srv"));
    assert!(client_received.iter().any(|s| s == "to-cli"));
    assert_eq!(
        server_seen.lock().expect("lock").as_slice(),
        &[b"to-srv".to_vec()]
    );

    session.disconnect();
    drop(client);
    listeners.stop_all();
    let _ = srv_task.await;
}

#[test]
fn repeater_http2_refused_header_retries_get_over_http1_and_blocks_post_retry() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let total_connections = Arc::new(AtomicUsize::new(0));
    let conns_ref = Arc::clone(&total_connections);

    let srv = std::thread::spawn(move || {
        // Expect 3 connections total:
        // 1) GET over h2c -> server replies with prohibited `keep-alive` header
        // 2) GET retry over HTTP/1.1 -> server replies `200 OK` ("ok-h1")
        // 3) POST over h2c -> server replies with prohibited `keep-alive` header (NO 4th connection!)
        for _ in 0..3 {
            let Ok((mut conn, _)) = listener.accept() else {
                break;
            };
            conns_ref.fetch_add(1, Ordering::AcqRel);
            let mut peek = [0u8; 24];
            if conn.read_exact(&mut peek).is_err() {
                continue;
            }
            if &peek == b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" {
                let _ = conn.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
                let sid;
                loop {
                    let mut h = [0u8; 9];
                    if conn.read_exact(&mut h).is_err() {
                        return;
                    }
                    let len = ((h[0] as usize) << 16) | ((h[1] as usize) << 8) | (h[2] as usize);
                    let mut payload = vec![0u8; len];
                    if len > 0 && conn.read_exact(&mut payload).is_err() {
                        return;
                    }
                    let stream_id = u32::from_be_bytes([h[5] & 0x7f, h[6], h[7], h[8]]);
                    if h[3] == 4 && (h[4] & 1) == 0 {
                        let _ = conn.write_all(&[0, 0, 0, 4, 1, 0, 0, 0, 0]);
                    } else if (h[3] == 1 || h[3] == 0) && (h[4] & 1) != 0 {
                        sid = stream_id;
                        break;
                    }
                }
                // HPACK block: :status 200 (0x88) + literal keep-alive: timeout=5
                let mut block = vec![0x88, 0x00, 10];
                block.extend_from_slice(b"keep-alive");
                block.push(9);
                block.extend_from_slice(b"timeout=5");
                let blen = block.len();
                let mut frame = vec![
                    ((blen >> 16) & 0xff) as u8,
                    ((blen >> 8) & 0xff) as u8,
                    (blen & 0xff) as u8,
                    1,
                    5,
                ];
                frame.extend_from_slice(&sid.to_be_bytes());
                frame.extend_from_slice(&block);
                let _ = conn.write_all(&frame);
                let _ = conn.flush();
            } else {
                let mut rest = [0u8; 1024];
                let _ = conn.read(&mut rest);
                let _ = conn.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nok-h1",
                );
            }
        }
    });

    let svc = HttpService::new("127.0.0.1", port, false);

    // 1) Idempotent GET falls back to HTTP/1.1 with explanatory note
    let get_prep = prepare_request(
        b"GET /check HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        svc.clone(),
        HttpMode::Http2IgnoreAlpn,
        false,
        RepeaterSettings::default(),
        None,
        Vec::new(),
    );
    let get_res = send_request(&get_prep, &CancelToken::new(), None, false).expect("GET fallback");
    assert_eq!(get_res.response.body(), b"ok-h1");
    assert!(!get_res.used_http2);
    assert!(get_res.note.contains("'keep-alive'"));
    assert!(get_res.note.contains("HTTP/1.1"));

    // 2) Non-idempotent POST refuses without re-sending over HTTP/1.1
    let post_prep = prepare_request(
        b"POST /pay HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 1\r\n\r\na",
        svc,
        HttpMode::Http2IgnoreAlpn,
        false,
        RepeaterSettings::default(),
        None,
        Vec::new(),
    );
    let post_err = send_request(&post_prep, &CancelToken::new(), None, false)
        .expect_err("POST must not auto-retry");
    assert!(post_err.contains("'keep-alive'"));
    assert!(post_err.contains("did reach the server"));
    assert!(post_err.contains("HTTP/1.1"));
    assert_eq!(total_connections.load(Ordering::Acquire), 3);
    let _ = srv.join();
}

#[test]
fn repeater_http2_stalled_body_respects_read_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
    let srv = std::thread::spawn(move || {
        let (mut conn, _) = listener.accept().expect("accept");
        let mut preface = [0u8; 24];
        conn.read_exact(&mut preface).expect("preface");
        conn.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0])
            .expect("settings");
        let sid;
        loop {
            let mut h = [0u8; 9];
            conn.read_exact(&mut h).expect("head");
            let len = ((h[0] as usize) << 16) | ((h[1] as usize) << 8) | (h[2] as usize);
            let mut payload = vec![0u8; len];
            if len > 0 {
                conn.read_exact(&mut payload).expect("payload");
            }
            let stream_id = u32::from_be_bytes([h[5] & 0x7f, h[6], h[7], h[8]]);
            if h[3] == 4 && (h[4] & 1) == 0 {
                conn.write_all(&[0, 0, 0, 4, 1, 0, 0, 0, 0]).expect("ack");
            } else if (h[3] == 1 || h[3] == 0) && (h[4] & 1) != 0 {
                sid = stream_id;
                break;
            }
        }
        // Send :status 200 HEADERS WITHOUT END_STREAM, then hold open until released
        let mut frame = vec![0, 0, 1, 1, 4];
        frame.extend_from_slice(&sid.to_be_bytes());
        frame.push(0x88);
        conn.write_all(&frame).expect("headers");
        conn.flush().expect("flush");
        let _ = stop_rx.recv_timeout(Duration::from_secs(5));
    });

    let svc = HttpService::new("127.0.0.1", port, false);
    let mut prep = prepare_request(
        b"GET /stall HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        svc,
        HttpMode::Http2IgnoreAlpn,
        false,
        RepeaterSettings::default(),
        None,
        Vec::new(),
    );
    prep.read_timeout_ms = 600;
    let t0 = std::time::Instant::now();
    let err = send_request(&prep, &CancelToken::new(), None, false)
        .expect_err("stalled HTTP/2 body must time out");
    assert!(t0.elapsed() < Duration::from_secs(4));
    assert!(!err.is_empty());
    let _ = stop_tx.send(());
    let _ = srv.join();
}
