use kibo::{
    Project,
    core::{http_message::HttpMessage, scope::Scope, settings::Settings},
    proxy::{
        browser_flags, embedded_browser,
        local_listener::{
            HttpOptions, IPV4, Identity, InterceptWait, Listeners, WebSocketReview, rust_settings,
            validate,
        },
        proxy_listener::{Cert, ProxyListener},
        proxy_rule::{ProxyRule, ReviewRules},
    },
};
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

fn free_port() -> u16 {
    TcpListener::bind((IPV4, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn send_raw(port: u16, req: &str) -> String {
    let mut sock = TcpStream::connect((IPV4, port)).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    sock.write_all(req.as_bytes()).unwrap();
    let mut out = String::new();
    sock.read_to_string(&mut out).unwrap();
    out
}

#[test]
fn staged_show_redirects_and_serves_one_shot_response_bypassing_intercept() {
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let upstream = TcpListener::bind((IPV4, 0)).unwrap();
    let upstream_port = upstream.local_addr().unwrap().port();
    let hits_clone = Arc::clone(&upstream_hits);
    let _server = std::thread::spawn(move || {
        for stream in upstream.incoming().flatten() {
            hits_clone.fetch_add(1, Ordering::SeqCst);
            let mut s = stream;
            s.set_read_timeout(Some(Duration::from_secs(2))).ok();
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf);
            let _ = s.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 11\r\nConnection: close\r\n\r\nlive-origin",
            );
        }
    });

    let proxy_port = free_port();
    let cfg = ProxyListener::with_port(proxy_port);
    let mut listeners = Listeners::default();
    listeners.start(&cfg, std::slice::from_ref(&cfg)).unwrap();

    // Enable Intercept (matching all URLs) so we also verify /show/<token> and staged one-shot bypass Intercept!
    let match_all = ProxyRule::new(true, "or", "url", "matches", ".*");
    listeners.configure_review(
        Some(ReviewRules::new(
            &[vec![match_all.clone()], vec![match_all]],
            [true, true],
            false,
            [true, true],
        )),
        &Scope::default(),
        WebSocketReview::default(),
        InterceptWait::UntilDecision,
    );

    let real_url = format!("http://127.0.0.1:{upstream_port}/captured?id=7");
    let staged_raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX-Staged: yes\r\n\r\n<h1>Captured Snapshot</h1>".to_vec();
    let sentinel = listeners.stage_show(Some(real_url.clone()), staged_raw);
    assert!(sentinel.starts_with("http://opensuite/show/"));

    // 1) Sentinel redirects to the genuine URL and arms the one-shot without hitting Intercept.
    let redirect = send_raw(
        proxy_port,
        &format!("GET {sentinel} HTTP/1.1\r\nHost: opensuite\r\nConnection: close\r\n\r\n"),
    );
    assert!(redirect.starts_with("HTTP/1.1 302"), "{redirect}");
    assert!(
        redirect
            .to_ascii_lowercase()
            .contains(&format!("location: {}", real_url.to_ascii_lowercase())),
        "{redirect}"
    );
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 0);
    assert!(listeners.held().is_empty());

    // 2) Following the redirect serves the staged response directly, still 0 hits on upstream.
    let first_hit = send_raw(
        proxy_port,
        &format!(
            "GET {real_url} HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\nConnection: close\r\n\r\n"
        ),
    );
    assert!(first_hit.starts_with("HTTP/1.1 200"), "{first_hit}");
    assert!(
        first_hit.to_ascii_lowercase().contains("x-staged: yes"),
        "{first_hit}"
    );
    assert!(
        first_hit.ends_with("<h1>Captured Snapshot</h1>"),
        "{first_hit}"
    );
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 0);
    assert!(listeners.held().is_empty());

    // 3) Disable Intercept and request again -> one-shot was consumed, so live upstream answers!
    listeners.configure_review(
        None,
        &Scope::default(),
        WebSocketReview::default(),
        InterceptWait::UntilDecision,
    );
    let second_hit = send_raw(
        proxy_port,
        &format!(
            "GET {real_url} HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\nConnection: close\r\n\r\n"
        ),
    );
    assert!(second_hit.ends_with("live-origin"), "{second_hit}");
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    // 4) Inline staged response (real_url = None) serves directly at sentinel.
    let inline_url = listeners.stage_show(
        None,
        b"HTTP/1.1 201 Created\r\nContent-Type: text/plain\r\n\r\ninline-body".to_vec(),
    );
    let inline_resp = send_raw(
        proxy_port,
        &format!("GET {inline_url} HTTP/1.1\r\nHost: opensuite\r\nConnection: close\r\n\r\n"),
    );
    assert!(inline_resp.starts_with("HTTP/1.1 201"), "{inline_resp}");
    assert!(inline_resp.ends_with("inline-body"), "{inline_resp}");

    // 5) Unknown token -> 404.
    let missing = send_raw(
        proxy_port,
        "GET http://opensuite/show/does-not-exist HTTP/1.1\r\nHost: opensuite\r\nConnection: close\r\n\r\n",
    );
    assert!(missing.starts_with("HTTP/1.1 404"), "{missing}");

    // 6) Eviction beyond 64 staged items removes the oldest sentinel.
    let mut urls = Vec::new();
    for i in 0..65 {
        urls.push(listeners.stage_show(
            None,
            format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nitem-{i}").into_bytes(),
        ));
    }
    let evicted = send_raw(
        proxy_port,
        &format!(
            "GET {} HTTP/1.1\r\nHost: opensuite\r\nConnection: close\r\n\r\n",
            urls[0]
        ),
    );
    assert!(evicted.starts_with("HTTP/1.1 404"), "{evicted}");
    let kept = send_raw(
        proxy_port,
        &format!(
            "GET {} HTTP/1.1\r\nHost: opensuite\r\nConnection: close\r\n\r\n",
            urls[64]
        ),
    );
    assert!(
        kept.starts_with("HTTP/1.1 200") && kept.ends_with("item-64"),
        "{kept}"
    );

    listeners.stop_all();
}

#[test]
fn strip_proxy_headers_removes_all_proxy_prefixed_headers_and_respects_toggle() {
    let upstream = TcpListener::bind((IPV4, 0)).unwrap();
    let upstream_port = upstream.local_addr().unwrap().port();
    let _echo = std::thread::spawn(move || {
        for stream in upstream.incoming().flatten() {
            let mut s = stream;
            s.set_read_timeout(Some(Duration::from_secs(3))).ok();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 1024];
            while let Ok(n) = s.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                buf.len()
            );
            let _ = s.write_all(reply.as_bytes());
            let _ = s.write_all(&buf);
        }
    });

    let proxy_port = free_port();
    let cfg = ProxyListener::with_port(proxy_port);
    let mut listeners = Listeners::default();
    listeners.start(&cfg, std::slice::from_ref(&cfg)).unwrap();

    // Default: strip_proxy_headers == true -> every Proxy-* header is stripped!
    let stripped = send_raw(
        proxy_port,
        &format!(
            "GET http://127.0.0.1:{upstream_port}/strip HTTP/1.1\r\n\
             Host: 127.0.0.1:{upstream_port}\r\n\
             Proxy-Connection: keep-alive\r\n\
             Proxy-Authorization: Basic c2VjcmV0\r\n\
             Proxy-Custom-Leak: remove-me\r\n\
             X-Keep: ok\r\n\
             Connection: close\r\n\r\n"
        ),
    );
    let lower = stripped.to_ascii_lowercase();
    assert!(!lower.contains("proxy-connection"), "{stripped}");
    assert!(!lower.contains("proxy-authorization"), "{stripped}");
    assert!(!lower.contains("proxy-custom-leak"), "{stripped}");
    assert!(lower.contains("x-keep: ok"), "{stripped}");

    // Disable strip_proxy_headers -> Proxy-* headers pass through to upstream!
    listeners.set_http_options(HttpOptions {
        strip_proxy_headers: false,
        ..HttpOptions::default()
    });
    let preserved = send_raw(
        proxy_port,
        &format!(
            "GET http://127.0.0.1:{upstream_port}/keep HTTP/1.1\r\n\
             Host: 127.0.0.1:{upstream_port}\r\n\
             Proxy-Authorization: Basic c2VjcmV0\r\n\
             Proxy-Custom-Leak: keep-me\r\n\
             Connection: close\r\n\r\n"
        ),
    );
    let lower = preserved.to_ascii_lowercase();
    assert!(
        lower.contains("proxy-authorization: basic c2vjcmv0"),
        "{preserved}"
    );
    assert!(lower.contains("proxy-custom-leak: keep-me"), "{preserved}");

    listeners.stop_all();
}

#[test]
fn ca_key_der_export_and_cert_key_file_import_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let original = Identity::generate().unwrap();
    let cert_der_path = dir.path().join("opensuite-ca.der");
    let key_der_path = dir.path().join("opensuite-ca-key.der");
    original.export_ca_der(&cert_der_path).unwrap();
    original.export_ca_key_der(&key_der_path).unwrap();

    // Non-.der key export must be rejected cleanly.
    assert!(
        original
            .export_ca_key_der(&dir.path().join("bad.txt"))
            .is_err()
    );

    let cert_der = std::fs::read(&cert_der_path).unwrap();
    let key_der = std::fs::read(&key_der_path).unwrap();
    assert_eq!(key_der.as_slice(), original.ca_key_der());

    // DER cert + DER key round-trip
    let from_der = Identity::from_cert_and_key_bytes(&cert_der, &key_der).unwrap();
    assert_eq!(from_der.fingerprint(), original.fingerprint());
    assert_eq!(from_der.spki_fingerprint(), original.spki_fingerprint());

    // PEM cert + DER key round-trip
    let pem_bytes = original.pem().into_bytes();
    let from_pem = Identity::from_cert_and_key_bytes(&pem_bytes, &key_der).unwrap();
    assert_eq!(from_pem.fingerprint(), original.fingerprint());

    // Reject mismatched CA cert + key from another CA
    let other = Identity::generate().unwrap();
    assert!(Identity::from_cert_and_key_bytes(&cert_der, other.ca_key_der()).is_err());

    // Reject non-CA leaf certificate
    let leaf = original
        .server_certificate(Cert::SpecificHostname, "leaf.test")
        .unwrap();
    assert!(Identity::from_cert_and_key_bytes(leaf.der(), &key_der).is_err());

    // Listeners::import_ca_files rotates active runtime CA
    let mut listeners = Listeners::default();
    let cfg = ProxyListener::with_port(free_port());
    listeners.start(&cfg, std::slice::from_ref(&cfg)).unwrap();
    listeners
        .import_ca_files(&cert_der, &key_der, std::slice::from_ref(&cfg))
        .unwrap();
    assert_eq!(
        listeners.current_identity().unwrap().fingerprint(),
        original.fingerprint()
    );
    listeners.stop_all();
}

#[test]
fn rust_tls_protocol_strings_validate_and_reject_invalid() {
    for valid in [
        "",
        "TLS 1.2",
        "TLS 1.3",
        "TLSv1.2",
        "TLSv1.3",
        "TLS 1.2, TLS 1.3",
        "TLSv1.2, TLSv1.3",
        "TLSv1.2 TLSv1.3",
    ] {
        let mut cfg = ProxyListener::with_port(8080);
        cfg.tls_protocols = valid.to_string();
        assert!(
            validate(&[cfg]).is_ok(),
            "expected valid TLS protocols: {valid:?}"
        );
    }
    for invalid in ["SSLv3", "TLS 1.1", "TLSv1.0", "TLSv1.2,"] {
        let mut cfg = ProxyListener::with_port(8080);
        cfg.tls_protocols = invalid.to_string();
        assert!(
            validate(&[cfg]).is_err(),
            "expected invalid TLS protocols: {invalid:?}"
        );
    }
}

#[test]
fn browser_flags_and_embedded_browser_match_rust_defaults() {
    // Non-relaxed still disables HTTPS auto-upgrades and Translate
    let strict = browser_flags::for_testing(false);
    assert!(!strict.iter().any(|f| f == "--disable-web-security"));
    let df_strict = strict
        .iter()
        .find(|f| f.starts_with("--disable-features="))
        .expect("always emits --disable-features");
    assert!(df_strict.contains("HttpsUpgrades"));
    assert!(df_strict.contains("HttpsFirstModeV2"));
    assert!(df_strict.contains("Translate"));
    assert!(!df_strict.contains("BlockInsecurePrivateNetworkRequests"));

    // Relaxed adds full testing flags and combined --disable-features
    let relaxed = browser_flags::for_testing(true);
    for expected in [
        "--disable-web-security",
        "--allow-running-insecure-content",
        "--allow-insecure-localhost",
        "--disable-popup-blocking",
        "--disable-site-isolation-trials",
    ] {
        assert!(
            relaxed.iter().any(|f| f == expected),
            "missing {expected} in {relaxed:?}"
        );
    }
    let df_relaxed = relaxed
        .iter()
        .find(|f| f.starts_with("--disable-features="))
        .unwrap();
    for feat in [
        "HttpsUpgrades",
        "BlockInsecurePrivateNetworkRequests",
        "AutoupgradeMixedContent",
        "CrossOriginOpenerPolicy",
        "CrossOriginEmbedderPolicy",
    ] {
        assert!(df_relaxed.contains(feat), "missing {feat} in {df_relaxed}");
    }

    // GPU defaults to true (no --disable-gpu); setting browser.gpu = false adds --disable-gpu
    let settings = Settings::default();
    let default_flags = browser_flags::from_settings(&settings, true);
    assert!(!default_flags.iter().any(|f| f == "--disable-gpu"));
    assert!(!default_flags.iter().any(|f| f == "--no-sandbox"));

    let log_dir = tempfile::tempdir().unwrap();
    let _ = settings.set_bool(browser_flags::GPU, false);
    let _ = settings.set_bool(browser_flags::NO_SANDBOX, true);
    let _ = settings.set_bool(browser_flags::LOG, true);
    let _ = settings.set(
        browser_flags::LOG_FOLDER,
        &log_dir.path().display().to_string(),
    );
    let custom_flags = browser_flags::from_settings(&settings, true);
    assert!(custom_flags.iter().any(|f| f == "--disable-gpu"));
    assert!(custom_flags.iter().any(|f| f == "--no-sandbox"));
    assert!(custom_flags.iter().any(|f| f == "--enable-logging"));
    assert!(
        custom_flags
            .iter()
            .any(|f| f.starts_with("--log-file=") && f.ends_with(".log"))
    );
    assert!(
        custom_flags
            .iter()
            .any(|f| f.starts_with("--log-net-log=") && f.ends_with("-network.json"))
    );

    // build_launch_args defaults empty start_url to http://opensuite/
    let profile = tempfile::tempdir().unwrap();
    let args = embedded_browser::build_launch_args(
        8080,
        "SPKI_PIN",
        &Settings::default(),
        profile.path(),
        "",
        true,
        true,
    );
    assert_eq!(args.last().map(String::as_str), Some("http://opensuite/"));

    // clear_cache removes cache subdirs while keeping cookies; clear_profile_data removes whole tree
    let cache_dir = profile.path().join("Default").join("Cache");
    let cookies = profile.path().join("Default").join("Cookies");
    std::fs::create_dir_all(&cache_dir).unwrap();
    std::fs::write(cache_dir.join("entry"), b"cached").unwrap();
    std::fs::write(&cookies, b"cookie-db").unwrap();
    embedded_browser::clear_cache(profile.path());
    assert!(!cache_dir.exists());
    assert!(cookies.exists());
    embedded_browser::clear_profile_data(profile.path()).unwrap();
    assert!(!profile.path().exists());
}

#[test]
fn http_message_to_curl_and_rust_settings_strip_proxy_headers_work() {
    let raw = b"POST /api/items?a=1 HTTP/1.1\r\nHost: app.example\r\nContent-Type: application/json\r\nContent-Length: 16\r\nX-Note: it's ok\r\n\r\n{\"name\":\"O'Neil\"}".to_vec();
    let msg = HttpMessage::new(raw);
    let curl = msg.to_curl("https://app.example/api/items?a=1");
    assert!(curl.starts_with("curl -i -s -k -X 'POST' "), "{curl}");
    assert!(
        !curl.to_ascii_lowercase().contains("content-length"),
        "{curl}"
    );
    assert!(curl.contains("-H 'X-Note: it'\\''s ok'"), "{curl}");
    assert!(
        curl.contains("--data-raw '{\"name\":\"O'\\''Neil\"}'"),
        "{curl}"
    );
    assert!(
        curl.ends_with("'https://app.example/api/items?a=1'"),
        "{curl}"
    );

    let mut project = Project::default();
    project.proxy_http.strip_proxy_headers = false;
    let props = rust_settings::export(&project).unwrap();
    assert!(
        props.contains("proxy.opt.stripProxyHeaders=false"),
        "{props}"
    );
    let restored = rust_settings::read(props.as_bytes(), &Project::default()).unwrap();
    assert!(!restored.http.unwrap().strip_proxy_headers);
}

#[test]
fn local_page_and_der_download_follow_active_non_8080_listener_port() {
    let hold = |p| TcpListener::bind((IPV4, p)).ok();
    let _p8080 = hold(8080);
    let _p8081 = hold(8081);
    let active_port = (8082..=u16::MAX).find(|&p| hold(p).is_some()).unwrap();

    let cfg = ProxyListener::with_port(active_port);
    let mut listeners = Listeners::default();
    listeners.start(&cfg, std::slice::from_ref(&cfg)).unwrap();
    let identity = listeners.current_identity().unwrap().clone();

    let web_url = listeners.active()[&active_port]
        .web_interface_url()
        .unwrap();
    assert_eq!(web_url, format!("http://127.0.0.1:{active_port}"));

    for host_header in [format!("127.0.0.1:{active_port}"), "opensuite".to_string()] {
        let html_resp = send_raw(
            active_port,
            &format!(
                "GET http://{host_header}/ HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n\r\n"
            ),
        );
        assert!(html_resp.starts_with("HTTP/1.1 200"), "{html_resp}");
        assert!(html_resp.contains(&format!("{web_url}/")), "{html_resp}");
        assert!(html_resp.contains("href=\"/cert/der\""), "{html_resp}");
        assert!(!html_resp.contains(":8080"), "{html_resp}");
    }

    for cert_path in ["/cert/der", "/cert/download"] {
        let mut sock = TcpStream::connect((IPV4, active_port)).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        write!(
            sock,
            "GET {cert_path} HTTP/1.1\r\nHost: 127.0.0.1:{active_port}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut raw = Vec::new();
        sock.read_to_end(&mut raw).unwrap();
        let sep = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        assert_eq!(&raw[sep + 4..], identity.der());
    }

    listeners.stop_all();
}

#[test]
fn chunked_trailer_kept_connection_and_431_header_limit_work_end_to_end() {
    use std::io::{BufRead, BufReader};
    let origin = TcpListener::bind((IPV4, 0)).unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    let worker = std::thread::spawn(move || {
        let (sock, _) = origin.accept().unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut reader = BufReader::new(sock);
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            assert_ne!(reader.read_line(&mut head).unwrap(), 0);
        }
        reader
            .get_mut()
            .write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n5\r\nhello\r\n0\r\nX-Checksum: abc\r\n\r\n",
            )
            .unwrap();
        head.clear();
        while !head.ends_with("\r\n\r\n") {
            if reader.read_line(&mut head).unwrap() == 0 {
                return;
            }
        }
        reader
            .get_mut()
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: keep-alive\r\n\r\nsecond",
            )
            .unwrap();
    });

    let proxy_port = free_port();
    let mut cfg = ProxyListener::with_port(proxy_port);
    cfg.redirect_host = "127.0.0.1".into();
    cfg.redirect_port = origin_port;
    let mut listeners = Listeners::default();
    listeners.set_http_options(HttpOptions {
        keep_alive: true,
        ..HttpOptions::default()
    });
    listeners.start(&cfg, std::slice::from_ref(&cfg)).unwrap();

    for expected in ["hello", "second"] {
        let resp = send_raw(
            proxy_port,
            &format!(
                "GET http://127.0.0.1:{origin_port}/kept HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nConnection: close\r\n\r\n"
            ),
        );
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
        assert!(resp.ends_with(expected), "{resp}");
    }
    worker.join().unwrap();

    // Oversized head returns 431 and closes cleanly.
    let mut oversize_sock = TcpStream::connect((IPV4, proxy_port)).unwrap();
    oversize_sock
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let _ = oversize_sock.write_all(
        format!(
            "GET http://127.0.0.1:{origin_port}/ HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nX-Pad: {}\r\n\r\n",
            "a".repeat(1024 * 1024 + 64)
        )
        .as_bytes(),
    );
    let mut oversize_resp = String::new();
    let _ = oversize_sock.read_to_string(&mut oversize_resp);
    assert!(oversize_resp.starts_with("HTTP/1.1 431"), "{oversize_resp}");

    let mut project = Project::default();
    assert_eq!(listeners.collect_history(&mut project), 0..3);
    assert_eq!(
        project.entries.iter().map(|e| e.status).collect::<Vec<_>>(),
        [200, 200, 431]
    );
    assert!(
        project
            .entries
            .iter()
            .all(|e| e.listener_port == Some(proxy_port) && e.duration_ms.is_some())
    );
    listeners.stop_all();
}

#[test]
fn live_intercept_capture_response_only_pauses_selected_request_and_drop_returns_403() {
    use kibo::proxy::local_listener::{CaptureOutcome, Decision};
    use std::io::{BufRead, BufReader};

    let origin = TcpListener::bind((IPV4, 0)).unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    let origin_worker = std::thread::spawn(move || {
        for _ in 0..3 {
            let (mut sock, _) = origin.accept().unwrap();
            sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut reader = BufReader::new(&sock);
            let mut head = String::new();
            while !head.ends_with("\r\n\r\n") {
                assert_ne!(reader.read_line(&mut head).unwrap(), 0);
            }
            let path = head
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("/");
            let reply = if head.to_ascii_lowercase().contains("x-edited-a: yes") {
                format!("edited:{path}")
            } else {
                format!("raw:{path}")
            };
            write!(
                sock,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                reply.len(),
                reply
            )
            .unwrap();
        }
    });

    let proxy_port = free_port();
    let cfg = ProxyListener::with_port(proxy_port);
    let mut listeners = Listeners::default();
    listeners.start(&cfg, std::slice::from_ref(&cfg)).unwrap();
    listeners.configure_review(
        Some(ReviewRules::new(
            &kibo::proxy::proxy_server::default_rule_sets(),
            [true, false],
            false,
            [true, true],
        )),
        &Scope::default(),
        WebSocketReview::default(),
        InterceptWait::UntilDecision,
    );

    let fetch = |path: &str| {
        let req = format!(
            "GET http://127.0.0.1:{origin_port}{path} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nConnection: close\r\n\r\n"
        );
        std::thread::spawn(move || send_raw(proxy_port, &req))
    };

    let ca = fetch("/a");
    let wait_held = |count: usize| {
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        loop {
            let held = listeners.held();
            if held.len() >= count {
                return held;
            }
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
    };
    let a = wait_held(1).remove(0);
    let cb = fetch("/b");
    let both = wait_held(2);
    let b = both.iter().find(|h| h.id != a.id).unwrap().clone();

    let edited_a = format!(
        "GET /a HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nX-Edited-A: yes\r\nConnection: close\r\n\r\n"
    )
    .into_bytes();
    let mut cap = listeners.capture_response(a.id, Some(edited_a)).unwrap();

    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    let resp_a_id = loop {
        if let Some(outcome) = cap.poll() {
            match outcome {
                CaptureOutcome::Held(id) => break id,
                other => panic!("unexpected capture outcome: {other:?}"),
            }
        }
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    };

    let current = listeners.held();
    assert_eq!(current.len(), 2);
    assert!(current.iter().any(|h| h.id == b.id));
    assert!(
        current
            .iter()
            .any(|h| h.id == resp_a_id && h.captured_for() == Some(a.id))
    );

    // Drop B -> 403 immediately while A's response stays waiting
    assert_eq!(listeners.decide(&[b.id], Decision::Drop), 1);
    assert!(cb.join().unwrap().starts_with("HTTP/1.1 403"));
    assert_eq!(listeners.held().len(), 1);
    assert_eq!(listeners.decide(&[resp_a_id], Decision::Forward), 1);
    assert!(ca.join().unwrap().ends_with("edited:/a"));

    // Bulk decide forwards originals for C and D
    let cc = fetch("/c");
    let _ = wait_held(1);
    let cd = fetch("/d");
    let cd_held = wait_held(2);
    let ids: Vec<u64> = cd_held.iter().map(|h| h.id).collect();
    assert_eq!(listeners.decide(&ids, Decision::Forward), 2);
    assert!(cc.join().unwrap().ends_with("raw:/c"));
    assert!(cd.join().unwrap().ends_with("raw:/d"));

    origin_worker.join().unwrap();
    listeners.stop_all();
}

#[test]
fn request_rule_order_operator_status_and_quick_exclusion_drive_live_listener() {
    use kibo::{
        core::http_service::HttpService,
        proxy::{
            intercept_exclusion::{self, Kind},
            local_listener::Decision,
        },
    };
    use std::io::{BufRead, BufReader};

    let origin = TcpListener::bind((IPV4, 0)).unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    let worker = std::thread::spawn(move || {
        for _ in 0..4 {
            let (mut sock, _) = origin.accept().unwrap();
            sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut reader = BufReader::new(&sock);
            let mut head = String::new();
            while !head.ends_with("\r\n\r\n") {
                if reader.read_line(&mut head).unwrap() == 0 {
                    break;
                }
            }
            let path = head
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("/");
            let body = format!("ok:{path}");
            write!(
                sock,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
            .unwrap();
        }
    });

    let proxy_port = free_port();
    let cfg = ProxyListener::with_port(proxy_port);
    let mut listeners = Listeners::default();
    listeners.start(&cfg, std::slice::from_ref(&cfg)).unwrap();

    // Start with [A, B], move B first, disable A, and verify live routing only holds matches for B
    let rule_a = ProxyRule::new(false, "and", "URL", "matches", "^/legacy/");
    let rule_b = ProxyRule::new(true, "and", "URL", "matches", "^/admin");
    let mut chain = vec![rule_b, rule_a];

    let svc = HttpService::new("127.0.0.1", origin_port, false);
    let sample = HttpMessage::new(b"GET /admin/users HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec());
    assert!(intercept_exclusion::add(
        &mut chain,
        Kind::Directory,
        Some(&svc),
        Some(&sample)
    ));

    listeners.configure_review(
        Some(ReviewRules::new(
            &[chain, vec![]],
            [true, false],
            false,
            [true, true],
        )),
        &Scope::default(),
        WebSocketReview::default(),
        InterceptWait::UntilDecision,
    );

    let req = |path: &str| {
        format!(
            "GET http://127.0.0.1:{origin_port}{path} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nConnection: close\r\n\r\n"
        )
    };

    // Excluded by quick directory rule (^/admin/) & disabled legacy rule -> passes straight through
    assert!(send_raw(proxy_port, &req("/admin/roles")).ends_with("ok:/admin/roles"));
    assert!(send_raw(proxy_port, &req("/legacy/old")).ends_with("ok:/legacy/old"));
    assert!(listeners.held().is_empty());

    // Sibling /administrator matches rule B (^/admin) and is NOT excluded by ^/admin/ -> held!
    let req_sib = req("/administrator");
    let held_thread = std::thread::spawn(move || send_raw(proxy_port, &req_sib));
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    let held = loop {
        let items = listeners.held();
        if !items.is_empty() {
            break items;
        }
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(held[0].entry.url.path(), "/administrator");
    assert_eq!(listeners.decide(&[held[0].id], Decision::Forward), 1);
    assert!(held_thread.join().unwrap().ends_with("ok:/administrator"));

    // Clean pass-through on final connection
    assert!(send_raw(proxy_port, &req("/public")).ends_with("ok:/public"));
    worker.join().unwrap();
    listeners.stop_all();
}

#[test]
fn response_one_shot_decision_does_not_leak_and_modifiers_preserve_original_server_response() {
    use kibo::proxy::local_listener::{CaptureOutcome, Decision, ResponseModifiers};
    use std::io::{BufRead, BufReader};

    let origin = TcpListener::bind((IPV4, 0)).unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    let worker = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut sock, _) = origin.accept().unwrap();
            sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut reader = BufReader::new(&sock);
            let mut head = String::new();
            while !head.ends_with("\r\n\r\n") {
                if reader.read_line(&mut head).unwrap() == 0 {
                    break;
                }
            }
            let path = head
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("/");
            let body = format!("<input type=\"hidden\" name=\"p\" value=\"{path}\">");
            write!(
                sock,
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX-Frame-Options: DENY\r\nSet-Cookie: sid=1; Secure\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
            .unwrap();
        }
    });

    let proxy_port = free_port();
    let cfg = ProxyListener::with_port(proxy_port);
    let mut listeners = Listeners::default();
    listeners.set_response_modifiers(ResponseModifiers {
        unhide_hidden_fields: true,
        remove_secure_flag: true,
        strip_security_headers: true,
        ..Default::default()
    });
    listeners.start(&cfg, std::slice::from_ref(&cfg)).unwrap();

    // Global response rules are OFF (enabled[1] == false); requests are paused
    listeners.configure_review(
        Some(ReviewRules::new(
            &kibo::proxy::proxy_server::default_rule_sets(),
            [true, false],
            false,
            [true, true],
        )),
        &Scope::default(),
        WebSocketReview::default(),
        InterceptWait::UntilDecision,
    );

    let fetch = |path: &str| {
        let req = format!(
            "GET http://127.0.0.1:{origin_port}{path} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nConnection: close\r\n\r\n"
        );
        std::thread::spawn(move || send_raw(proxy_port, &req))
    };

    let ca = fetch("/one");
    let wait_count = |n: usize| {
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        loop {
            let held = listeners.held();
            if held.len() >= n {
                return held;
            }
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
    };
    let req_a = wait_count(1).remove(0);
    let cb = fetch("/two");
    let both = wait_count(2);
    let req_b = both.iter().find(|h| h.id != req_a.id).unwrap().clone();

    // One-shot Capture response ONLY for transaction A
    let mut cap_a = listeners.capture_response(req_a.id, None).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    let resp_a_id = loop {
        if let Some(outcome) = cap_a.poll() {
            match outcome {
                CaptureOutcome::Held(id) => break id,
                other => panic!("unexpected capture outcome: {other:?}"),
            }
        }
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    };

    // Held response A already has global ResponseModifiers applied and preserves unmodified original
    let held_resp_a = listeners
        .held()
        .into_iter()
        .find(|h| h.id == resp_a_id)
        .unwrap();
    let (orig_text, _) = held_resp_a.before_rules().unwrap();
    assert!(
        orig_text
            .to_ascii_lowercase()
            .contains("x-frame-options: deny")
    );
    assert!(orig_text.contains("type=\"hidden\""));
    assert!(
        !held_resp_a
            .entry
            .response
            .to_ascii_lowercase()
            .contains("x-frame-options")
    );

    // Forward B normally: B's response is NOT held by A's one-shot mark
    assert_eq!(listeners.decide(&[req_b.id], Decision::Forward), 1);
    let reply_b = cb.join().unwrap();
    assert!(!reply_b.to_ascii_lowercase().contains("x-frame-options"));
    assert!(reply_b.contains("type=\"text\""));

    // A's response remained held until explicitly forwarded
    assert_eq!(listeners.held().len(), 1);
    assert_eq!(listeners.decide(&[resp_a_id], Decision::Forward), 1);
    assert!(ca.join().unwrap().contains("type=\"text\""));

    let mut project = Project::default();
    assert_eq!(listeners.collect_history(&mut project), 0..2);
    assert!(project.entries.iter().all(|e| {
        e.original_response
            .as_deref()
            .is_some_and(|raw| raw.to_ascii_lowercase().contains("x-frame-options: deny"))
    }));
    worker.join().unwrap();
    listeners.stop_all();
}

#[test]
fn match_and_replace_separates_http_and_websocket_rules_across_live_listener_and_export() {
    use kibo::proxy::match_replace_rule::{
        MatchReplaceRule, MatchRules, REQ_HEADER, WS_BOTH, WS_TO_SERVER,
    };

    let dir = tempfile::tempdir().unwrap();
    let origin = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let dest = origin.local_addr().unwrap().port();
    let worker = std::thread::spawn(move || {
        let (mut sock, _) = origin.accept().unwrap();
        let _ = sock.set_read_timeout(Some(Duration::from_secs(3)));
        let mut head = Vec::new();
        let mut buf = [0u8; 1024];
        while !head.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = sock.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            head.extend_from_slice(&buf[..n]);
        }
        let body = b"ok";
        let _ = write!(
            sock,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\nok",
            body.len()
        );
        String::from_utf8_lossy(&head).into_owned()
    });

    let mut cfg = ProxyListener::with_port(free_port());
    cfg.redirect_host = "127.0.0.1".into();
    cfg.redirect_port = dest;
    let mut listeners = Listeners::default();
    listeners.start(&cfg, std::slice::from_ref(&cfg)).unwrap();

    let mut rules = MatchRules {
        http: vec![
            MatchReplaceRule {
                enabled: false,
                rule_type: REQ_HEADER.into(),
                name: "Demo".into(),
                match_expr: "^X-Demo:.*$".into(),
                replace: "X-Demo: from-http".into(),
                comment: "Demo".into(),
                literal: false,
            },
            MatchReplaceRule::new(true, REQ_HEADER, "", "X-Order: applied", "Second"),
        ],
        websocket: vec![
            MatchReplaceRule {
                enabled: true,
                rule_type: WS_BOTH.into(),
                name: "Demo".into(),
                match_expr: "hello".into(),
                replace: "world".into(),
                comment: "Demo".into(),
                literal: true,
            },
            MatchReplaceRule::new(true, WS_TO_SERVER, "world", "done", "Second"),
        ],
        http_in_scope: false,
        websocket_in_scope: true,
    };

    // Export and reload rules via properties without losing order, enabled state, or protocol separation.
    let props = rules.to_properties();
    rules = MatchRules::from_properties(&props).unwrap();
    assert!(!rules.http[0].enabled);
    assert!(rules.websocket[0].enabled);
    assert!(!rules.http_in_scope);
    assert!(rules.websocket_in_scope);
    listeners.set_match_rules(rules.clone());

    let reply = send_raw(
        cfg.port,
        &format!(
            "GET http://127.0.0.1:{dest}/ HTTP/1.1\r\nHost: 127.0.0.1:{dest}\r\nX-Demo: keep\r\nConnection: close\r\n\r\n"
        ),
    );
    assert!(reply.ends_with("ok"));
    let seen = worker.join().unwrap();
    let seen_lower = seen.to_ascii_lowercase();
    assert!(seen_lower.contains("x-demo: keep"), "{seen}");
    assert!(seen_lower.contains("x-order: applied"), "{seen}");

    let mut project = Project::default();
    project
        .scope
        .add(&format!("http://127.0.0.1:{dest}/"), false, false)
        .unwrap();
    let url = url::Url::parse(&format!("http://127.0.0.1:{dest}/ws")).unwrap();
    assert_eq!(
        rules
            .apply_ws("hello", true, &url, &project.scope)
            .as_deref(),
        Some("done")
    );
    assert_eq!(listeners.collect_history(&mut project), 0..1);
    assert!(
        std::fs::read_dir(dir.path()).unwrap().all(|e| !e
            .unwrap()
            .path()
            .to_string_lossy()
            .ends_with(".sqlite3"))
    );
    listeners.stop_all();
}
