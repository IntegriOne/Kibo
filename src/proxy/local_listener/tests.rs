use super::*;
use crate::proxy::proxy_listener::Bind;
use std::io::{Read, Write};
use std::net::TcpStream as Client;
use tokio_rustls::rustls::{
    ClientConfig, ClientConnection, RootCertStore, StreamOwned, crypto::aws_lc_rs,
};

#[test]
fn local_service_tls_verifies_the_selected_ca_and_name_for_http_and_websockets() {
    use std::io::{BufRead, BufReader};
    use tokio_rustls::rustls::ServerConnection;
    let origin = TcpListener::bind((IPV4, 0)).unwrap();
    let port = origin.local_addr().unwrap().port();
    let identity = Identity::generate().unwrap();
    let mut service = ProxyListener::with_port(port);
    service.cert = Cert::SpecificHostname;
    service.cert_hostname = "localhost".into();
    let tls = identity.tls(&service).unwrap();
    let worker = thread::spawn(move || {
        for i in 0..4 {
            let (socket, _) = origin.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut stream = StreamOwned::new(ServerConnection::new(tls.clone()).unwrap(), socket);
            if i >= 2 {
                // Verification must fail before the first application byte.
                assert!(!matches!(stream.read(&mut [0; 1]), Ok(1)));
                continue;
            }
            let mut input = BufReader::new(stream);
            let mut head = String::new();
            while !head.ends_with("\r\n\r\n") {
                assert_ne!(input.read_line(&mut head).unwrap(), 0);
            }
            assert_eq!(input.get_ref().conn.server_name(), Some("localhost"));
            assert!(
                head.to_ascii_lowercase()
                    .contains(&format!("host: localhost:{port}\r\n"))
            );
            if i == 0 {
                input
                    .get_mut()
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecure")
                    .unwrap();
            } else {
                input.get_mut().write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n\x81\x02ok").unwrap();
                let mut end = [0; 6];
                input.read_exact(&mut end).unwrap();
                assert_eq!(end, [0x88, 0x80, 1, 2, 3, 4]);
                input.get_mut().write_all(b"\x88\x00").unwrap();
            }
        }
    });
    let mut cfg = ProxyListener::with_port(free_port());
    cfg.redirect_host = IPV4.to_string();
    cfg.redirect_port = port;
    cfg.service_tls = ServiceTls::Localhost;
    let mut runtime = Listeners::default();
    let start = |runtime: &mut Listeners, cfg: &ProxyListener| {
        runtime.start(cfg, std::slice::from_ref(cfg))
    };
    assert!(start(&mut runtime, &cfg).is_err());
    cfg.service_ca = Some(ServiceCa::parse(identity.pem().as_bytes()).unwrap());
    start(&mut runtime, &cfg).unwrap();
    let reply = get(connect(cfg.port), "localhost", "/").unwrap();
    assert!(reply.ends_with(b"secure"));
    let mut ws = BufReader::new(connect(cfg.port));
    ws.get_mut().write_all(b"GET /chat HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n").unwrap();
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        assert_ne!(ws.read_line(&mut head).unwrap(), 0);
    }
    assert!(head.starts_with("HTTP/1.1 101"));
    let mut frame = [0; 4];
    ws.read_exact(&mut frame).unwrap();
    assert_eq!(&frame, b"\x81\x02ok");
    ws.get_mut().write_all(b"\x88\x80\x01\x02\x03\x04").unwrap();
    ws.read_exact(&mut frame[..2]).unwrap();
    assert_eq!(&frame[..2], b"\x88\x00");

    cfg.service_tls = ServiceTls::Address;
    start(&mut runtime, &cfg).unwrap();
    assert!(
        get(connect(cfg.port), "localhost", "/")
            .unwrap()
            .starts_with(b"HTTP/1.1 502")
    );
    cfg.service_tls = ServiceTls::Localhost;
    cfg.service_ca = Some(ServiceCa::parse(Identity::generate().unwrap().der()).unwrap());
    start(&mut runtime, &cfg).unwrap();
    assert!(
        get(connect(cfg.port), "localhost", "/")
            .unwrap()
            .starts_with(b"HTTP/1.1 502")
    );
    worker.join().unwrap();
}

#[test]
fn websocket_retires_both_sockets_on_project_change_without_rebinding() {
    use std::io::{BufRead, BufReader};
    let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut cfg = ProxyListener::with_port(free_port());
    cfg.redirect_host = "127.0.0.1".into();
    cfg.redirect_port = origin.local_addr().unwrap().port();
    let mut runtime = Listeners::default();
    runtime.start(&cfg, std::slice::from_ref(&cfg)).unwrap();
    for _ in 0..2 {
        let mut client = BufReader::new(connect(cfg.port));
        client.get_mut().write_all(b"GET /feed HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n").unwrap();
        let (service, _) = origin.accept().unwrap();
        service
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut service = BufReader::new(service);
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            assert_ne!(service.read_line(&mut head).unwrap(), 0);
        }
        service.get_mut().write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n").unwrap();
        head.clear();
        while !head.ends_with("\r\n\r\n") {
            assert_ne!(client.read_line(&mut head).unwrap(), 0);
        }
        assert!(head.starts_with("HTTP/1.1 101"));
        let mut project = crate::Project::default();
        runtime.set_logging(&project);
        service.get_mut().write_all(b"\x89\x00").unwrap();
        let mut ping = [0; 2];
        client.read_exact(&mut ping).unwrap();
        assert_eq!(ping, [0x89, 0]);
        runtime.begin_project(&project);
        assert_eq!(client.read(&mut ping).unwrap(), 0);
        assert_eq!(service.read(&mut ping).unwrap(), 0);
        assert_eq!(runtime.collect_history(&mut project), 0..0);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn https_negotiates_h2_tracks_streams_and_can_switch_back_to_http11() {
    use hyper::client::conn::http2;
    use hyper_util::rt::TokioExecutor;
    use tokio::net::TcpStream;
    use tokio_rustls::TlsConnector;

    let dead_upstream = DeadUpstream::start();
    let mut cfg = ProxyListener::with_port(free_port());
    cfg.force_tls = true;
    let ca = Identity::generate().unwrap();
    let runtime = Listeners::default();
    let mut route = Route::new(&cfg, &ca).unwrap();
    route.gate = runtime.gate.clone();
    route.live.write().unwrap().upstream_proxies = vec![dead_upstream.proxy_rule("*.invalid")];
    let mut server = Server::start(route).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(ca.der().to_vec().into()).unwrap();
    let mut client = ClientConfig::builder_with_provider(aws_lc_rs::default_provider().into())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let connector = TlsConnector::from(Arc::new(client));
    let port = server.port();
    let connect = || async {
        let tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        connector
            .connect("localhost".try_into().unwrap(), tcp)
            .await
            .unwrap()
    };
    timed(5, async {
        let tls = connect().await;
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
        let (mut client, driver) = http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
        let driver = tokio::spawn(driver);
        let request = |method: Method, path: &str| {
            Request::builder()
                .version(Version::HTTP_2)
                .method(method)
                .uri(format!("https://localhost:{port}{path}"))
                .body(Full::<Bytes>::default())
                .unwrap()
        };
        let (a, b, c) = tokio::join!(
            client.send_request(request(Method::GET, "/?hidden=value")),
            client.send_request(request(Method::GET, "/cert")),
            client.send_request(request(Method::HEAD, "/cert")),
        );
        let a = a.unwrap();
        assert_eq!(a.version(), Version::HTTP_2);
        assert_eq!(a.status(), 200);
        let page = a.into_body().collect().await.unwrap().to_bytes();
        assert!(page.starts_with(b"<!doctype"));
        let markup = std::str::from_utf8(&page).unwrap();
        assert!(markup.contains("/cert/der") && markup.contains(&ca.fingerprint()));
        assert_eq!(
            b.unwrap().into_body().collect().await.unwrap().to_bytes(),
            ca.der()
        );
        let head = c.unwrap();
        assert_eq!(
            head.headers()[header::CONTENT_LENGTH],
            ca.der().len().to_string()
        );
        assert!(
            head.into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .is_empty()
        );
        let rows = std::iter::from_fn(|| server.next_entry()).collect::<Vec<_>>();
        assert_eq!(rows.len(), 3);
        for row in rows {
            assert_eq!(row.status, 200);
            assert!(row.duration_ms.is_some_and(|ms| ms.is_finite() && ms >= 0.));
            assert!(row.request.contains("HTTP/2.0"));
            assert!(row.response.starts_with("HTTP/2.0 200"));
            assert!(!row.request.contains("hidden") && row.url.query().is_none());
            let length = match (row.method.as_str(), row.url.path()) {
                ("HEAD", "/cert") => 0,
                ("GET", "/") => page.len(),
                ("GET", "/cert") => ca.der().len(),
                _ => panic!("unexpected stream"),
            };
            assert_eq!(row.response_bytes, Some(length));
        }
        let mut other = request(Method::GET, "/");
        *other.uri_mut() = "https://example.invalid/".parse().unwrap();
        assert_eq!(client.send_request(other).await.unwrap().status(), 502);
        dead_upstream.assert_contacted();
        // Pausing a stream must not stall the other streams on the same TLS socket.
        runtime.configure_intercept(Some(local_rules([true, false])), &Default::default());
        let blocked = client.send_request(request(Method::GET, "/task"));
        while runtime.held().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // The listener's own pages are available while the application stream waits.
        for path in ["/", "/cert", "/cert/der", "/cert/download"] {
            let page = client
                .send_request(request(Method::GET, path))
                .await
                .unwrap();
            assert_eq!(page.status(), 200);
            assert!(
                !page
                    .into_body()
                    .collect()
                    .await
                    .unwrap()
                    .to_bytes()
                    .is_empty()
            );
        }
        let independent = client
            .send_request(request(Method::GET, "/style.css"))
            .await
            .unwrap();
        assert_eq!(independent.status(), 404);
        let held = runtime.held();
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].entry.url.path(), "/task");
        assert!(held[0].entry.request.contains("HTTP/2.0"));
        runtime.decide(&[held[0].id], Decision::Drop);
        assert_eq!(blocked.await.unwrap().status(), 403);
        cfg.http2 = false;
        server.update(Route::new(&cfg, &ca).unwrap()).unwrap();
        let tls = connect().await;
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));
        driver.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn service_timeouts_distinguish_quiet_unframed_bodies_from_incomplete_responses() {
    use std::io::{BufRead, BufReader};
    let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut cfg = ProxyListener::with_port(free_port());
    cfg.redirect_host = "127.0.0.1".into();
    cfg.redirect_port = origin.local_addr().unwrap().port();
    let mut runtime = Listeners::default();
    runtime.set_http_options(HttpOptions {
        timeouts: Timeouts {
            connect: 0,
            normal: 1,
            open_ended: 1,
        },
        keep_alive: true,
        ..Default::default()
    });
    runtime.start(&cfg, std::slice::from_ref(&cfg)).unwrap();
    let start = |response: &[u8]| {
        let mut client = connect(cfg.port);
        client
            .write_all(b"GET /test HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let (mut service, _) = origin.accept().unwrap();
        service
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut input = BufReader::new(&service);
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            assert_ne!(input.read_line(&mut head).unwrap(), 0);
        }
        service.write_all(response).unwrap();
        (client, service)
    };
    let mut open = start(b"HTTP/1.1 200 OK\r\n\r\nquiet");
    let mut framed = start(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nabc");
    let mut silent = start(b"");
    let mut chunks = start(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n");
    thread::sleep(Duration::from_millis(600));
    chunks.1.write_all(b"1\r\nb\r\n").unwrap();
    let mut data = String::new();
    open.0.read_to_string(&mut data).unwrap();
    assert!(
        data.starts_with("HTTP/1.1 200") && data.ends_with("quiet"),
        "{data}"
    );
    for client in [&mut framed.0, &mut silent.0] {
        data.clear();
        client.read_to_string(&mut data).unwrap();
        assert!(data.starts_with("HTTP/1.1 504"), "{data}");
    }
    chunks.1.write_all(b"1\r\nc\r\n0\r\n\r\n").unwrap();
    data.clear();
    chunks.0.read_to_string(&mut data).unwrap();
    assert!(data.ends_with("abc"), "{data}");
    let mut project = crate::Project::default();
    assert_eq!(runtime.collect_history(&mut project), 0..4);
    assert_eq!(
        project
            .entries
            .iter()
            .filter(|entry| entry.status == 504)
            .count(),
        2
    );
}

#[test]
fn intercept_event_stream_decides_once_before_headers_without_buffering_events() {
    use std::io::BufReader;
    let origin = TcpListener::bind((IPV4, 0)).unwrap();
    let mut cfg = ProxyListener::with_port(free_port());
    cfg.redirect_host = "127.0.0.1".into();
    cfg.redirect_port = origin.local_addr().unwrap().port();
    let mut runtime = Listeners::default();
    runtime.start(&cfg, std::slice::from_ref(&cfg)).unwrap();
    let mut project = crate::Project::default();
    for hold_request in [false, true] {
        runtime.configure_intercept(
            Some(local_rules([hold_request, !hold_request])),
            &project.scope,
        );
        let mut client = connect(cfg.port);
        client
            .write_all(b"GET /events HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        if hold_request {
            let request = wait_for_held(&runtime, 1).remove(0);
            assert!(!request.response && !request.is_event_stream());
            request.set_note("stream check".into());
            runtime.decide(&[request.id], Decision::ForwardAndPauseResponse);
        }
        let (mut service, _) = origin.accept().unwrap();
        service
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        read_head(&mut BufReader::new(&service));
        service.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nTransfer-Encoding: chunked\r\n\r\n").unwrap();
        let response = wait_for_held(&runtime, 1).remove(0);
        assert!(response.response && response.is_event_stream());
        assert_eq!(response.length, None);
        assert_eq!(response.message_length(), None);
        assert_eq!(response.request_was_held(), hold_request);
        assert!(response.entry.response.contains("text/event-stream"));
        client.set_nonblocking(true).unwrap();
        assert_eq!(
            client.peek(&mut [0]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        client.set_nonblocking(false).unwrap();
        if !hold_request {
            runtime.decide(&[response.id], Decision::Drop);
            let mut reply = String::new();
            client.read_to_string(&mut reply).unwrap();
            assert!(reply.starts_with("HTTP/1.1 403"));
            assert!(!reply.contains("text/event-stream"));
            assert_eq!(service.read(&mut [0]).unwrap(), 0);
            assert_eq!(runtime.collect_history(&mut project), 0..1);
            assert_eq!(project.entries[0].status, 403);
            continue;
        }
        assert_eq!(response.note(), "stream check");
        service.write_all(b"b\r\ndata: one\n\n\r\n").unwrap();
        runtime.decide(&[response.id], Decision::Forward);
        let mut client = BufReader::new(client);
        assert!(read_head(&mut client).starts_with("HTTP/1.1 200"));
        let mut first = [0; 16];
        client.read_exact(&mut first).unwrap();
        // HTTP chunk size is hexadecimal. Keep the payload comparison exact.
        assert!(first[0].eq_ignore_ascii_case(&b'b'));
        assert_eq!(&first[1..], b"\r\ndata: one\n\n\r\n");
        assert_eq!(runtime.collect_history(&mut project), 1..1);
        service
            .write_all(b"b\r\ndata: two\n\n\r\n0\r\n\r\n")
            .unwrap();
        let mut rest = String::new();
        client.read_to_string(&mut rest).unwrap();
        assert!(rest.contains("data: two"));
        assert!(runtime.held().is_empty());
        assert_eq!(runtime.collect_history(&mut project), 1..2);
        let row = &project.entries[1];
        assert_eq!(row.annotation.as_ref().unwrap().notes, "stream check");
        assert!(!row.response.contains("data:"));
    }
}

#[test]
fn event_stream_delivers_chunks_before_end_and_counts_one_complete_reply() {
    use std::io::{BufRead, BufReader};
    let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut cfg = ProxyListener::with_port(free_port());
    cfg.redirect_host = "127.0.0.1".into();
    cfg.redirect_port = origin.local_addr().unwrap().port();
    let mut runtime = Listeners::default();
    runtime.start(&cfg, std::slice::from_ref(&cfg)).unwrap();
    let mut client = connect(cfg.port);
    client
        .write_all(b"GET /events HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let (mut service, _) = origin.accept().unwrap();
    service
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut input = BufReader::new(&service);
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        assert_ne!(input.read_line(&mut head).unwrap(), 0);
    }
    service.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nTransfer-Encoding: chunked\r\n\r\nb\r\ndata: one\n\n\r\n").unwrap();
    let mut received = Vec::new();
    while !received.ends_with(b"data: one\n\n") {
        let mut byte = [0];
        client.read_exact(&mut byte).unwrap();
        received.push(byte[0]);
    }
    let mut project = crate::Project::default();
    assert_eq!(runtime.collect_history(&mut project), 0..0);
    let paused = std::time::Instant::now();
    thread::sleep(Duration::from_millis(30));
    let pause_ms = paused.elapsed().as_secs_f64() * 1000.;
    service
        .write_all(b"b\r\ndata: two\n\n\r\n0\r\n\r\n")
        .unwrap();
    client.read_to_end(&mut received).unwrap();
    assert!(received.ends_with(b"data: two\n\n\r\n0\r\n\r\n"));
    assert_eq!(runtime.collect_history(&mut project), 0..1);
    assert_eq!(project.entries[0].response_bytes, Some(received.len()));
    assert!(project.entries[0].duration_ms.unwrap() >= pause_ms);
    assert!(!project.entries[0].response.contains("data:"));
}

#[test]
fn reuses_one_local_service_connection_until_close_or_project_change() {
    use std::io::{BufRead, BufReader};
    let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut cfg = ProxyListener::with_port(free_port());
    cfg.redirect_host = "127.0.0.1".into();
    cfg.redirect_port = origin.local_addr().unwrap().port();
    let mut runtime = Listeners::default();
    runtime.start(&cfg, std::slice::from_ref(&cfg)).unwrap();
    let worker = thread::spawn(move || {
        // The response body is the sequence number of the accepted TCP socket.
        for id in 1..=6 {
            let (socket, _) = origin.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut socket = BufReader::new(socket);
            loop {
                let mut head = String::new();
                if socket.read_line(&mut head).unwrap() == 0 {
                    break;
                }
                while !head.ends_with("\r\n\r\n") {
                    assert_ne!(socket.read_line(&mut head).unwrap(), 0);
                }
                let close = if head.starts_with("GET /close ") {
                    "Connection: close\r\n"
                } else {
                    ""
                };
                write!(
                    socket.get_mut(),
                    "HTTP/1.1 200 OK\r\n{close}Content-Length: 1\r\n\r\n{id}"
                )
                .unwrap();
                if !close.is_empty() {
                    break;
                }
            }
        }
    });
    let check = |path, expected: u8| {
        let reply = get(connect(cfg.port), "localhost", path).unwrap();
        assert!(
            reply.starts_with(b"HTTP/1.1 200") && reply.ends_with(&[expected]),
            "{}",
            String::from_utf8_lossy(&reply)
        );
    };
    check("/", b'1');
    let options = HttpOptions {
        keep_alive: true,
        ..Default::default()
    };
    runtime.set_http_options(options);
    check("/", b'2');
    check("/close", b'2');
    check("/", b'3');
    runtime.begin_project(&crate::Project::default());
    check("/", b'4');
    runtime.set_http_options(HttpOptions {
        close_requests: true,
        ..options
    });
    check("/", b'5');
    check("/", b'6');
    runtime.stop(cfg.port);
    worker.join().unwrap();
}

#[test]
fn local_response_preserves_the_origin_body() {
    let origin = TcpListener::bind((IPV4, 0)).unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let (mut stream, _) = origin.accept().unwrap();
        let mut request = Vec::new();
        let mut byte = [0u8; 1];
        while !request.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte).unwrap();
            request.push(byte[0]);
        }
        assert!(request.starts_with(b"GET /original "));
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\norigin")
            .unwrap();
    });

    let mut cfg = ProxyListener::with_port(free_port());
    cfg.redirect_host = IPV4.to_string();
    cfg.redirect_port = origin_port;
    cfg.invisible = true;
    let mut runtime = Listeners::default();
    runtime.start(&cfg, std::slice::from_ref(&cfg)).unwrap();

    let reply = get(connect(cfg.port), "example.test", "/original").unwrap();
    assert!(
        reply.ends_with(b"origin"),
        "reply received by client: {}",
        String::from_utf8_lossy(&reply)
    );
    server.join().unwrap();
    runtime.stop(cfg.port);
}

fn free_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Starts a `Listeners` runtime on a freshly allocated port. The bind-release-
/// rebind window of [`free_port`] can lose a race under parallel tests, so an
/// `AddrInUse` collision retries with a new port instead of failing the run.
fn start_on_free_port(
    listeners: &mut Listeners,
    extra: &[ProxyListener],
    build: impl Fn(u16) -> ProxyListener,
) -> Result<ProxyListener> {
    for _ in 0..16 {
        let cfg = build(free_port());
        match listeners.start(&cfg, extra) {
            Ok(()) => return Ok(cfg),
            Err(err)
                if err
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::AddrInUse) =>
            {
                continue;
            }
            Err(err) => return Err(err),
        }
    }
    Err("no free listener port after 16 retries".into())
}

/// Deterministic loopback upstream proxy that immediately closes accepted
/// connections so tests asserting `502` on non-local `*.invalid` hosts never
/// depend on live OS DNS latency or resolver timeouts.
struct DeadUpstream {
    port: u16,
    contacted: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}

impl DeadUpstream {
    fn start() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let contacted = Arc::new(AtomicBool::new(false));
        let accepted = Arc::clone(&contacted);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let worker = thread::spawn(move || {
            for stream in listener.incoming() {
                if stop_flag.load(Ordering::Relaxed) {
                    break;
                }
                let stream = stream.expect("accept loopback connection");
                accepted.store(true, Ordering::Relaxed);
                drop(stream);
            }
        });
        Self {
            port,
            contacted,
            stop,
            worker: Some(worker),
        }
    }

    // A DNS failure would also return 502. Verify each request reached the fixture.
    fn assert_contacted(&self) {
        assert!(
            self.contacted.swap(false, Ordering::Relaxed),
            "expected the request to reach the loopback upstream"
        );
    }

    fn proxy_rule(&self, host_pattern: &str) -> crate::core::upstream_proxy::UpstreamProxy {
        crate::core::upstream_proxy::UpstreamProxy {
            enabled: true,
            kind: crate::core::upstream_proxy::ProxyType::Http,
            host: "127.0.0.1".into(),
            port: self.port,
            user: String::new(),
            pass: String::new(),
            host_pattern: host_pattern.into(),
        }
    }
}

impl Drop for DeadUpstream {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = Client::connect((Ipv4Addr::LOCALHOST, self.port));
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
fn connect(port: u16) -> Client {
    let c = Client::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    c
}
fn get(mut stream: impl Read + Write, host: &str, path: &str) -> std::io::Result<Vec<u8>> {
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    )?;
    let mut response = Vec::new();
    stream.read_to_end(&mut response)?;
    Ok(response)
}
fn tls_client(port: u16, ca: &Identity) -> StreamOwned<ClientConnection, Client> {
    trusted_client(port, ca.der(), "localhost")
}

fn trusted_client(port: u16, public: &[u8], name: &str) -> StreamOwned<ClientConnection, Client> {
    let mut roots = RootCertStore::empty();
    roots.add(public.to_vec().into()).unwrap();
    let config = ClientConfig::builder_with_provider(aws_lc_rs::default_provider().into())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let conn = ClientConnection::new(config.into(), name.to_string().try_into().unwrap()).unwrap();
    StreamOwned::new(conn, connect(port))
}
fn tls(port: u16, ca: &Identity) -> std::io::Result<Vec<u8>> {
    get(tls_client(port, ca), "localhost", "/")
}

#[test]
fn ipv6_loopback_preserves_the_fixed_destination_for_http_and_websockets() {
    use std::io::{BufRead, BufReader};
    let origin = TcpListener::bind((IPV6, 0)).unwrap();
    let destination = origin.local_addr().unwrap();
    let mut cfg = ProxyListener::with_port(free_port());
    cfg.bind = Bind::Specific;
    cfg.bind_address = "::1".into();
    cfg.redirect_host = "::1".into();
    cfg.redirect_port = destination.port();
    let ca = Identity::generate().unwrap();
    let mut server = Server::start(Route::new(&cfg, &ca).unwrap()).unwrap();
    let address = server.address();
    assert_eq!(address.ip(), IPV6);
    assert_eq!(address.to_string(), cfg.interface_label());
    assert_eq!(destination.to_string(), cfg.redirect_label());
    let worker = thread::spawn(move || {
        for upgrade in [false, true] {
            let (socket, _) = origin.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut reader = BufReader::new(socket);
            let mut head = String::new();
            while !head.ends_with("\r\n\r\n") {
                assert_ne!(reader.read_line(&mut head).unwrap(), 0);
            }
            assert!(
                head.to_ascii_lowercase()
                    .contains(&format!("host: {destination}\r\n"))
            );
            if upgrade {
                reader.get_mut().write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n\x88\x00").unwrap();
            } else {
                reader
                    .get_mut()
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nv6")
                    .unwrap();
            }
        }
    });
    let connect = || {
        let socket = Client::connect(address).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        socket
    };
    assert!(
        get(connect(), &address.to_string(), "/local")
            .unwrap()
            .ends_with(b"v6")
    );
    let row = server.next_entry().unwrap();
    assert_eq!(row.server_ip, Some(IPV6));
    assert_eq!(row.url.as_str(), format!("http://{address}/local"));
    let mut client = BufReader::new(connect());
    write!(client.get_mut(),"GET /chat HTTP/1.1\r\nHost: {address}\r\nOrigin: http://{address}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n").unwrap();
    let mut line = String::new();
    client.read_line(&mut line).unwrap();
    assert!(line.starts_with("HTTP/1.1 101"), "{line}");
    worker.join().unwrap();
}

#[test]
fn binds_localhost_and_releases_the_port_even_with_idle_clients() {
    let cert = Identity::generate().unwrap();
    let dead_upstream = DeadUpstream::start();
    let cfg = ProxyListener::with_port(free_port());
    let route = Route::new(&cfg, &cert).unwrap();
    route.live.write().unwrap().upstream_proxies = vec![dead_upstream.proxy_rule("*.invalid")];
    let server = Server::start(route.clone()).unwrap();
    assert!(Server::start(route).is_err());
    let _idle = connect(cfg.port);
    assert!(
        get(connect(cfg.port), "localhost", "/")
            .unwrap()
            .starts_with(b"HTTP/1.1 200")
    );
    assert!(
        get(connect(cfg.port), "localhost", "/cert")
            .unwrap()
            .ends_with(cert.der())
    );
    assert!(
        get(connect(cfg.port), "other.invalid", "/")
            .unwrap()
            .starts_with(b"HTTP/1.1 502")
    );
    dead_upstream.assert_contacted();
    assert!(
        get(connect(cfg.port), "localhost", "http://other.invalid/docs")
            .unwrap()
            .starts_with(b"HTTP/1.1 502")
    );
    dead_upstream.assert_contacted();
    drop(server);
    assert!(TcpListener::bind((Ipv4Addr::LOCALHOST, cfg.port)).is_ok());
}

#[test]
fn tls_validates_exported_ca_and_rotates_without_closing_the_listener() {
    let ca = Identity::generate().unwrap();
    let mut cfg = ProxyListener::with_port(free_port());
    cfg.force_tls = true;
    let mut server = Server::start(Route::new(&cfg, &ca).unwrap()).unwrap();
    let reply = tls(cfg.port, &ca).unwrap();
    assert!(reply.starts_with(b"HTTP/1.1 200"));
    assert_eq!(
        server.next_entry().unwrap().response_bytes,
        Some(reply.len())
    );
    assert_eq!(inspect_ca(ca.pem().as_bytes()).unwrap().1, ca.fingerprint());
    assert_eq!(inspect_ca(ca.der()).unwrap().1, ca.fingerprint());
    assert!(inspect_ca(b"not a certificate").is_err());
    let next = Identity::generate().unwrap();
    assert_ne!(ca.fingerprint(), next.fingerprint());
    for version in ["TLS 1.2", "TLS 1.3"] {
        cfg.tls_protocols = version.into();
        server.update(Route::new(&cfg, &next).unwrap()).unwrap();
        assert!(tls(cfg.port, &ca).is_err());
        assert!(tls(cfg.port, &next).unwrap().starts_with(b"HTTP/1.1 200"));
    }
}

#[test]
fn certificate_selection_matches_the_tls_peer_and_survives_ca_rotation() {
    let mut runtime = Listeners::default();
    let mut cfg = ProxyListener::with_port(free_port());
    cfg.force_tls = true;
    cfg.cert = Cert::SelfSigned;
    runtime.start(&cfg, std::slice::from_ref(&cfg)).unwrap();
    let identity = runtime.current_identity().unwrap();
    let independent = identity
        .server_certificate(Cert::SelfSigned, "")
        .unwrap()
        .der()
        .to_vec();
    let old_ca = identity.der().to_vec();
    assert!(tls(cfg.port, identity).is_err());
    let check = |cfg: &ProxyListener, root: &[u8], expected: &[u8]| {
        let name = local_host(cfg);
        let mut client = trusted_client(cfg.port, root, &name);
        let reply = get(&mut client, &name, "/cert/download").unwrap();
        assert!(reply.ends_with(root));
        assert_eq!(
            client.conn.peer_certificates().unwrap()[0].as_ref(),
            expected
        );
    };
    check(&cfg, &independent, &independent);
    runtime.rotate(std::slice::from_ref(&cfg)).unwrap();
    let identity = runtime.current_identity().unwrap();
    assert_ne!(identity.der(), old_ca);
    assert_eq!(
        identity
            .server_certificate(Cert::SelfSigned, "")
            .unwrap()
            .der()
            .as_ref(),
        independent
    );
    check(&cfg, &independent, &independent);

    cfg.cert = Cert::SpecificHostname;
    for (name, other) in [("localhost", "127.0.0.1"), ("127.0.0.1", "localhost")] {
        cfg.cert_hostname = name.into();
        runtime.start(&cfg, std::slice::from_ref(&cfg)).unwrap();
        let identity = runtime.current_identity().unwrap();
        let cert = identity.server_certificate(cfg.cert, name).unwrap();
        check(&cfg, identity.der(), cert.der().as_ref());
        assert!(get(trusted_client(cfg.port, identity.der(), other), other, "/").is_err());
    }
    cfg.cert_hostname = "example.invalid".into();
    runtime.start(&cfg, std::slice::from_ref(&cfg)).unwrap();
    let identity = runtime.current_identity().unwrap();
    let custom_name_cert = identity
        .server_certificate(cfg.cert, "example.invalid")
        .unwrap();
    let mut tls_peer = trusted_client(cfg.port, identity.der(), "example.invalid");
    let _ = get(&mut tls_peer, "localhost", "/").unwrap();
    assert_eq!(
        tls_peer.conn.peer_certificates().unwrap()[0].as_ref(),
        custom_name_cert.der().as_ref()
    );
    assert!(
        get(
            trusted_client(cfg.port, identity.der(), "other.invalid"),
            "other.invalid",
            "/"
        )
        .is_err()
    );
    assert_eq!(runtime.active()[&cfg.port].port(), cfg.port);
}

#[test]
fn scoped_history_filters_before_enqueue_and_rechecks_before_save() {
    use crate::{
        Project,
        core::{history_filter::ProxyLogging, scope::Rule},
    };
    let cfg = ProxyListener::with_port(free_port());
    let mut project = Project::default();
    project.proxy_logging = ProxyLogging::InScope;
    let mut runtime = Listeners::default();
    runtime.begin_project(&project);
    runtime.start(&cfg, std::slice::from_ref(&cfg)).unwrap();
    let request = || get(connect(cfg.port), "localhost", "/cert").unwrap();
    request(); // No scope yet. Adding a rule must not bring this request back.
    let url = format!("http://127.0.0.1:{}/cert", cfg.port);
    project
        .scope
        .put(None, Rule::from_prefix(&url, false, false).unwrap())
        .unwrap();
    runtime.update_scope(&project.scope);
    request();
    assert_eq!(runtime.collect_history(&mut project), 0..1);
    request();
    project.scope.remove(0);
    runtime.update_scope(&project.scope);
    assert_eq!(runtime.collect_history(&mut project), 1..1);
    request();
    runtime.stop(cfg.port);
    assert!(!runtime.needs_poll());
    assert_eq!(runtime.missed(), 0);
}

#[test]
fn websocket_negotiates_only_offered_protocols_and_relays_compressed_fragments() {
    use std::io::{BufRead, BufReader};
    let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut cfg = ProxyListener::with_port(free_port());
    cfg.redirect_host = "127.0.0.1".into();
    cfg.redirect_port = origin.local_addr().unwrap().port();
    let mut runtime = Listeners::default();
    runtime.set_http_options(HttpOptions {
        strip_ws_extensions: false,
        ..Default::default()
    });
    runtime.start(&cfg, std::slice::from_ref(&cfg)).unwrap();
    runtime.configure_intercept_with_websocket(
        Some(local_rules([false, false])),
        &Default::default(),
        WebSocketReview {
            server_to_client: true,
            ..Default::default()
        },
    );
    const REQUEST: &[u8] = b"GET /chat HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: chat.v2, chat.v1\r\nSec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n\r\n";
    // Compressed "Hello" split around a ping, followed by a close.
    const FRAMES: &[u8] = b"\x41\x03\xf2\x48\xcd\x89\x00\x80\x04\xc9\xc9\x07\x00\x88\x00";
    let worker = thread::spawn(move || {
        for (protocol, params) in [
            ("chat.v1", "client_max_window_bits=12"),
            ("unoffered", "client_max_window_bits=12"),
            ("chat.v1", "client_max_window_bits=17"),
        ] {
            let (mut service, _) = origin.accept().unwrap();
            service
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut input = BufReader::new(&service);
            let mut head = String::new();
            while !head.ends_with("\r\n\r\n") {
                assert_ne!(input.read_line(&mut head).unwrap(), 0);
            }
            assert!(head.contains("chat.v2, chat.v1"));
            assert!(head.contains("permessage-deflate; client_max_window_bits"));
            write!(service,"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nSec-WebSocket-Protocol: {protocol}\r\nSec-WebSocket-Extensions: permessage-deflate; {params}\r\n\r\n").unwrap();
            if protocol == "chat.v1" && params.ends_with("12") {
                service.write_all(FRAMES).unwrap();
                let mut close = [0; 6];
                service.read_exact(&mut close).unwrap();
            }
        }
    });
    let mut client = BufReader::new(connect(cfg.port));
    client.get_mut().write_all(REQUEST).unwrap();
    let mut header = String::new();
    while !header.ends_with("\r\n\r\n") {
        assert_ne!(client.read_line(&mut header).unwrap(), 0);
    }
    assert!(header.starts_with("HTTP/1.1 101"), "{header}");
    assert!(header.contains("chat.v1") && !header.contains("chat.v2"));
    assert!(header.contains("permessage-deflate; client_max_window_bits=12"));
    let mut frames = [0; FRAMES.len()];
    client.read_exact(&mut frames).unwrap();
    assert_eq!(&frames, FRAMES);
    assert!(runtime.held().is_empty());
    client
        .get_mut()
        .write_all(b"\x88\x80\x01\x02\x03\x04")
        .unwrap();
    for _ in 0..2 {
        let mut client = connect(cfg.port);
        client.write_all(REQUEST).unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 502"), "{response}");
    }
    worker.join().unwrap();
    let mut project = crate::Project::default();
    assert_eq!(runtime.collect_history(&mut project), 0..3);
    assert!(project.entries[0].request.contains("chat.v1"));
    assert!(project.entries[0].response.contains("chat.v1"));
}

fn read_head(stream: &mut impl std::io::BufRead) -> String {
    let mut header = String::new();
    while !header.ends_with("\r\n\r\n") {
        assert_ne!(stream.read_line(&mut header).unwrap(), 0);
    }
    header
}

#[test]
fn intercept_local_websocket_opening_waits_before_connect_and_before_101() {
    use std::io::BufReader;
    let origin = TcpListener::bind((IPV4, 0)).unwrap();
    origin.set_nonblocking(true).unwrap();
    let mut cfg = ProxyListener::with_port(free_port());
    cfg.redirect_host = "127.0.0.1".into();
    cfg.redirect_port = origin.local_addr().unwrap().port();
    let mut runtime = Listeners::default();
    runtime.start(&cfg, std::slice::from_ref(&cfg)).unwrap();
    runtime.configure_intercept(Some(local_rules([true, false])), &Default::default());
    let mut bad = BufReader::new(connect(cfg.port));
    bad.get_mut().write_all(b"GET /chat HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n").unwrap();
    assert!(read_head(&mut bad).starts_with("HTTP/1.1 400"));
    assert!(runtime.held().is_empty());

    for decision in [None, Some(Decision::Drop), Some(Decision::Forward)] {
        let mut client = BufReader::new(connect(cfg.port));
        client.get_mut().write_all(b"GET /chat?mode=omitted HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n").unwrap();
        let request = wait_for_held(&runtime, 1).remove(0);
        assert!(request.is_websocket_upgrade() && !request.response);
        assert!(request.entry.request.contains("omitted"));
        assert!(
            request
                .entry
                .request
                .to_ascii_lowercase()
                .contains("sec-websocket-key")
        );
        assert_eq!(
            origin.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        let Some(decision) = decision else {
            runtime.decide(&[request.id], Decision::Drop);
            assert!(read_head(&mut client).starts_with("HTTP/1.1 403"));
            assert_eq!(
                origin.accept().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
            continue;
        };
        request.set_note("local opening".into());
        runtime.decide(&[request.id], Decision::ForwardAndPauseResponse);
        let until = std::time::Instant::now() + Duration::from_secs(2);
        let mut service = loop {
            if let Ok((stream, _)) = origin.accept() {
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                break BufReader::new(stream);
            }
            assert!(std::time::Instant::now() < until);
            thread::sleep(Duration::from_millis(5));
        };
        read_head(&mut service);
        service.get_mut().write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n\x81\x02ok").unwrap();
        let reply = wait_for_held(&runtime, 1).remove(0);
        assert!(reply.response && reply.is_websocket_upgrade());
        assert_eq!(reply.entry.status, 101);
        assert_eq!(reply.note(), "local opening");
        let mut buf = [0; 4];
        client.get_mut().set_nonblocking(true).unwrap();
        assert_eq!(
            client.get_ref().peek(&mut buf).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        client.get_mut().set_nonblocking(false).unwrap();
        runtime.decide(&[reply.id], decision);
        let head = read_head(&mut client);
        if decision == Decision::Drop {
            assert!(head.starts_with("HTTP/1.1 403"));
            assert_eq!(service.read(&mut buf).unwrap(), 0);
            let mut body = Vec::new();
            client.read_to_end(&mut body).unwrap();
            assert!(!body.ends_with(b"\x81\x02ok"));
        } else {
            assert!(head.starts_with("HTTP/1.1 101"));
            client.read_exact(&mut buf).unwrap();
            assert_eq!(&buf, b"\x81\x02ok");
        }
    }
}
#[test]
fn intercept_local_websocket_frames_wait_in_both_directions_without_exposing_payloads() {
    use std::io::{BufReader, ErrorKind};

    const CLIENT: &[u8] = b"\x81\x82\x01\x02\x03\x04ik";
    const SERVER: &[u8] = b"\x82\x06sample";
    let origin = TcpListener::bind((IPV4, 0)).unwrap();
    let mut cfg = ProxyListener::with_port(free_port());
    cfg.redirect_host = "127.0.0.1".into();
    cfg.redirect_port = origin.local_addr().unwrap().port();
    let mut runtime = Listeners::default();
    runtime.start(&cfg, std::slice::from_ref(&cfg)).unwrap();
    runtime.configure_intercept_with_websocket(
        Some(local_rules([false, false])),
        &Default::default(),
        WebSocketReview {
            client_to_server: true,
            server_to_client: true,
            in_scope_only: false,
        },
    );

    let mut client = BufReader::new(connect(cfg.port));
    client.get_mut().write_all(b"GET /chat HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n").unwrap();
    origin.set_nonblocking(true).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    let mut service = loop {
        match origin.accept() {
            Ok((socket, _)) => break BufReader::new(socket),
            Err(e) if e.kind() == ErrorKind::WouldBlock && std::time::Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("loopback upgrade did not reach service: {e}"),
        }
    };
    service.get_mut().set_nonblocking(false).unwrap();
    service
        .get_mut()
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    read_head(&mut service);
    service.get_mut().write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n").unwrap();
    assert!(read_head(&mut client).starts_with("HTTP/1.1 101"));

    client.get_mut().write_all(CLIENT).unwrap();
    service.get_mut().write_all(SERVER).unwrap();
    let pending = wait_for_held(&runtime, 2);
    let outgoing = pending.iter().find(|frame| !frame.response).unwrap();
    let incoming = pending.iter().find(|frame| frame.response).unwrap();
    assert_eq!(outgoing.websocket_frame(), Some(WebSocketFrameKind::Text));
    assert_eq!(incoming.websocket_frame(), Some(WebSocketFrameKind::Binary));
    assert_eq!(incoming.length, Some(6));
    assert!(!incoming.entry.request.contains("sample"));
    assert!(incoming.entry.response.is_empty());
    assert!(outgoing.exclusion_context().is_none());
    for stream in [client.get_mut(), service.get_mut()] {
        stream.set_nonblocking(true).unwrap();
        assert_eq!(
            stream.peek(&mut [0]).unwrap_err().kind(),
            ErrorKind::WouldBlock
        );
        stream.set_nonblocking(false).unwrap();
    }

    // Resolve the server frame first. Keep the client frame waiting until an explicit Forward.
    assert_eq!(
        runtime.decide(&[outgoing.id], Decision::ForwardAndPauseResponse),
        0
    );
    assert_eq!(runtime.decide(&[incoming.id], Decision::Drop), 1);
    service.get_mut().write_all(b"\x89\x00").unwrap();
    let mut ping = [0; 2];
    client.read_exact(&mut ping).unwrap();
    assert_eq!(&ping, b"\x89\x00");
    assert_eq!(runtime.held()[0].id, outgoing.id);
    assert_eq!(runtime.decide(&[outgoing.id], Decision::Forward), 1);
    let mut wire = [0; CLIENT.len()];
    service.read_exact(&mut wire).unwrap();
    assert_eq!(&wire, CLIENT);
    assert!(runtime.held().is_empty());

    let mut project = crate::Project::default();
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while runtime.recorded_frames() < 2 {
        runtime.collect_history(&mut project);
        assert!(std::time::Instant::now() < deadline);
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(project.entries.len(), 1);
    let frames = &project.entries[0].frames;
    assert_eq!(frames.len(), 2); // The forwarded text and the ping, not the dropped binary.
    assert!(frames.iter().all(|frame| frame.payload_len() != 6));
}

#[test]
fn websocket_handshake_and_live_frames_share_one_history_entry() {
    use std::io::BufReader;
    const CLIENT: &[u8] = b"\x81\x82\x01\x02\x03\x04ik";
    let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut cfg = ProxyListener::with_port(free_port());
    cfg.redirect_host = "127.0.0.1".into();
    cfg.redirect_port = origin.local_addr().unwrap().port();
    let mut runtime = Listeners::default();
    let mut project = crate::Project::default();
    project.proxy_logging = crate::core::history_filter::ProxyLogging::InScope;
    let url = format!("http://127.0.0.1:{}/chat", cfg.port);
    project
        .scope
        .put(
            None,
            crate::core::scope::Rule::from_prefix(&url, false, false).unwrap(),
        )
        .unwrap();
    runtime.begin_project(&project);
    // This upgrade fills the HTTP history. The live socket must keep logging.
    let test_limit = 100;
    runtime.row_limit = Some(test_limit);
    runtime.recorded = test_limit - 1;
    runtime.start(&cfg, std::slice::from_ref(&cfg)).unwrap();
    let mut client = BufReader::new(connect(cfg.port));
    let worker = thread::spawn(move || {
        let (socket, _) = origin.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut server = BufReader::new(socket);
        let headers = read_head(&mut server);
        assert!(headers.starts_with("GET /chat HTTP/1.1"));
        assert!(headers.to_ascii_lowercase().contains("cookie: private"));
        assert!(
            !headers
                .to_ascii_lowercase()
                .contains("sec-websocket-extensions")
        );
        server.get_mut().write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n\x81\x02ok").unwrap();
        let mut incoming = [0; 8];
        server.read_exact(&mut incoming).unwrap();
        assert_eq!(incoming, CLIENT);
        server.get_mut().write_all(b"\x8a\x00").unwrap();
        server.read_exact(&mut incoming).unwrap();
        assert_eq!(incoming, CLIENT);
        server.get_mut().write_all(b"\x82\x7e\x00\x7e").unwrap();
        server.get_mut().write_all(&[7; 126]).unwrap();
        server.read_exact(&mut incoming).unwrap();
        assert_eq!(incoming, CLIENT);
        server.get_mut().write_all(b"\x8a\x00").unwrap();
        let mut close = [0; 6];
        server.read_exact(&mut close).unwrap();
        assert_eq!(close, [0x88, 0x80, 1, 2, 3, 4]);
        server.get_mut().write_all(b"\x88\x00").unwrap();
    });
    let mut opening = b"GET /chat HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Extensions: permessage-deflate\r\nCookie: private\r\n\r\n".to_vec();
    opening.extend_from_slice(CLIENT);
    client.get_mut().write_all(&opening).unwrap();
    let head = read_head(&mut client);
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    assert!(
        head.to_lowercase().contains("connection: upgrade"),
        "{head}"
    );
    let mut first = [0; 6];
    client.read_exact(&mut first).unwrap();
    assert_eq!(&first, b"\x81\x02ok\x8a\x00");
    assert_eq!(runtime.collect_history(&mut project), 0..1);
    assert_eq!(project.entries[0].status, 101);
    assert_eq!(project.entries[0].response_bytes, Some(head.len()));
    assert!(!runtime.history.http_enabled());
    assert!(runtime.needs_poll());
    client.get_mut().write_all(CLIENT).unwrap();
    let mut reply = [0; 130];
    client.read_exact(&mut reply).unwrap();
    // This exchange still reaches the service but must stay out of the queue,
    // even when scope is restored before the next history drain.
    runtime.update_scope(&Default::default());
    client.get_mut().write_all(CLIENT).unwrap();
    let mut pong = [0; 2];
    client.read_exact(&mut pong).unwrap();
    assert_eq!(pong, [0x8a, 0]);
    runtime.update_scope(&project.scope);
    assert_eq!(&reply[4..], &[7; 126]);
    client
        .get_mut()
        .write_all(b"\x88\x80\x01\x02\x03\x04")
        .unwrap();
    let mut close = Vec::new();
    client.read_to_end(&mut close).unwrap();
    assert_eq!(close, [0x88, 0]);
    worker.join().unwrap();
    runtime.stop(cfg.port);
    assert_eq!(runtime.collect_history(&mut project), 1..1);
    let frames = &project.entries[0].frames;
    assert_eq!(frames.len(), 7);
    assert!(
        frames
            .iter()
            .all(|f| f.listener_port == Some(cfg.port) && f.connection_id == Some(1))
    );
    assert!(
        frames
            .iter()
            .any(|f| f.direction == "receive" && f.opcode == 1 && f.data == "ok")
    );
    assert!(
        frames
            .iter()
            .any(|f| f.direction == "receive" && f.opcode == 2 && f.payload_len() == 126)
    );
    assert!(
        frames
            .iter()
            .any(|f| f.direction == "send" && f.opcode == 1 && f.payload_len() == 2)
    );
    let dir = tempfile::tempdir().unwrap();
    let har = dir.path().join("frames.har");
    project.export_har(&har, &[0]).unwrap();
    let saved = crate::Project::from_har(&std::fs::read(har).unwrap()).unwrap();
    assert_eq!(saved.entries[0].frames[4].payload_len(), 126);
}

#[test]
fn bounded_history_keeps_frames_behind_their_handshake() {
    let mut project = crate::Project::from_har(
        br#"{"log":{"entries":[{"request":{"method":"GET","url":"ws://localhost/chat"},"response":{"status":101}}]}}"#,
    ).unwrap();
    let opening = project.entries.pop().unwrap();
    let mut runtime = Listeners::default();
    runtime.begin_project(&project);
    runtime.history.push(opening.clone());
    let log = runtime.history.push(opening).unwrap();
    log.frame(false, 1, 3, "one".into(), false, None, None);
    log.frame(false, 1, 3, "two".into(), false, None, None);
    assert_eq!(runtime.collect_history_batch(&mut project, 1), 0..1);
    assert_eq!(runtime.history_depth().1, 2);
    assert_eq!(runtime.collect_history_batch(&mut project, 1), 1..2);
    assert_eq!(runtime.history_depth().1, 1);
    runtime.collect_history(&mut project);
    assert!(project.entries[0].frames.is_empty());
    assert_eq!(project.entries[1].frames[0].data, "one");
    assert_eq!(project.entries[1].frames[1].data, "two");
    assert_eq!(runtime.missed(), 0);
}

#[test]
fn deleting_local_frames_reopens_only_their_slots_on_the_same_connection() {
    let mut project = crate::Project::from_har(
        br#"{"log":{"entries":[
        {"request":{"method":"GET","url":"ws://localhost/chat"},"response":{"status":101},
        "_webSocketMessages":[{"type":"receive","opcode":1,"data":"imported"}]}
    ]}}"#,
    )
    .unwrap();
    let mut runtime = Listeners::default();
    runtime.begin_project(&project);
    let mut opening = project.entries[0].clone();
    opening.frames.clear();
    let test_limit = 100;
    runtime.row_limit = Some(test_limit);
    let log = runtime.history.push(opening).unwrap();
    for i in 0..test_limit {
        log.frame(false, 1, 7, String::new(), false, None, None);
        if i % 50 == 49 {
            runtime.collect_history(&mut project);
        }
    }
    runtime.collect_history(&mut project);
    assert_eq!(runtime.recorded_frames(), test_limit);
    assert_eq!(runtime.remove_frames(&mut project, &[(0, 0)].into()), 1);
    assert_eq!(runtime.recorded_frames(), test_limit);
    log.frame(false, 1, 9, String::new(), false, None, None);
    runtime.collect_history(&mut project);
    assert_eq!(runtime.missed(), 1);
    assert_eq!(
        runtime.remove_frames(&mut project, &[(1, 0), (1, 1)].into()),
        2
    );
    assert_eq!(runtime.recorded_frames(), test_limit - 2);
    log.frame(true, 2, 15, String::new(), false, None, None);
    log.frame(false, 2, 17, String::new(), false, None, None);
    runtime.collect_history(&mut project);
    assert_eq!(runtime.recorded_frames(), test_limit);
    assert_eq!(project.entries[1].frames.last().unwrap().payload_len(), 17);
    assert_eq!(runtime.missed(), 1);
    assert_eq!(runtime.history_skips().frame_limit, 1);
    assert_eq!(runtime.history_skips().buffer, 0);
    runtime.begin_project(&project);
    assert_eq!(runtime.missed(), 0);
    log.frame(true, 1, 1, String::new(), false, None, None);
    runtime.collect_history(&mut project);
    assert_eq!(runtime.remove_frames(&mut project, &[(1, 0)].into()), 1);
    assert_eq!(runtime.recorded_frames(), 0);
    assert!(!runtime.needs_poll());
}

#[test]
fn listener_reports_client_and_upstream_failures_in_history() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut cfg = ProxyListener::with_port(free_port());
    cfg.redirect_host = "127.0.0.1".into();
    cfg.redirect_port = target.local_addr().unwrap().port();
    let mut runtime = Listeners::default();
    runtime.start(&cfg, std::slice::from_ref(&cfg)).unwrap();
    let mut client = connect(cfg.port);
    client
        .write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10737418241\r\n\r\n")
        .unwrap();
    let mut reply = String::new();
    client.read_to_string(&mut reply).unwrap();
    assert!(reply.starts_with("HTTP/1.1 413"));
    drop(target);
    let reply = get(connect(cfg.port), "localhost", "/").unwrap();
    assert!(reply.starts_with(b"HTTP/1.1 502"));
    let mut project = crate::Project::default();
    runtime.collect_history(&mut project);
    assert_eq!(
        project.entries.iter().map(|e| e.status).collect::<Vec<_>>(),
        [413, 502]
    );
}

#[test]
fn service_timer_excludes_client_upload_and_includes_the_buffered_body() {
    use std::io::{BufRead, BufReader};
    let origin = TcpListener::bind((IPV4, 0)).unwrap();
    let mut cfg = ProxyListener::with_port(free_port());
    cfg.redirect_host = IPV4.to_string();
    cfg.redirect_port = origin.local_addr().unwrap().port();
    let mut runtime = Listeners::default();
    runtime.start(&cfg, std::slice::from_ref(&cfg)).unwrap();
    let mut client = BufReader::new(connect(cfg.port));
    client.get_mut().write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n").unwrap();
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        assert_ne!(client.read_line(&mut head).unwrap(), 0);
    }
    assert!(head.starts_with("HTTP/1.1 100"));
    thread::sleep(Duration::from_millis(40));
    let sent = std::time::Instant::now();
    client.get_mut().write_all(b"x").unwrap();
    let (mut origin, _) = origin.accept().unwrap();
    origin
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut request = BufReader::new(&origin);
    head.clear();
    while !head.ends_with("\r\n\r\n") {
        assert_ne!(request.read_line(&mut head).unwrap(), 0);
    }
    request.read_exact(&mut [0]).unwrap();
    origin
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\no")
        .unwrap();
    let paused = std::time::Instant::now();
    thread::sleep(Duration::from_millis(25));
    let pause_ms = paused.elapsed().as_secs_f64() * 1000.;
    origin.write_all(b"k").unwrap();
    let mut response = String::new();
    client.read_to_string(&mut response).unwrap();
    let round_trip_ms = sent.elapsed().as_secs_f64() * 1000.;
    assert!(response.ends_with("\r\n\r\nok"));
    let mut project = crate::Project::default();
    assert_eq!(runtime.collect_history(&mut project), 0..1);
    assert!((pause_ms..=round_trip_ms).contains(&project.entries[0].duration_ms.unwrap()));
}

#[test]
fn forwards_only_to_the_explicit_local_service() {
    let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut cfg = ProxyListener::with_port(free_port());
    cfg.redirect_host = "127.0.0.1".into();
    cfg.redirect_port = origin.local_addr().unwrap().port();
    let _server = Server::start(Route::new(&cfg, &Identity::generate().unwrap()).unwrap()).unwrap();
    let worker = thread::spawn(move || {
        let (mut socket, _) = origin.accept().unwrap();
        let mut reader = std::io::BufReader::new(&socket);
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            assert_ne!(
                std::io::BufRead::read_line(&mut reader, &mut head).unwrap(),
                0
            );
        }
        assert!(head.starts_with("GET /local?q=2 HTTP/1.1"));
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nwelcome")
            .unwrap();
    });
    let host = format!("127.0.0.1:{}", cfg.redirect_port);
    let reply = get(
        connect(cfg.port),
        &host,
        &format!("http://{host}/local?q=2"),
    )
    .unwrap();
    assert!(reply.ends_with(b"welcome"));
    worker.join().unwrap();
    assert!(validate(&[cfg.clone(), ProxyListener::with_port(cfg.redirect_port)]).is_err());
    cfg.bind = Bind::All;
    assert!(validate(&[cfg.clone()]).is_ok());
    cfg.bind = Bind::Specific;
    cfg.bind_address = "not-an-ip".into();
    assert!(validate(&[cfg]).is_err());
}

#[test]
fn history_keeps_completion_order_after_stop_and_round_trips_measured_sizes() {
    use crate::Project;
    let mut runtime = Listeners::default();
    let one = ProxyListener::with_port(free_port());
    runtime.start(&one, std::slice::from_ref(&one)).unwrap();
    let two = ProxyListener::with_port(free_port());
    runtime.start(&two, &[one.clone(), two.clone()]).unwrap();

    let activity = runtime.activity();
    assert!(!activity.has_updates());
    let hi = one.port.max(two.port);
    let lo = one.port.min(two.port);
    let first = get(connect(hi), "localhost", "/cert").unwrap();
    let mut client = connect(lo);
    client
        .write_all(b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n")
        .unwrap();
    let mut second = Vec::new();
    client.read_to_end(&mut second).unwrap();
    assert!(second.starts_with(b"HTTP/1.0 200"));
    runtime.stop(hi);
    runtime.stop(lo);
    assert!(runtime.needs_poll());
    assert!(activity.has_updates());
    let mut project = Project::default();
    assert_eq!(runtime.collect_history(&mut project), 0..2);
    assert!(!runtime.needs_poll());
    assert!(!activity.has_updates());
    assert_eq!(project.entries[0].listener_port, Some(hi));
    assert_eq!(project.entries[1].listener_port, Some(lo));
    assert!(project.entries[1].request.starts_with("HEAD / HTTP/1.0"));
    assert!(project.entries[0].response.len() < first.len());
    let dir = tempfile::tempdir().unwrap();
    let har = dir.path().join("test.har");
    let xml = dir.path().join("test.xml");
    project.export_har(&har, &[0, 1]).unwrap();
    project.export_items_xml(&xml, &[0, 1]).unwrap();
    let duration = project.entries[0].duration_ms.unwrap();
    for copy in [
        Project::from_har(&std::fs::read(har).unwrap()).unwrap(),
        Project::from_items_xml(&std::fs::read(xml).unwrap()).unwrap(),
        project,
    ] {
        assert_eq!(copy.entries[0].response_len(), first.len());
        assert_eq!(copy.entries[1].response_len(), second.len());
        assert!((copy.entries[0].duration_ms.unwrap() - duration).abs() < 0.000001);
        assert_eq!(copy.entries[0].listener_port, Some(hi));
        assert_eq!(copy.entries[1].listener_port, Some(lo));
        assert_eq!(copy.entries[0].edited, Some(false));
    }
}

#[test]
fn persistent_http_and_tls_measure_each_response_and_retire_on_project_switch() {
    use std::io::{BufRead, BufReader};
    fn reply(stream: &mut impl BufRead) -> (u16, usize) {
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            assert_ne!(stream.read_line(&mut head).unwrap(), 0);
        }
        let len: usize = head
            .to_lowercase()
            .lines()
            .find_map(|line| line.strip_prefix("content-length: "))
            .unwrap()
            .parse()
            .unwrap();
        stream.read_exact(&mut vec![0; len]).unwrap();
        (head[9..12].parse().unwrap(), head.len() + len)
    }
    fn check(stream: impl Read + Write, mut server: Server) {
        let mut client = BufReader::new(stream);
        client
            .get_mut()
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let (code, first) = reply(&mut client);
        assert_eq!(code, 200);
        client.get_mut().write_all(b"GET /cert HTTP/1.1\r\nHost: localhost\r\n\r\nGET /missing HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
        let (code, second) = reply(&mut client);
        assert_eq!(code, 200);
        let (code, third) = reply(&mut client);
        assert_eq!(code, 404);
        // The response can reach the client before the listener publishes history.
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        for (path, len) in [("/", first), ("/cert", second), ("/missing", third)] {
            let row = loop {
                if let Some(row) = server.next_entry() {
                    break row;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "missing history entry for {path}"
                );
                std::thread::sleep(Duration::from_millis(2));
            };
            assert_eq!(row.url.path(), path);
            assert_eq!(row.response_bytes, Some(len));
        }
        assert!(server.next_entry().is_none());
        server.reset_history(true);
        assert_eq!(client.read(&mut [0; 1]).unwrap(), 0);
    }
    let ca = Identity::generate().unwrap();
    let mut cfg = ProxyListener::with_port(free_port());
    let server = Server::start(Route::new(&cfg, &ca).unwrap()).unwrap();
    check(connect(cfg.port), server);
    cfg.force_tls = true;
    let server = Server::start(Route::new(&cfg, &ca).unwrap()).unwrap();
    check(tls_client(cfg.port, &ca), server);
}

#[test]
fn live_http_coding_options_keep_headers_and_bytes_together() {
    use flate2::{
        Compression,
        write::{GzEncoder, ZlibEncoder},
    };
    use std::io::{BufRead, BufReader};

    fn read_message(stream: &Client) -> (String, Vec<u8>) {
        let mut input = BufReader::new(stream);
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            assert_ne!(input.read_line(&mut head).unwrap(), 0);
        }
        let head = head.to_ascii_lowercase();
        let length = head
            .lines()
            .find_map(|line| line.strip_prefix("content-length: "))
            .unwrap();
        let mut bytes = vec![0; length.parse().unwrap()];
        input.read_exact(&mut bytes).unwrap();
        (head, bytes)
    }

    let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut cfg = ProxyListener::with_port(free_port());
    cfg.redirect_host = "127.0.0.1".into();
    cfg.redirect_port = origin.local_addr().unwrap().port();
    let mut runtime = Listeners::default();
    runtime.start(&cfg, std::slice::from_ref(&cfg)).unwrap();

    let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
    gzip.write_all(b"local request").unwrap();
    let request = gzip.finish().unwrap();
    let mut zlib = ZlibEncoder::new(Vec::new(), Compression::default());
    zlib.write_all(b"local reply").unwrap();
    let response = zlib.finish().unwrap();
    for custom in [false, true] {
        if custom {
            runtime.set_http_options(HttpOptions {
                unpack_requests: true,
                unpack_responses: false,
                filter_accept_encoding: false,
                ..Default::default()
            });
        }
        let mut client = connect(cfg.port);
        write!(client, "POST /local HTTP/1.1\r\nHost: localhost:{}\r\nAccept-Encoding: br, gzip;q=0.8, deflate\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", cfg.port, request.len()).unwrap();
        client.write_all(&request).unwrap();
        let (mut service, _) = origin.accept().unwrap();
        service
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let (head, body) = read_message(&service);
        assert!(head.contains(if custom {
            "accept-encoding: br, gzip;q=0.8, deflate\r\n"
        } else {
            "accept-encoding: gzip;q=0.8, deflate\r\n"
        }));
        assert_eq!(head.contains("content-encoding:"), !custom);
        assert_eq!(
            body,
            if custom {
                &b"local request"[..]
            } else {
                &request
            }
        );
        write!(service, "HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", response.len()).unwrap();
        service.write_all(&response).unwrap();
        let (head, body) = read_message(&client);
        assert_eq!(head.contains("content-encoding:"), custom);
        assert_eq!(
            body,
            if custom {
                &response[..]
            } else {
                b"local reply"
            }
        );
    }

    runtime.set_http_options(HttpOptions {
        unpack_requests: true,
        log_parameter_names: true,
        ..Default::default()
    });
    let form = b"tag=first&tag=second";
    let mut compressed = Vec::new();
    {
        let mut br = brotli::CompressorWriter::new(&mut compressed, 4096, 3, 16);
        br.write_all(form).unwrap();
    }
    let mut client = connect(cfg.port);
    write!(client, "POST /form HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Encoding: br\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", compressed.len()).unwrap();
    client.write_all(&compressed).unwrap();
    let (mut service, _) = origin.accept().unwrap();
    service
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let (head, data) = read_message(&service);
    assert_eq!(data, form);
    assert!(!head.contains("content-encoding:"));
    write!(service, "HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", compressed.len()).unwrap();
    service.write_all(&compressed).unwrap();
    let (head, data) = read_message(&client);
    assert_eq!(data, form);
    assert!(!head.contains("content-encoding:"));
    client.read_to_end(&mut Vec::new()).unwrap();
    let mut project = crate::Project::default();
    runtime.collect_history(&mut project);
    let row = project.entries.last().unwrap();
    assert!(
        row.request.ends_with("tag=first&tag=second"),
        "{}",
        row.request
    );
}

#[test]
fn start_page_and_rust_certificate_paths_follow_the_current_listener() {
    let cfg = ProxyListener::with_port(free_port());
    let mut listeners = Listeners::default();
    let configs = std::slice::from_ref(&cfg);
    listeners.start(&cfg, configs).unwrap();
    let request = |path| get(connect(cfg.port), "localhost", path).unwrap();
    for _ in 0..2 {
        let identity = listeners.current_identity().unwrap();
        let page = String::from_utf8(request("/")).unwrap();
        assert!(!page.contains("proxy check passed"));
        let origin = listeners.active()[&cfg.port].web_interface_url().unwrap();
        assert_eq!(origin, format!("http://127.0.0.1:{}", cfg.port));
        assert!(page.contains(&format!("{origin}/")));
        assert!(!page.contains("github.com"));
        assert!(page.contains(&identity.fingerprint()));
        assert!(page.contains("href=\"/cert/der\" download"));
        assert!(!page.contains("PRIVATE KEY"));
        for path in ["/cert", "/cert/download", "/cert/der"] {
            let reply = request(path);
            assert!(reply.starts_with(b"HTTP/1.1 200"));
            assert!(reply.ends_with(identity.der()));
        }
        let server = &listeners.active()[&cfg.port];
        let check = PROXY_CHECK_URL;
        assert!(
            get(connect(cfg.port), "opensuite.proxy", "/")
                .unwrap()
                .starts_with(b"HTTP/1.1 200")
        );
        assert!(server.last_proxy_check().is_none());
        let reply = get(connect(cfg.port), "opensuite.proxy", check).unwrap();
        assert!(reply.starts_with(b"HTTP/1.1 200"));
        assert!(String::from_utf8_lossy(&reply).contains("HTTP proxy check passed"));
        assert_eq!(server.last_proxy_check().unwrap().0, "HTTP");
        listeners.rotate(configs).unwrap();
    }
    listeners.set_http_options(HttpOptions {
        disable_web_interface: true,
        ..Default::default()
    });
    assert!(listeners.active()[&cfg.port].web_interface_url().is_err());
    for path in ["/", "/cert", "/cert/download", "/cert/der"] {
        assert!(request(path).starts_with(b"HTTP/1.1 404"));
    }
}

#[test]
fn start_page_https_upgrade_stays_local_while_intercept_is_on() {
    let cfg = ProxyListener::with_port(free_port());
    let mut listeners = Listeners::default();
    listeners.start(&cfg, std::slice::from_ref(&cfg)).unwrap();
    listeners.configure_intercept(Some(local_rules([true, true])), &Default::default());
    let identity = listeners.current_identity().unwrap();
    let host = "opensuite.proxy";
    let request = |path| {
        let mut tls = trusted_client(cfg.port, identity.der(), host);
        write!(
            tls.sock,
            "CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n"
        )
        .unwrap();
        let mut head = Vec::new();
        let mut byte = [0; 1];
        while !head.ends_with(b"\r\n\r\n") {
            tls.sock.read_exact(&mut byte).unwrap();
            head.push(byte[0]);
        }
        assert!(head.starts_with(b"HTTP/1.1 200"));
        get(tls, host, path).unwrap()
    };
    let server = &listeners.active()[&cfg.port];
    assert!(request("/cert/der").ends_with(identity.der()));
    assert!(server.last_proxy_check().is_none());
    let page = String::from_utf8(request("/")).unwrap();
    assert!(page.starts_with("HTTP/1.1 200"));
    assert!(page.contains("HTTPS proxy check passed"));
    assert_eq!(server.last_proxy_check().unwrap().0, "HTTPS");
    assert!(listeners.held().is_empty());
}

fn wait_for_held(runtime: &Listeners, count: usize) -> Vec<Held> {
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        let items = runtime.held();
        if items.len() == count {
            return items;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "expected {count} held operations, got {}",
            items.len()
        );
        thread::sleep(Duration::from_millis(5));
    }
}

fn local_rules(enabled: [bool; 2]) -> crate::proxy::proxy_rule::ReviewRules {
    crate::proxy::proxy_rule::ReviewRules::new(
        &crate::proxy::proxy_server::default_rule_sets(),
        enabled,
        false,
        [true, true],
    )
}

#[test]
fn intercept_waits_before_local_delivery_and_before_reply() {
    let origin = TcpListener::bind((IPV4, 0)).unwrap();
    origin.set_nonblocking(true).unwrap();
    let mut cfg = ProxyListener::with_port(free_port());
    cfg.redirect_host = "127.0.0.1".into();
    cfg.redirect_port = origin.local_addr().unwrap().port();
    let mut runtime = Listeners::default();
    runtime.start(&cfg, std::slice::from_ref(&cfg)).unwrap();
    runtime.configure_intercept(Some(local_rules([true, true])), &Default::default());
    for decision in [Decision::Drop, Decision::Forward] {
        let mut client = connect(cfg.port);
        let raw =
            b"GET /task?value=private HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        client.write_all(raw).unwrap();
        let held = wait_for_held(&runtime, 1);
        assert!(!held[0].response);
        let request_time = chrono::DateTime::parse_from_rfc3339(&held[0].entry.time).unwrap();
        assert!(held[0].entry.request.contains("value=private"));
        assert!(held[0].is_editable());
        assert_eq!(
            origin.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert_eq!(runtime.decide(&[held[0].id], decision), 1);
        assert_eq!(runtime.decide(&[held[0].id], Decision::Forward), 0);
        let mut reply = Vec::new();
        if decision == Decision::Drop {
            client.read_to_end(&mut reply).unwrap();
            assert!(reply.starts_with(b"HTTP/1.1 403"));
            assert_eq!(
                origin.accept().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
            continue;
        }
        let until = std::time::Instant::now() + Duration::from_secs(2);
        let mut service = loop {
            if let Ok((s, _)) = origin.accept() {
                break s;
            }
            assert!(std::time::Instant::now() < until);
            thread::sleep(Duration::from_millis(5));
        };
        service.set_nonblocking(false).unwrap();
        service
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut buffer = [0; 1024];
        assert_ne!(service.read(&mut buffer).unwrap(), 0);
        service.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\nConnection: close\r\n\r\nready").unwrap();
        let held = wait_for_held(&runtime, 1);
        assert!(held[0].response);
        assert_eq!(held[0].entry.status, 200);
        assert_eq!(held[0].length, Some(5));
        assert!(held[0].entry.response.ends_with("\r\n\r\nready"));
        assert!(held[0].message_length().is_some_and(|n| n >= 40));
        let response_time = chrono::DateTime::parse_from_rfc3339(&held[0].entry.time).unwrap();
        assert!(response_time > request_time);
        client.set_nonblocking(true).unwrap();
        assert_eq!(
            client.peek(&mut buffer).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        client.set_nonblocking(false).unwrap();
        runtime.decide(&[held[0].id], Decision::Forward);
        client.read_to_end(&mut reply).unwrap();
        assert!(reply.ends_with(b"ready"));
    }
    let mut project = crate::Project::default();
    assert_eq!(runtime.collect_history(&mut project), 0..2);
    assert_eq!(project.entries[0].status, 403);
    assert_eq!(project.entries[1].status, 200);
}

#[test]
fn intercept_exclusion_forwards_only_the_held_request_and_filters_future_matches() {
    use crate::proxy::{
        intercept_exclusion::{self, Kind},
        proxy_rule::ReviewRules,
    };
    let mut runtime = Listeners::default();
    let port = free_port();
    let cfg = ProxyListener::with_port(port);
    runtime.start(&cfg, std::slice::from_ref(&cfg)).unwrap();
    let mut chains = crate::proxy::proxy_server::default_rule_sets();
    let compile = |rules: &[Vec<crate::proxy::proxy_rule::ProxyRule>; 2]| {
        ReviewRules::new(rules, [true, false], false, [true, true])
    };
    runtime.configure_intercept(Some(compile(&chains)), &Default::default());
    let fetch =
        |path: &'static str| thread::spawn(move || get(connect(port), "localhost", path).unwrap());
    let first = fetch("/reports.v1/start.dat?value=omitted");
    let held = wait_for_held(&runtime, 1).remove(0);
    let (service, request) = held.exclusion_context().unwrap();
    assert_eq!(
        intercept_exclusion::directory(Some(&request)),
        "/reports.v1/"
    );
    assert!(intercept_exclusion::add(
        &mut chains[0],
        Kind::Directory,
        Some(&service),
        Some(&request)
    ));
    assert!(!intercept_exclusion::add(
        &mut chains[0],
        Kind::Directory,
        Some(&service),
        Some(&request)
    ));
    assert!(!chains[0].last().unwrap().condition.contains("omitted"));
    let second = fetch("/reports.v1/held.dat");
    let other = wait_for_held(&runtime, 2)[1].id;
    assert!(runtime.forward_with_rules(held.id, compile(&chains)));
    assert!(first.join().unwrap().starts_with(b"HTTP/1.1 404"));
    assert_eq!(runtime.held()[0].id, other);
    assert!(!runtime.forward_with_rules(held.id, local_rules([false, false])));
    assert!(
        get(connect(port), "localhost", "/reports.v1/new.txt")
            .unwrap()
            .starts_with(b"HTTP/1.1 404")
    );
    let different = fetch("/reportsXv1/new.txt");
    let pending = wait_for_held(&runtime, 2);
    assert_eq!(runtime.decide(&[other, pending[1].id], Decision::Drop), 2);
    for job in [second, different] {
        assert!(job.join().unwrap().starts_with(b"HTTP/1.1 403"));
    }
}

#[test]
fn intercept_response_rules_remember_the_actual_request_after_a_settings_change() {
    use crate::proxy::proxy_rule::{ProxyRule, ReviewRules};
    let mut runtime = Listeners::default();
    let cfg = start_on_free_port(&mut runtime, &[], ProxyListener::with_port).unwrap();
    let port = cfg.port;
    let fetch = || thread::spawn(move || get(connect(port), "localhost", "/").unwrap());
    let response_rule = |relationship: &str| {
        ReviewRules::new(
            &[
                vec![],
                vec![ProxyRule::new(true, "or", "request", relationship, "")],
            ],
            [false, true],
            false,
            [true, true],
        )
    };
    runtime.configure_intercept(Some(local_rules([true, false])), &Default::default());
    let first = fetch();
    let request = wait_for_held(&runtime, 1).remove(0);
    assert!(!request.response);
    runtime.configure_intercept(Some(response_rule("was intercepted")), &Default::default());
    runtime.decide(&[request.id], Decision::Forward);
    let response = wait_for_held(&runtime, 1).remove(0);
    assert!(response.response && response.request_was_held());
    runtime.decide(&[response.id], Decision::Forward);
    assert!(first.join().unwrap().starts_with(b"HTTP/1.1 200"));

    runtime.configure_intercept(
        Some(response_rule("was not intercepted")),
        &Default::default(),
    );
    let second = fetch();
    let response = wait_for_held(&runtime, 1).remove(0);
    assert!(response.response && !response.request_was_held());
    runtime.decide(&[response.id], Decision::Drop);
    assert!(second.join().unwrap().starts_with(b"HTTP/1.1 403"));
}

#[test]
fn intercept_concurrent_release_response_drop_and_project_retirement() {
    let mut runtime = Listeners::default();
    let cfg = ProxyListener::with_port(free_port());
    runtime.start(&cfg, std::slice::from_ref(&cfg)).unwrap();
    let port = cfg.port;
    let fetch = || thread::spawn(move || get(connect(port), "localhost", "/").unwrap());
    runtime.configure_intercept(Some(local_rules([true, false])), &Default::default());
    let a = fetch();
    let first = wait_for_held(&runtime, 1)[0].id;
    let b = fetch();
    let both = wait_for_held(&runtime, 2);
    assert_eq!(both[0].id, first);
    assert_eq!(runtime.decide(&[both[1].id], Decision::Drop), 1);
    assert!(b.join().unwrap().starts_with(b"HTTP/1.1 403"));
    assert_eq!(runtime.held()[0].id, first);
    runtime.configure_intercept(None, &Default::default());
    assert!(a.join().unwrap().starts_with(b"HTTP/1.1 200"));
    runtime.configure_intercept(Some(local_rules([false, true])), &Default::default());
    let c = fetch();
    let response = wait_for_held(&runtime, 1);
    assert!(response[0].response);
    runtime.decide(&[response[0].id], Decision::Drop);
    assert!(c.join().unwrap().starts_with(b"HTTP/1.1 403"));
    let d = fetch();
    wait_for_held(&runtime, 1);
    runtime.begin_project(&crate::Project::default());
    assert!(d.join().unwrap().starts_with(b"HTTP/1.1 503"));
    assert!(runtime.held().is_empty());
    assert!(fetch().join().unwrap().starts_with(b"HTTP/1.1 200"));
}

#[test]
fn intercept_notes_follow_the_exchange_through_out_of_order_decisions() {
    use crate::core::Highlight;
    let mut runtime = Listeners::default();
    let port = free_port();
    let cfg = ProxyListener::with_port(port);
    runtime.start(&cfg, std::slice::from_ref(&cfg)).unwrap();
    runtime.configure_intercept(Some(local_rules([true, false])), &Default::default());
    let request = || thread::spawn(move || get(connect(port), "localhost", "/").unwrap());
    let a = request();
    let first = wait_for_held(&runtime, 1).remove(0);
    first.set_note("internal first".into());
    first.set_highlight(Some(Highlight::Cyan));
    let b = request();
    let second = wait_for_held(&runtime, 2).remove(1);
    second.set_note("internal second".into());
    second.set_highlight(Some(Highlight::Pink));
    runtime.decide(&[second.id], Decision::Drop);
    let reply = String::from_utf8(b.join().unwrap()).unwrap();
    assert!(reply.starts_with("HTTP/1.1 403"));
    assert!(!reply.contains("internal second"));
    runtime.decide(&[first.id], Decision::ForwardAndPauseResponse);
    let response = wait_for_held(&runtime, 1).remove(0);
    assert!(response.response);
    assert_eq!(response.note(), "internal first");
    assert_eq!(response.highlight(), Some(Highlight::Cyan));
    response.set_note("internal final".into());
    response.set_highlight(None);
    runtime.configure_intercept(None, &Default::default());
    let reply = String::from_utf8(a.join().unwrap()).unwrap();
    assert!(reply.starts_with("HTTP/1.1 200"));
    assert!(!reply.contains("internal final"));
    let mut project = crate::Project::default();
    assert_eq!(runtime.collect_history(&mut project), 0..2);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("review.osrust");
    project.save(&path).unwrap();
    let project = crate::Project::load(&path).unwrap();
    let dropped = &project.entries[0];
    let forwarded = &project.entries[1];
    assert_eq!(dropped.status, 403);
    assert_eq!(
        dropped.annotation.as_ref().unwrap().notes,
        "internal second"
    );
    assert_eq!(dropped.highlight, Some(Highlight::Pink));
    assert_eq!(forwarded.status, 200);
    assert_eq!(
        forwarded.annotation.as_ref().unwrap().notes,
        "internal final"
    );
    assert_eq!(forwarded.highlight, None);
    let har = dir.path().join("review.har");
    project.export_har(&har, &[0, 1]).unwrap();
    assert!(!std::fs::read_to_string(har).unwrap().contains("internal "));
}

fn read_http_message(stream: &std::net::TcpStream) -> (String, Vec<u8>) {
    use std::io::BufReader;
    let mut reader = BufReader::new(stream);
    let head = read_head(&mut reader).to_ascii_lowercase();
    let len = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; len];
    if len > 0 {
        reader.read_exact(&mut body).unwrap();
    }
    (head, body)
}

#[test]
fn forward_proxy_routes_explicit_and_invisible_http_preserving_headers_and_body() {
    use std::io::BufReader;
    let origin = TcpListener::bind((IPV4, 0)).unwrap();
    let dest = origin.local_addr().unwrap().port();
    let cfg = ProxyListener::with_port(free_port());
    let mut runtime = Listeners::default();
    runtime.start(&cfg, std::slice::from_ref(&cfg)).unwrap();

    let worker = thread::spawn(move || {
        let mut seen = Vec::new();
        for _ in 0..2 {
            let (mut sock, _) = origin.accept().unwrap();
            sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let (head, body) = read_http_message(&sock);
            seen.push((head, body));
            let resp = b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=xyz; Path=/\r\nContent-Type: application/json\r\nContent-Length: 13\r\nConnection: close\r\n\r\n{\"ok\":\"live\"}";
            sock.write_all(resp).unwrap();
        }
        seen
    });

    // 1) Explicit forward proxy request (absolute URI) with sensitive headers & body
    let mut client = connect(cfg.port);
    let body = b"{\"user\":\"alice\"}";
    write!(
        client,
        "POST http://127.0.0.1:{dest}/api/login?next=home HTTP/1.1\r\nHost: 127.0.0.1:{dest}\r\nCookie: session=abc\r\nAuthorization: Bearer secret-tok\r\nX-Custom: val\r\nProxy-Connection: keep-alive\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .unwrap();
    client.write_all(body).unwrap();
    let mut reply1 = String::new();
    client.read_to_string(&mut reply1).unwrap();
    assert!(reply1.starts_with("HTTP/1.1 200"));
    assert!(reply1.contains("sid=xyz"));
    assert!(reply1.ends_with("{\"ok\":\"live\"}"));

    // 2) Invisible proxy request (origin-form path + Host header)
    let mut client2 = BufReader::new(connect(cfg.port));
    write!(
        client2.get_mut(),
        "GET /invisible HTTP/1.1\r\nHost: 127.0.0.1:{dest}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut reply2 = String::new();
    client2.read_to_string(&mut reply2).unwrap();
    assert!(reply2.starts_with("HTTP/1.1 200"));

    let seen = worker.join().unwrap();
    assert!(
        seen[0].0.starts_with("post /api/login?next=home http/1.1"),
        "{}",
        seen[0].0
    );
    assert!(seen[0].0.contains("cookie: session=abc"), "{}", seen[0].0);
    assert!(
        seen[0].0.contains("authorization: bearer secret-tok"),
        "{}",
        seen[0].0
    );
    assert!(seen[0].0.contains("x-custom: val"), "{}", seen[0].0);
    assert!(!seen[0].0.contains("proxy-connection:"), "{}", seen[0].0);
    assert_eq!(seen[0].1, body);
    assert!(
        seen[1].0.starts_with("get /invisible http/1.1"),
        "{}",
        seen[1].0
    );

    let mut project = crate::Project::default();
    assert_eq!(runtime.collect_history(&mut project), 0..2);
    let e0 = &project.entries[0];
    assert_eq!(
        e0.url.as_str(),
        format!("http://127.0.0.1:{dest}/api/login?next=home")
    );
    assert!(e0.request.contains("session=abc"));
    assert!(e0.request.contains("Bearer secret-tok"));
    assert!(e0.request.contains("{\"user\":\"alice\"}"));
    assert!(e0.response.contains("sid=xyz"));
    assert!(e0.response.contains("{\"ok\":\"live\"}"));
    assert_eq!(e0.server_ip, Some(IPV4));
}

#[test]
fn https_connect_rejects_untrusted_origin_before_sending_http() {
    use tokio_rustls::rustls::ServerConnection;
    let origin = TcpListener::bind((IPV4, 0)).unwrap();
    let dest = origin.local_addr().unwrap().port();
    let cfg = ProxyListener::with_port(free_port());
    let mut runtime = Listeners::default();
    runtime.start(&cfg, std::slice::from_ref(&cfg)).unwrap();
    // The temporary proxy CA is not a trusted root for upstream servers.
    let server = runtime.current_identity().unwrap().tls(&cfg).unwrap();
    let worker = thread::spawn(move || {
        let (socket, _) = origin.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut tls = StreamOwned::new(ServerConnection::new(server).unwrap(), socket);
        assert!(!matches!(tls.read(&mut [0; 1]), Ok(1)));
    });
    let url = format!("https://127.0.0.1:{dest}/check");
    let reply = get(connect(cfg.port), &format!("127.0.0.1:{dest}"), &url).unwrap();
    assert!(reply.starts_with(b"HTTP/1.1 502"));
    assert!(reply.ends_with(b"Upstream TLS certificate verification failed"));
    worker.join().unwrap();
}

#[test]
fn https_connect_mitm_signs_per_host_leaf_and_proxies_decrypted_http() {
    use tokio_rustls::rustls::{
        ClientConfig, ClientConnection, RootCertStore, ServerConnection, StreamOwned,
        crypto::aws_lc_rs, pki_types::CertificateDer,
    };
    use x509_parser::parse_x509_certificate;

    // Scope trust to this loopback service without changing the OS trust store.
    let origin = TcpListener::bind((IPV4, 0)).unwrap();
    let dest = origin.local_addr().unwrap().port();
    let up_ca = Identity::generate().unwrap();
    let up_cert_der = up_ca
        .server_certificate(Cert::PerHost, "localhost")
        .unwrap()
        .der()
        .to_vec();
    let up_cfg_clone = up_ca.tls(&ProxyListener::with_port(dest)).unwrap();
    let worker = thread::spawn(move || {
        let (tcp, _) = origin.accept().unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let conn = ServerConnection::new(up_cfg_clone).unwrap();
        let mut tls = StreamOwned::new(conn, tcp);
        let mut req_buf = Vec::new();
        let mut tmp = [0u8; 2048];
        loop {
            let n = tls.read(&mut tmp).unwrap();
            assert_ne!(n, 0);
            req_buf.extend_from_slice(&tmp[..n]);
            if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let req_text = String::from_utf8_lossy(&req_buf).to_string();
        tls.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{\"secret\":\"ok\"}",
        )
        .unwrap();
        tls.flush().unwrap();
        req_text
    });

    let mut cfg = ProxyListener::with_port(free_port());
    cfg.redirect_host = IPV4.to_string();
    cfg.redirect_port = dest;
    cfg.service_tls = ServiceTls::Address;
    cfg.service_ca = Some(ServiceCa::parse(up_ca.der()).unwrap());
    let mut runtime = Listeners::default();
    runtime.start(&cfg, std::slice::from_ref(&cfg)).unwrap();
    let ca = runtime.current_identity().unwrap().clone();

    // Verify dynamic leaf cert minting for an arbitrary third-party DNS name
    let leaf = ca
        .server_certificate(Cert::SpecificHostname, "app.thirdparty.test")
        .unwrap();
    let (_, parsed_leaf) = parse_x509_certificate(leaf.der()).unwrap();
    assert!(
        parsed_leaf
            .subject()
            .to_string()
            .contains("app.thirdparty.test")
    );

    // Send HTTP CONNECT through proxy and perform TLS handshake trusting ONLY Kibo CA
    let mut tcp = connect(cfg.port);
    write!(
        tcp,
        "CONNECT 127.0.0.1:{dest} HTTP/1.1\r\nHost: 127.0.0.1:{dest}\r\n\r\n"
    )
    .unwrap();
    let mut connect_resp = Vec::new();
    let mut byte = [0u8; 1];
    while !connect_resp.ends_with(b"\r\n\r\n") {
        tcp.read_exact(&mut byte).unwrap();
        connect_resp.push(byte[0]);
    }
    let connect_head = String::from_utf8_lossy(&connect_resp);
    assert!(connect_head.starts_with("HTTP/1.1 200"), "{connect_head}");

    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ca.der().to_vec())).unwrap();
    let client_cfg = Arc::new(
        ClientConfig::builder_with_provider(aws_lc_rs::default_provider().into())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let conn = ClientConnection::new(client_cfg, "127.0.0.1".try_into().unwrap()).unwrap();
    let mut mitm = StreamOwned::new(conn, tcp);
    write!(
        mitm,
        "GET /secret?k=1 HTTP/1.1\r\nHost: 127.0.0.1:{dest}\r\nCookie: token=42\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut resp = String::new();
    mitm.read_to_string(&mut resp).unwrap();
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(resp.ends_with("{\"secret\":\"ok\"}"), "{resp}");
    // The proxy and the local origin use separate certificate chains.
    let peer_der = mitm.conn.peer_certificates().unwrap()[0].as_ref();
    assert_ne!(peer_der, up_cert_der.as_slice());

    let seen = worker.join().unwrap();
    assert!(
        seen.to_ascii_lowercase().contains("cookie: token=42"),
        "{seen}"
    );

    let mut project = crate::Project::default();
    assert_eq!(runtime.collect_history(&mut project), 0..1);
    let row = &project.entries[0];
    assert_eq!(
        row.url.as_str(),
        format!("https://127.0.0.1:{dest}/secret?k=1")
    );
    assert!(row.request.contains("token=42"));
    assert!(row.response.contains("{\"secret\":\"ok\"}"));
}

#[test]
fn tls_passthrough_tunnels_raw_tls_and_auto_adds_on_client_rejection() {
    use tokio_rustls::rustls::{
        ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
        crypto::aws_lc_rs,
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    };

    let up_key = rcgen::KeyPair::generate().unwrap();
    let up_cert = rcgen::CertificateParams::new(vec!["127.0.0.1".into()])
        .unwrap()
        .self_signed(&up_key)
        .unwrap();
    let up_cert_der = up_cert.der().to_vec();
    let up_server_cfg = Arc::new(
        ServerConfig::builder_with_provider(aws_lc_rs::default_provider().into())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(up_cert_der.clone())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(up_key.serialize_der())),
            )
            .unwrap(),
    );
    let origin = TcpListener::bind((IPV4, 0)).unwrap();
    let dest = origin.local_addr().unwrap().port();
    let up_cfg_clone = Arc::clone(&up_server_cfg);
    let worker = thread::spawn(move || {
        for _ in 0..2 {
            let (tcp, _) = origin.accept().unwrap();
            tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let conn = ServerConnection::new(Arc::clone(&up_cfg_clone)).unwrap();
            let mut tls = StreamOwned::new(conn, tcp);
            let mut buf = [0u8; 1024];
            let _ = tls.read(&mut buf);
            let _ = tls.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\npinned",
            );
            tls.conn.send_close_notify();
            while tls.conn.wants_write() {
                if tls.conn.write_tls(&mut tls.sock).is_err() {
                    break;
                }
            }
            let _ = tls.sock.flush();
            let _ = tls.sock.shutdown(std::net::Shutdown::Write);
            let _ = tls.read(&mut buf);
        }
    });

    let cfg = ProxyListener::with_port(free_port());
    let mut runtime = Listeners::default();
    runtime.start(&cfg, std::slice::from_ref(&cfg)).unwrap();

    // 1) Explicit TLS pass-through: client trusts ONLY upstream cert (pinned)
    runtime.set_tls_passthrough(vec!["127.0.0.1".into()], false);
    let send_pinned = |proxy_port: u16, root_der: &[u8]| -> std::io::Result<(Vec<u8>, String)> {
        let mut tcp = connect(proxy_port);
        write!(
            tcp,
            "CONNECT 127.0.0.1:{dest} HTTP/1.1\r\nHost: 127.0.0.1:{dest}\r\n\r\n"
        )?;
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            tcp.read_exact(&mut b)?;
            head.push(b[0]);
        }
        assert!(head.starts_with(b"HTTP/1.1 200"));
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(root_der.to_vec())).unwrap();
        let ccfg = Arc::new(
            ClientConfig::builder_with_provider(aws_lc_rs::default_provider().into())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let conn = ClientConnection::new(ccfg, "127.0.0.1".try_into().unwrap()).unwrap();
        let mut tls = StreamOwned::new(conn, tcp);
        write!(
            tls,
            "GET /pinned HTTP/1.1\r\nHost: 127.0.0.1:{dest}\r\nConnection: close\r\n\r\n"
        )?;
        tls.flush()?;
        let mut out = String::new();
        tls.read_to_string(&mut out)?;
        let peer = tls.conn.peer_certificates().unwrap()[0].as_ref().to_vec();
        Ok((peer, out))
    };

    let (peer, body) = send_pinned(cfg.port, &up_cert_der).unwrap();
    assert_eq!(peer, up_cert_der);
    assert!(body.ends_with("pinned"), "{body}");

    // 2) Clear pass-through and turn on auto-add: pinned client rejects proxy CA -> host is auto-added
    runtime.set_tls_passthrough(Vec::new(), true);
    assert!(send_pinned(cfg.port, &up_cert_der).is_err());
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    let added = loop {
        let list = runtime.drain_auto_passthrough();
        if !list.is_empty() {
            break list;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "auto passthrough host not recorded"
        );
        thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(added, vec!["127.0.0.1".to_string()]);

    // Subsequent CONNECT to the same host now automatically tunnels straight to upstream
    let (peer2, body2) = send_pinned(cfg.port, &up_cert_der).unwrap();
    assert_eq!(peer2, up_cert_der);
    assert!(body2.ends_with("pinned"), "{body2}");
    worker.join().unwrap();
}

#[test]
fn live_http_intercept_edits_request_and_response_on_the_wire() {
    let origin = TcpListener::bind((IPV4, 0)).unwrap();
    let dest = origin.local_addr().unwrap().port();
    let cfg = ProxyListener::with_port(free_port());
    let mut runtime = Listeners::default();
    runtime.start(&cfg, std::slice::from_ref(&cfg)).unwrap();
    runtime.configure_intercept(Some(local_rules([true, true])), &Default::default());

    let worker = thread::spawn(move || {
        let (mut sock, _) = origin.accept().unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let (head, body) = read_http_message(&sock);
        sock.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 12\r\nConnection: close\r\n\r\n{\"ok\":\"old\"}",
        )
        .unwrap();
        (head, body)
    });

    let proxy_port = cfg.port;
    let client_job = thread::spawn(move || {
        let mut client = connect(proxy_port);
        write!(
            client,
            "POST http://127.0.0.1:{dest}/submit HTTP/1.1\r\nHost: 127.0.0.1:{dest}\r\nX-Role: guest\r\nContent-Length: 9\r\nConnection: close\r\n\r\nrole=user"
        )
        .unwrap();
        let mut reply = String::new();
        client.read_to_string(&mut reply).unwrap();
        reply
    });

    let held_req = wait_for_held(&runtime, 1).remove(0);
    assert!(!held_req.response && held_req.is_editable());
    assert!(held_req.live_text().contains("role=user"));
    let edited_req = held_req
        .live_text()
        .replace("guest", "admin")
        .replace("role=user", "role=superadmin");
    assert!(runtime.decide_with_edit(
        held_req.id,
        Decision::ForwardAndPauseResponse,
        Some(edited_req.into_bytes()),
    ));

    let held_resp = wait_for_held(&runtime, 1).remove(0);
    assert!(held_resp.response && held_resp.is_editable());
    assert!(held_resp.live_text().contains("{\"ok\":\"old\"}"));
    let edited_resp = held_resp
        .live_text()
        .replace("{\"ok\":\"old\"}", "{\"ok\":\"tampered-live\"}");
    assert!(runtime.decide_with_edit(
        held_resp.id,
        Decision::Forward,
        Some(edited_resp.into_bytes()),
    ));

    let (up_head, up_body) = worker.join().unwrap();
    assert!(up_head.contains("x-role: admin"), "{up_head}");
    assert!(up_head.contains("content-length: 15"), "{up_head}");
    assert_eq!(up_body, b"role=superadmin");

    let client_reply = client_job.join().unwrap();
    assert!(
        client_reply.ends_with("{\"ok\":\"tampered-live\"}"),
        "{client_reply}"
    );

    let mut project = crate::Project::default();
    assert_eq!(runtime.collect_history(&mut project), 0..1);
    let row = &project.entries[0];
    assert_eq!(row.edited, Some(true));
    assert!(row.request.contains("role=superadmin"));
    assert!(
        row.original_request
            .as_deref()
            .unwrap()
            .contains("role=user")
    );
    assert!(row.response.contains("tampered-live"));
    assert!(
        row.original_response
            .as_deref()
            .unwrap()
            .contains("\"old\"")
    );
}

#[test]
fn live_match_replace_and_response_modifiers_rewrite_wire_traffic() {
    use crate::proxy::match_replace_rule::{MatchReplaceRule, MatchRules, REQ_HEADER, RESP_BODY};
    let origin = TcpListener::bind((IPV4, 0)).unwrap();
    let dest = origin.local_addr().unwrap().port();
    let cfg = ProxyListener::with_port(free_port());
    let mut runtime = Listeners::default();
    runtime.start(&cfg, std::slice::from_ref(&cfg)).unwrap();

    let mut rules = MatchRules::default();
    rules.http.push(MatchReplaceRule {
        enabled: true,
        rule_type: REQ_HEADER.into(),
        name: "X-Client".into(),
        match_expr: "X-Client: old".into(),
        replace: "X-Client: rewritten".into(),
        comment: String::new(),
        literal: true,
    });
    rules.http.push(MatchReplaceRule {
        enabled: true,
        rule_type: RESP_BODY.into(),
        name: String::new(),
        match_expr: "WORLD".into(),
        replace: "KIBO".into(),
        comment: String::new(),
        literal: true,
    });
    runtime.set_match_rules(rules);
    runtime.set_response_modifiers(ResponseModifiers {
        unhide_hidden_fields: true,
        remove_secure_flag: true,
        strip_security_headers: true,
        ..Default::default()
    });

    let worker = thread::spawn(move || {
        let (mut sock, _) = origin.accept().unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let (head, _) = read_http_message(&sock);
        let body = b"<html><input type=\"hidden\" name=\"csrf\" value=\"1\">Hello WORLD</html>";
        write!(
            sock,
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: sid=1; Secure; HttpOnly\r\nContent-Security-Policy: default-src 'none'\r\nStrict-Transport-Security: max-age=31536000\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .unwrap();
        sock.write_all(body).unwrap();
        head
    });

    let mut client = connect(cfg.port);
    write!(
        client,
        "GET http://127.0.0.1:{dest}/page HTTP/1.1\r\nHost: 127.0.0.1:{dest}\r\nX-Client: old\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut reply = String::new();
    client.read_to_string(&mut reply).unwrap();
    let up_head = worker.join().unwrap();
    assert!(up_head.contains("x-client: rewritten"), "{up_head}");

    let lower = reply.to_ascii_lowercase();
    assert!(!lower.contains("content-security-policy:"), "{reply}");
    assert!(!lower.contains("strict-transport-security:"), "{reply}");
    assert!(
        lower.contains("set-cookie: sid=1;") && !lower.contains("; secure"),
        "{reply}"
    );
    assert!(reply.contains("type=\"text\""), "{reply}");
    assert!(reply.contains("Hello KIBO"), "{reply}");

    let mut project = crate::Project::default();
    assert_eq!(runtime.collect_history(&mut project), 0..1);
    assert_eq!(project.entries[0].edited, Some(true));
    assert!(project.entries[0].original_response.is_some());
}

#[test]
fn live_websocket_intercept_and_match_replace_edit_frame_payloads() {
    use crate::proxy::match_replace_rule::{MatchReplaceRule, MatchRules, WS_TO_CLIENT};
    use std::io::BufReader;

    let origin = TcpListener::bind((IPV4, 0)).unwrap();
    let dest = origin.local_addr().unwrap().port();
    let mut cfg = ProxyListener::with_port(free_port());
    cfg.redirect_host = "127.0.0.1".into();
    cfg.redirect_port = dest;
    let mut runtime = Listeners::default();
    runtime.start(&cfg, std::slice::from_ref(&cfg)).unwrap();

    let mut rules = MatchRules::default();
    rules.websocket.push(MatchReplaceRule {
        enabled: true,
        rule_type: WS_TO_CLIENT.into(),
        name: String::new(),
        match_expr: "foo".into(),
        replace: "bar".into(),
        comment: String::new(),
        literal: true,
    });
    runtime.set_match_rules(rules);
    runtime.configure_intercept_with_websocket(
        Some(local_rules([false, false])),
        &Default::default(),
        WebSocketReview {
            client_to_server: true,
            server_to_client: true,
            in_scope_only: false,
        },
    );

    let worker = thread::spawn(move || {
        let (sock, _) = origin.accept().unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut server = BufReader::new(sock);
        let _ = read_head(&mut server);
        server
            .get_mut()
            .write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n")
            .unwrap();
        // Read masked client text frame
        let mut hdr = [0u8; 2];
        server.read_exact(&mut hdr).unwrap();
        assert_eq!(hdr[0], 0x81);
        assert_ne!(hdr[1] & 0x80, 0);
        let len = (hdr[1] & 0x7f) as usize;
        let mut mask = [0u8; 4];
        server.read_exact(&mut mask).unwrap();
        let mut payload = vec![0u8; len];
        server.read_exact(&mut payload).unwrap();
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i % 4];
        }
        // Send server text frame "server foo" (unmasked, len = 10)
        server.get_mut().write_all(b"\x81\x0aserver foo").unwrap();
        // Wait for close
        let mut close = [0u8; 6];
        let _ = server.read_exact(&mut close);
        let _ = server.get_mut().write_all(b"\x88\x00");
        String::from_utf8(payload).unwrap()
    });

    let mut client = BufReader::new(connect(cfg.port));
    client
        .get_mut()
        .write_all(b"GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
        .unwrap();
    assert!(read_head(&mut client).starts_with("HTTP/1.1 101"));

    // Send masked text frame "hello" with mask [1, 2, 3, 4]
    let mask = [1u8, 2, 3, 4];
    let mut wire = vec![0x81, 0x80 | 5];
    wire.extend_from_slice(&mask);
    for (i, b) in b"hello".iter().enumerate() {
        wire.push(b ^ mask[i % 4]);
    }
    client.get_mut().write_all(&wire).unwrap();

    // Intercept client->server frame and edit payload live
    let held_out = wait_for_held(&runtime, 1).remove(0);
    assert!(held_out.is_editable());
    assert_eq!(held_out.live_text(), "hello");
    assert!(runtime.decide_with_edit(
        held_out.id,
        Decision::Forward,
        Some(b"hello-edited-live".to_vec()),
    ));

    // Intercept server->client frame (already rewritten by WS match/replace foo -> bar)
    let held_in = wait_for_held(&runtime, 1).remove(0);
    assert_eq!(held_in.live_text(), "server bar");
    assert!(runtime.decide(&[held_in.id], Decision::Forward) == 1);

    let mut srv_frame = [0u8; 12];
    client.read_exact(&mut srv_frame).unwrap();
    assert_eq!(&srv_frame[..2], b"\x81\x0a");
    assert_eq!(&srv_frame[2..], b"server bar");

    client
        .get_mut()
        .write_all(b"\x88\x80\x01\x02\x03\x04")
        .unwrap();
    let received_by_server = worker.join().unwrap();
    assert_eq!(received_by_server, "hello-edited-live");

    runtime.stop(cfg.port);
    let mut project = crate::Project::default();
    let _ = runtime.collect_history(&mut project);
    let frames = &project.entries[0].frames;
    assert!(
        frames.iter().any(|f| f.direction == "send"
            && f.data == "hello-edited-live"
            && f.edited == Some(true))
    );
    assert!(
        frames
            .iter()
            .any(|f| f.direction == "receive" && f.data == "server bar" && f.edited == Some(true))
    );
}

#[test]
fn upstream_http_proxy_chains_plain_http_requests() {
    use crate::core::upstream_proxy::{ProxyType, UpstreamProxy};
    let upstream_proxy = TcpListener::bind((IPV4, 0)).unwrap();
    let up_port = upstream_proxy.local_addr().unwrap().port();
    let cfg = ProxyListener::with_port(free_port());
    let mut runtime = Listeners::default();
    runtime.start(&cfg, std::slice::from_ref(&cfg)).unwrap();
    runtime.set_upstream_proxies(vec![UpstreamProxy {
        enabled: true,
        kind: ProxyType::Http,
        host: "127.0.0.1".into(),
        port: up_port,
        user: "u".into(),
        pass: "p".into(),
        host_pattern: String::new(),
    }]);

    let worker = thread::spawn(move || {
        let (mut sock, _) = upstream_proxy.accept().unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let (head, _) = read_http_message(&sock);
        sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nchained")
            .unwrap();
        head
    });

    let mut client = connect(cfg.port);
    write!(
        client,
        "GET http://thirdparty.example:8088/via-chain HTTP/1.1\r\nHost: thirdparty.example:8088\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut reply = String::new();
    client.read_to_string(&mut reply).unwrap();
    assert!(
        reply.starts_with("HTTP/1.1 200") && reply.ends_with("chained"),
        "{reply}"
    );

    let up_head = worker.join().unwrap();
    assert!(
        up_head.starts_with("get http://thirdparty.example:8088/via-chain http/1.1"),
        "{up_head}"
    );
    assert!(
        up_head.contains("proxy-authorization: basic dtpw"),
        "{up_head}"
    );
}

#[test]
fn upstream_http_connect_tunnel_skips_higher_priority_disabled_rule() {
    use crate::core::upstream_proxy::{ProxyType, UpstreamProxy};
    let fake_proxy = TcpListener::bind((IPV4, 0)).unwrap();
    let up_port = fake_proxy.local_addr().unwrap().port();
    let dead_port = free_port();
    let cfg = ProxyListener::with_port(free_port());
    let mut runtime = Listeners::default();
    runtime.start(&cfg, std::slice::from_ref(&cfg)).unwrap();
    runtime.set_tls_passthrough(vec!["target.test".into()], false);
    runtime.set_upstream_proxies(vec![
        UpstreamProxy {
            enabled: false,
            kind: ProxyType::Socks,
            host: "127.0.0.1".into(),
            port: dead_port,
            user: String::new(),
            pass: String::new(),
            host_pattern: "*".into(),
        },
        UpstreamProxy {
            enabled: true,
            kind: ProxyType::Http,
            host: "127.0.0.1".into(),
            port: up_port,
            user: String::new(),
            pass: String::new(),
            host_pattern: "*".into(),
        },
    ]);

    let worker = thread::spawn(move || {
        let (mut sock, _) = fake_proxy.accept().unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let (connect_head, _) = read_http_message(&sock);
        sock.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .unwrap();
        sock.flush().unwrap();
        let (inner_head, _) = read_http_message(&sock);
        sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi")
            .unwrap();
        (connect_head, inner_head)
    });

    let mut client = connect(cfg.port);
    write!(
        client,
        "CONNECT target.test:80 HTTP/1.1\r\nHost: target.test:80\r\n\r\n"
    )
    .unwrap();
    client.flush().unwrap();
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        client.read_exact(&mut b).unwrap();
        head.push(b[0]);
    }
    assert!(
        head.starts_with(b"HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&head)
    );
    write!(
        client,
        "GET /chat HTTP/1.1\r\nHost: target.test:80\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    client.flush().unwrap();
    let mut reply = String::new();
    client.read_to_string(&mut reply).unwrap();

    let (connect_head, inner_head) = worker.join().unwrap();
    assert!(
        connect_head.starts_with("connect target.test:80 http/1.1"),
        "{connect_head}"
    );
    assert!(inner_head.starts_with("get /chat http/1.1"), "{inner_head}");
    assert!(
        reply.starts_with("HTTP/1.1 200") && reply.ends_with("hi"),
        "{reply}"
    );
}

#[test]
fn persistent_ca_rotation_after_import_keeps_the_exported_root_on_restart() {
    let dir = tempfile::tempdir().unwrap();
    let mut runtime = Listeners::default();
    runtime.use_persistent_ca(dir.path()).unwrap();
    let imported = Identity::generate().unwrap();
    let bundle = imported.export_pkcs12("local-test").unwrap();
    runtime
        .import_ca_pkcs12(&bundle, "local-test", &[])
        .unwrap();
    let reload = || {
        Identity::open_or_generate(dir.path())
            .unwrap()
            .fingerprint()
    };
    assert_eq!(reload(), imported.fingerprint());
    runtime.rotate(&[]).unwrap();
    let current = runtime.current_identity().unwrap();
    assert_ne!(current.fingerprint(), imported.fingerprint());
    let path = dir.path().join("opensuite-ca.der");
    current.export_ca_der(&path).unwrap();
    let (_, digest) = inspect_ca(&std::fs::read(path).unwrap()).unwrap();
    assert_eq!(reload(), digest);
    let bundle = dir.path().join("ca.p12");
    std::fs::write(&bundle, b"unreadable").unwrap();
    let mut fresh = Listeners::default();
    assert!(fresh.use_persistent_ca(dir.path()).is_err());
    assert!(fresh.identity().is_err());
    assert_eq!(std::fs::read(bundle).unwrap(), b"unreadable");
}

#[test]
fn persistent_ca_and_rcgen_ca_backend_round_trip() {
    use crate::proxy::certificate_authority::{CertificateAuthority, RcgenCaBackend};
    let dir = tempfile::tempdir().unwrap();
    let first = Identity::open_or_generate(dir.path()).unwrap();
    assert!(dir.path().join("ca.p12").exists());
    let reloaded = Identity::open_or_generate(dir.path()).unwrap();
    assert_eq!(first.fingerprint(), reloaded.fingerprint());
    assert_eq!(first.spki_fingerprint(), reloaded.spki_fingerprint());
    assert!(!first.spki_fingerprint().is_empty());

    let p12 = first.export_pkcs12("custom-pw").unwrap();
    let mut runtime = Listeners::default();
    runtime.import_ca_pkcs12(&p12, "custom-pw", &[]).unwrap();
    assert_eq!(
        runtime.current_identity().unwrap().fingerprint(),
        first.fingerprint()
    );

    let ca_dir = tempfile::tempdir().unwrap();
    let ca = CertificateAuthority::open(ca_dir.path(), Arc::new(RcgenCaBackend)).unwrap();
    assert!(!ca.ca_certificate_der().is_empty());
    assert!(!ca.spki_fingerprint().is_empty());
    let host_cert = ca.context_for("api.thirdparty.test", None).unwrap();
    assert!(!host_cert.is_empty());
    // Re-opening from disk loads the same CA
    let ca2 = CertificateAuthority::open(ca_dir.path(), Arc::new(RcgenCaBackend)).unwrap();
    assert_eq!(ca.spki_fingerprint(), ca2.spki_fingerprint());
}

#[test]
fn default_port_falls_back_when_8080_and_8081_are_busy_while_explicit_8080_fails() {
    let hold = |port| match TcpListener::bind((Ipv4Addr::LOCALHOST, port)) {
        Ok(socket) => Some(socket),
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => None,
        Err(e) => panic!("could not reserve {port}: {e}"),
    };
    let _p8080 = hold(DEFAULT_PORT);
    let _p8081 = hold(DEFAULT_PORT + 1);
    let expected = (DEFAULT_PORT + 2..=u16::MAX)
        .find(|&p| hold(p).is_some())
        .unwrap();

    let default_cfg = ProxyListener::default();
    let listeners = vec![default_cfg.clone()];
    let mut runtime = Listeners::default();
    runtime.start(&default_cfg, &listeners).unwrap();
    let server = runtime.active().get(&DEFAULT_PORT).unwrap();
    assert_eq!(server.address(), SocketAddr::new(IPV4, expected));
    assert_eq!(
        server.web_interface_url().unwrap(),
        format!("http://127.0.0.1:{expected}")
    );
    runtime.stop(DEFAULT_PORT);

    let explicit_cfg = ProxyListener::with_port(DEFAULT_PORT);
    let explicit_listeners = vec![explicit_cfg.clone()];
    let err = match runtime.start(&explicit_cfg, &explicit_listeners) {
        Ok(()) => panic!("explicit port {DEFAULT_PORT} must not silently fall back"),
        Err(e) => e,
    };
    assert!(err.to_string().contains("is in use"), "{err}");
    assert!(runtime.active().is_empty());
}

#[test]
fn identity_isolation_legacy_migration_and_failed_update_preservation() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();

    // Separate installations generate distinct CA private keys and fingerprints.
    let id_a = Identity::open_or_generate(dir_a.path()).unwrap();
    let id_b = Identity::open_or_generate(dir_b.path()).unwrap();
    assert_ne!(id_a.fingerprint(), id_b.fingerprint());
    assert_ne!(id_a.ca_key_der(), id_b.ca_key_der());
    assert_eq!(
        Identity::open_or_generate(dir_a.path())
            .unwrap()
            .fingerprint(),
        id_a.fingerprint()
    );

    // Legacy "opentrap" PKCS#12 opens and rewrites under "opensuite".
    let dir_legacy = tempfile::tempdir().unwrap();
    let legacy_p12 = id_a.export_pkcs12(identity::LEGACY_CA_PASSWORD).unwrap();
    crate::core::private_files::write_bytes(&dir_legacy.path().join("ca.p12"), &legacy_p12)
        .unwrap();
    let migrated = Identity::open_or_generate(dir_legacy.path()).unwrap();
    assert_eq!(migrated.fingerprint(), id_a.fingerprint());
    let stored = std::fs::read(dir_legacy.path().join("ca.p12")).unwrap();
    assert!(Identity::from_pkcs12(&stored, identity::CA_PASSWORD).is_ok());

    // Live listener keeps its previous identity and public DER when an update fails.
    let mut runtime = Listeners::default();
    runtime.use_persistent_ca(dir_a.path()).unwrap();
    let cfg = ProxyListener::with_port(free_port());
    runtime.start(&cfg, std::slice::from_ref(&cfg)).unwrap();

    let wrong_p12 = id_b.export_pkcs12("correct-pw").unwrap();
    assert!(
        runtime
            .import_ca_pkcs12(&wrong_p12, "wrong-pw", std::slice::from_ref(&cfg))
            .is_err()
    );
    assert!(
        runtime
            .import_ca_files(id_b.der(), id_a.ca_key_der(), std::slice::from_ref(&cfg))
            .is_err()
    );
    assert_eq!(
        runtime.current_identity().unwrap().fingerprint(),
        id_a.fingerprint()
    );
    let download = get(connect(cfg.port), "localhost", "/cert/der").unwrap();
    // Extract response body after HTTP headers (\r\n\r\n).
    let sep = download.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let der = &download[sep + 4..];
    assert_eq!(der, id_a.der());
    assert!(!der.is_empty());
    assert_eq!(identity::inspect_ca(der).unwrap().1, id_a.fingerprint());
    assert!(
        !der.windows(id_a.ca_key_der().len())
            .any(|w| w == id_a.ca_key_der())
    );
    runtime.stop_all();
}

#[test]
fn history_records_completed_and_cancelled_once_per_transaction_id() {
    let mut runtime = Listeners::default();
    let cfg = ProxyListener::with_port(free_port());
    runtime.start(&cfg, std::slice::from_ref(&cfg)).unwrap();
    let tx1 = runtime.history.begin_transaction().unwrap();
    let tx2 = runtime.history.begin_transaction().unwrap();
    let mk = |status: u16, path: &str| crate::Entry {
        transaction_id: None,
        tool: Some("Proxy".into()),
        response_bytes: Some(2),
        server_ip: Some(Ipv4Addr::LOCALHOST.into()),
        listener_port: Some(cfg.port),
        edited: Some(false),
        time: chrono::Utc::now().to_rfc3339(),
        duration_ms: Some(1.0),
        request: format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n"),
        response: format!("HTTP/1.1 {status} \r\n\r\n"),
        original_request: None,
        original_response: None,
        original_http_encoding: None,
        http_encoding: [
            crate::core::bytes::PayloadEncoding::Latin1,
            crate::core::bytes::PayloadEncoding::Latin1,
        ],
        method: "GET".into(),
        url: url::Url::parse(&format!("http://localhost{path}")).unwrap(),
        status,
        annotation: None,
        highlight: None,
        frames: Vec::new(),
    };
    assert!(
        runtime
            .history
            .finish_transaction(tx1, mk(200, "/first"))
            .is_none()
    );
    assert!(
        runtime
            .history
            .finish_transaction(tx2, mk(499, "/second"))
            .is_none()
    );
    // Duplicate final notification for tx1 must not add another history row.
    assert!(
        runtime
            .history
            .finish_transaction(tx1, mk(500, "/first"))
            .is_none()
    );

    let mut project = crate::Project::default();
    assert_eq!(runtime.collect_history(&mut project), 0..2);
    assert_eq!(
        project
            .entries
            .iter()
            .map(|e| (e.url.path(), e.status))
            .collect::<Vec<_>>(),
        [("/first", 200), ("/second", 499)]
    );
}

#[test]
fn chunked_trailers_on_request_and_kept_response_keep_persistent_streams_aligned() {
    use std::io::BufReader;
    let origin = TcpListener::bind((IPV4, 0)).unwrap();
    let mut cfg = ProxyListener::with_port(free_port());
    cfg.redirect_host = "127.0.0.1".into();
    cfg.redirect_port = origin.local_addr().unwrap().port();
    let mut runtime = Listeners::default();
    runtime.set_http_options(HttpOptions {
        keep_alive: true,
        ..Default::default()
    });
    runtime.start(&cfg, std::slice::from_ref(&cfg)).unwrap();

    let read_from_buf = |reader: &mut BufReader<std::net::TcpStream>| -> (String, Vec<u8>) {
        let head = read_head(reader).to_ascii_lowercase();
        let len = head
            .lines()
            .find_map(|l| l.strip_prefix("content-length:"))
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(0);
        let mut body = vec![0u8; len];
        if len > 0 {
            reader.read_exact(&mut body).unwrap();
        }
        (head, body)
    };

    let worker = thread::spawn(move || {
        let (sock, _) = origin.accept().unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut reader = BufReader::new(sock);
        let (first_head, first_body) = read_from_buf(&mut reader);
        reader
            .get_mut()
            .write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n5\r\nhello\r\n0\r\nX-Checksum: abc\r\n\r\n",
            )
            .unwrap();
        let (second_head, _) = read_from_buf(&mut reader);
        reader
            .get_mut()
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: keep-alive\r\n\r\nsecond",
            )
            .unwrap();
        (first_head, first_body, second_head)
    });

    let client_sock = connect(cfg.port);
    let mut client = BufReader::new(client_sock);
    client
        .get_mut()
        .write_all(
            b"POST /one HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nTrailer: X-Checksum\r\nConnection: keep-alive\r\n\r\n5\r\nhello\r\n0\r\nX-Checksum: abc\r\n\r\nGET /two HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
    let (h1, b1) = read_from_buf(&mut client);
    assert!(h1.starts_with("http/1.1 200"));
    assert_eq!(b1, b"hello");
    let mut rest = String::new();
    client.read_to_string(&mut rest).unwrap();
    assert!(rest.starts_with("HTTP/1.1 200"));
    assert!(rest.ends_with("second"), "{rest}");

    let (seen1, seen_body1, seen2) = worker.join().unwrap();
    assert!(seen1.starts_with("post /one http/1.1"));
    assert_eq!(seen_body1, b"hello");
    assert!(seen2.starts_with("get /two http/1.1"), "{seen2}");

    let mut project = crate::Project::default();
    assert_eq!(runtime.collect_history(&mut project), 0..2);
    assert_eq!(project.entries[0].status, 200);
    assert_eq!(project.entries[1].status, 200);
    assert!(project.entries.iter().all(|e| e.duration_ms.is_some()));
}

#[test]
fn oversized_head_returns_431_once_and_many_idle_clients_do_not_starve_requests() {
    let mut cfg = ProxyListener::with_port(free_port());
    let origin = TcpListener::bind((IPV4, 0)).unwrap();
    cfg.redirect_host = "127.0.0.1".into();
    cfg.redirect_port = origin.local_addr().unwrap().port();
    let mut runtime = Listeners::default();
    runtime.start(&cfg, std::slice::from_ref(&cfg)).unwrap();

    // 1) Request head within 1 MiB succeeds, >1 MiB returns 431 and closes cleanly.
    let worker = thread::spawn(move || {
        for _ in 0..2 {
            let (mut s, _) = origin.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let _ = read_http_message(&s);
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .unwrap();
        }
    });

    let pad_ok = "a".repeat(MAX_HEAD - 256);
    let ok_req = format!(
        "GET /limit HTTP/1.1\r\nHost: localhost\r\nX-Pad: {pad_ok}\r\nConnection: close\r\n\r\n"
    );
    let mut c_ok = connect(cfg.port);
    c_ok.write_all(ok_req.as_bytes()).unwrap();
    let mut ok_reply = String::new();
    c_ok.read_to_string(&mut ok_reply).unwrap();
    assert!(
        ok_reply.starts_with("HTTP/1.1 200"),
        "{}",
        &ok_reply[..ok_reply.len().min(80)]
    );

    let pad_over = "a".repeat(MAX_HEAD + 100);
    let over_req = format!("GET /over HTTP/1.1\r\nHost: localhost\r\nX-Pad: {pad_over}\r\n\r\n");
    let mut c_over = connect(cfg.port);
    let _ = c_over.write_all(over_req.as_bytes());
    let mut over_reply = String::new();
    let _ = c_over.read_to_string(&mut over_reply);
    assert!(over_reply.starts_with("HTTP/1.1 431"), "{over_reply}");

    // 2) Many idle connections do not block a fresh proxied HTTP exchange.
    let mut held = Vec::new();
    for _ in 0..128 {
        held.push(connect(cfg.port));
    }
    let reply = get(connect(cfg.port), "localhost", "/after-idle").unwrap();
    assert!(reply.starts_with(b"HTTP/1.1 200"));
    drop(held);
    worker.join().unwrap();

    let mut project = crate::Project::default();
    assert_eq!(runtime.collect_history(&mut project), 0..3);
    assert_eq!(
        project.entries.iter().map(|e| e.status).collect::<Vec<_>>(),
        [200, 431, 200]
    );
}

#[test]
fn tls_passthrough_relays_port_specific_non_tls_tunnel_untouched_and_out_of_history() {
    let echo = TcpListener::bind((IPV4, 0)).unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    let worker = thread::spawn(move || {
        let (mut sock, _) = echo.accept().unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut buf = [0u8; 256];
        let n = sock.read(&mut buf).unwrap();
        sock.write_all(&buf[..n]).unwrap();
        sock.flush().unwrap();
    });

    let cfg = ProxyListener::with_port(free_port());
    let mut runtime = Listeners::default();
    runtime.start(&cfg, std::slice::from_ref(&cfg)).unwrap();
    runtime.configure_intercept(Some(local_rules([true, true])), &Default::default());
    runtime.set_tls_passthrough(vec![format!("127.0.0.1:{echo_port}")], false);

    let mut tcp = connect(cfg.port);
    write!(
        tcp,
        "CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\n"
    )
    .unwrap();
    tcp.flush().unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        tcp.read_exact(&mut byte).unwrap();
        head.push(byte[0]);
    }
    assert!(
        head.starts_with(b"HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&head)
    );

    // Not a TLS ClientHello: an intercepting tunnel would reject this, whereas pass-through relays raw bytes.
    let sent = b"\x01\x02not-tls\r\n\r\nraw bytes";
    tcp.write_all(sent).unwrap();
    tcp.flush().unwrap();
    let mut got = vec![0u8; sent.len()];
    tcp.read_exact(&mut got).unwrap();
    assert_eq!(got, sent);
    drop(tcp);

    worker.join().unwrap();
    assert_eq!(runtime.recorded(), 0);
    assert!(runtime.held().is_empty());
}

#[test]
fn logging_off_skips_b_keeps_a_and_separates_policy_from_capacity_skips_without_sqlite() {
    use crate::{
        Project,
        core::{history_filter::ProxyLogging, scope::Rule},
    };
    let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        for _ in 0..4 {
            let (mut sock, _) = origin.accept().unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf);
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .unwrap();
        }
    });

    let mut cfg = ProxyListener::with_port(free_port());
    cfg.redirect_host = "127.0.0.1".into();
    cfg.redirect_port = origin_port;

    let mut project = Project::default();
    let mut runtime = Listeners::default();
    runtime.begin_project(&project);
    runtime.start(&cfg, std::slice::from_ref(&cfg)).unwrap();

    // Initial: transaction A is recorded in RAM.
    get(connect(cfg.port), "127.0.0.1", "/alpha").unwrap();
    assert_eq!(runtime.collect_history(&mut project), 0..1);
    assert_eq!(project.entries[0].url.path(), "/alpha");

    // Disable logging, receive transaction B, then re-enable logging.
    project.proxy_logging = ProxyLogging::Off;
    runtime.set_logging(&project);
    get(connect(cfg.port), "127.0.0.1", "/beta").unwrap();
    assert_eq!(runtime.collect_history(&mut project), 1..1);

    project.proxy_logging = ProxyLogging::All;
    runtime.set_logging(&project);
    assert_eq!(project.entries.len(), 1);
    assert_eq!(project.entries[0].url.path(), "/alpha");
    assert_eq!(runtime.policy_skips().off, 1);
    assert_eq!(runtime.policy_skips().out_of_scope, 0);
    assert_eq!(runtime.missed(), 0);
    assert_eq!(runtime.not_recorded(), 1);

    // Boundary case: InScope logs /in and rejects /out before RAM history.
    let in_url = format!("http://127.0.0.1:{}/in", cfg.port);
    project
        .scope
        .put(None, Rule::from_prefix(&in_url, false, false).unwrap())
        .unwrap();
    project.proxy_logging = ProxyLogging::InScope;
    runtime.set_logging(&project);

    get(connect(cfg.port), "127.0.0.1", "/out").unwrap();
    get(connect(cfg.port), "127.0.0.1", "/in").unwrap();
    assert_eq!(runtime.collect_history(&mut project), 1..2);
    assert_eq!(project.entries[1].url.path(), "/in");
    assert_eq!(runtime.policy_skips().off, 1);
    assert_eq!(runtime.policy_skips().out_of_scope, 1);
    assert_eq!(runtime.not_recorded(), 2);
    assert_eq!(runtime.missed(), 0);

    server.join().unwrap();
}
