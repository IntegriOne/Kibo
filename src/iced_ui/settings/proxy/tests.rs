use super::*;
use kibo::dashboard::activity::Activity;
use std::net::{Ipv4Addr, TcpListener, TcpStream};

static DEFAULT_PORT_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn service_ca_is_local_to_the_selected_destination_and_profile() {
    let mut state = State::default();
    let mut cfg = Config::default();
    let identity = local_listener::Identity::generate().unwrap();
    let ca = ServiceCa::parse(identity.der()).unwrap();
    for action in [
        A::Listener(false),
        A::Tab(1),
        A::Upstream("9443".into()),
        A::VerifyService(ServiceTls::Localhost),
    ] {
        state.update(&mut cfg, action).unwrap();
    }
    assert!(state.update(&mut cfg, A::Save).is_err());
    assert_eq!(cfg.listeners[0].service_tls, ServiceTls::Off);
    let Some(Dialog::Listener { service_ca, .. }) = state.dialog.as_mut() else {
        panic!()
    };
    *service_ca = Some(ca.clone());
    state.update(&mut cfg, A::Save).unwrap();
    let restored: Config = serde_json::from_slice(&serde_json::to_vec(&cfg).unwrap()).unwrap();
    assert_eq!(restored.listeners[0].service_ca, Some(ca));
    assert!(!restored.listeners[0].force_tls);
    let section = Section::Listeners.serialize(&cfg).unwrap();
    let mut dest = Config::default();
    state
        .replace_section(&mut dest, Section::Listeners, Some(&section))
        .unwrap();
    assert_eq!(dest.listeners[0].service_tls, ServiceTls::Localhost);
    assert!(dest.listeners[0].service_ca.is_none());
    assert!(state.update(&mut dest, A::Running(0, true)).is_err());
}

#[test]
fn changing_ip_keeps_a_working_listener_until_binding_succeeds() {
    let mut app = App::default();
    let _ = app.update(Page::Proxy.open());
    let held = TcpListener::bind((IPV6, 0)).unwrap();
    let local = held.local_addr().unwrap().port();
    app.settings.store.proxy.listeners[0].port = local;
    for a in [
        A::Running(0, true),
        A::Listener(false),
        A::Address(IPV6),
        A::Save,
    ] {
        update(&mut app, a);
    }
    assert!(app.settings.proxy.error.contains("Find free port"));
    assert_eq!(
        app.settings.listener_url(local).unwrap(),
        format!("http://127.0.0.1:{local}")
    );
    assert!(TcpStream::connect((IPV4, local)).is_ok());
    drop(held);
    update(&mut app, A::Save);
    assert_eq!(
        app.settings.listener_url(local).unwrap(),
        format!("http://[::1]:{local}")
    );
    assert!(TcpStream::connect((IPV6, local)).is_ok());
    assert!(TcpListener::bind((IPV4, local)).is_ok());
    update(&mut app, A::Running(0, false));
    for a in [
        A::Listener(false),
        A::Service(IPV6),
        A::Upstream("9999".into()),
        A::Save,
    ] {
        update(&mut app, a);
    }
    let file = Section::Listeners
        .serialize(&app.settings.store.proxy)
        .unwrap();
    let mut copy = Config::default();
    app.settings
        .proxy
        .replace_section(&mut copy, Section::Listeners, Some(&file))
        .unwrap();
    assert_eq!(copy.listeners[0].bind_host(), "::1");
    assert_eq!(copy.listeners[0].redirect_label(), "[::1]:9999");
}

fn port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}
fn update(app: &mut App, a: A) {
    let _ = app.update(M::Settings(Event::Proxy(a)));
}

#[test]
fn restore_keeps_enabled_listeners_independent_and_retries_failed_binds() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("profile.json");
    let mut app = App::default();
    app.settings.file = Some(path.clone());
    let first = port();
    app.settings.store.proxy.listeners = vec![initial(first)];
    update(&mut app, A::Running(0, true));
    let second = port();
    for a in [A::Listener(true), A::Port(second.to_string()), A::Save] {
        update(&mut app, a);
    }
    let third = port();
    for a in [
        A::Listener(true),
        A::Port(third.to_string()),
        A::Save,
        A::Running(2, false),
    ] {
        update(&mut app, a);
    }
    drop(app);
    let held = TcpListener::bind((IPV4, first)).unwrap();
    let mut app = App::default();
    app.settings.file = Some(path.clone());
    app.settings.store = Store::load(&path).unwrap();
    app.settings.restore_listeners();
    assert!(app.settings.notice.contains(&format!("127.0.0.1:{first}")));
    assert_eq!(app.settings.running_ports().collect::<Vec<_>>(), [second]);
    let _disabled = TcpListener::bind((IPV4, third)).unwrap();
    let mut conn = TcpStream::connect((IPV4, second)).unwrap();
    drop(held);
    app.settings.restore_listeners();
    assert!(app.settings.proxy.listener_error.is_empty());
    assert!(
        app.settings
            .intercept_listener_label(false)
            .is_some_and(|label| label.ends_with(" (+1)"))
    );
    assert!(TcpStream::connect((IPV4, first)).is_ok());
    use std::io::{Read, Write};
    conn.set_read_timeout(Some(std::time::Duration::from_secs(3)))
        .unwrap();
    conn.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut response = String::new();
    conn.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200"));
    let section = Section::Listeners
        .serialize(&app.settings.store.proxy)
        .unwrap();
    app.settings
        .proxy
        .replace_section(
            &mut app.settings.store.proxy,
            Section::Listeners,
            Some(&section),
        )
        .unwrap();
    assert!(app.settings.store.proxy.listeners[1].running);
    update(&mut app, A::Running(1, false));
    drop(app);
    let saved = Store::load(&path).unwrap();
    assert!(saved.proxy.listeners[0].running);
    assert!(!saved.proxy.listeners[1].running);
    assert!(!saved.proxy.listeners[2].running);
}

#[test]
fn legacy_startup_switch_only_restores_the_default_status_listener() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("profile.json");
    for (enabled, service, restore) in [(true, 0, true), (false, 0, false), (true, 9500, false)] {
        let old = serde_json::json!({
            "proxy": {"start_default": enabled, "listeners": [
                {"port":8080,"running":false,"redirectPort":service},
                {"port":9080,"running":false}
            ]}
        });
        std::fs::write(&path, old.to_string()).unwrap();
        let store = Store::load(&path).unwrap();
        assert_eq!(store.proxy.listeners[0].running, restore);
        assert!(!store.proxy.listeners[1].running);
        store.save(&path).unwrap();
        assert!(
            !std::fs::read_to_string(&path)
                .unwrap()
                .contains("start_default")
        );
        assert_eq!(
            Store::load(&path).unwrap().proxy.listeners,
            store.proxy.listeners
        );
    }
}

#[test]
fn default_listener_uses_the_next_free_port_and_reports_the_bound_url() {
    use std::io::{Read, Write};
    let _guard = DEFAULT_PORT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let hold = |port| match TcpListener::bind((Ipv4Addr::LOCALHOST, port)) {
        Ok(socket) => Some(socket),
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => None,
        Err(e) => panic!("could not reserve {port}: {e}"),
    };
    let _default = hold(DEFAULT_PORT);
    let mut app = App::default();
    for skip in 0..3 {
        let _busy = (1..=skip)
            .map(|n| hold(DEFAULT_PORT + n))
            .collect::<Vec<_>>();
        let expected = (DEFAULT_PORT + 1 + skip..=u16::MAX)
            .find(|&p| hold(p).is_some())
            .unwrap();
        update(
            &mut app,
            if skip == 0 {
                A::EnableListeners
            } else {
                A::Running(0, true)
            },
        );
        let actual = app
            .settings
            .running_ports()
            .next()
            .expect("default listener should be running");
        eprintln!(
            "Default {DEFAULT_PORT}, occupied through {}, bound {actual}",
            DEFAULT_PORT + skip
        );
        assert_eq!(actual, expected);
        assert!(
            matches!(app.events.newest().next(), Some((_, Activity::Listener(
            local_listener::ListenerEvent::Started {requested: DEFAULT_PORT, address}
        ))) if address.port() == actual)
        );
        assert!(app.settings.notice.contains(&actual.to_string()));
        assert_eq!(app.settings.store.proxy.listeners[0].port, DEFAULT_PORT);
        assert!(app.settings.listener_url(DEFAULT_PORT).is_none());
        assert_eq!(
            app.settings.listener_status(),
            format!("http://127.0.0.1:{actual}")
        );
        assert_eq!(
            app.settings.intercept_listener_label(false),
            Some(format!("Local · http://127.0.0.1:{actual}"))
        );
        assert_eq!(
            app.settings.intercept_listener_label(true),
            Some(format!("Local :{actual}"))
        );
        update(&mut app, A::EnableListeners);
        let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, actual)).unwrap();
        client
            .set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .unwrap();
        write!(
            client,
            "GET / HTTP/1.1\r\nHost: localhost:{actual}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut body = String::new();
        client.read_to_string(&mut body).unwrap();
        assert!(body.starts_with("HTTP/1.1 200"));
        let _ = app.update(M::ListenerTick);
        assert_eq!(
            app.project.entries.last().unwrap().listener_port,
            Some(actual)
        );
        update(&mut app, A::Running(0, false));
        assert!(app.settings.running_ports().next().is_none());
        assert!(app.settings.intercept_listener_label(false).is_none());
    }
    // Stopped listeners and their upstream destinations must remain available.
    let mut other = initial(DEFAULT_PORT + 1);
    other.redirect_host = "127.0.0.1".into();
    other.redirect_port = DEFAULT_PORT + 2;
    app.settings.store.proxy.listeners.push(other);
    update(&mut app, A::Running(0, true));
    assert!(app.settings.running_ports().next().unwrap() >= DEFAULT_PORT + 3);
    update(&mut app, A::Running(0, false));
    if _default.is_some() {
        drop(_default);
        update(&mut app, A::Running(0, true));
        assert_eq!(app.settings.running_ports().next(), Some(DEFAULT_PORT));
        assert_eq!(
            app.settings.intercept_listener_label(true),
            Some(format!("Local :{DEFAULT_PORT}"))
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn custom_bundle_replaces_a_live_listener_only_after_successful_load_and_save() {
    use p12_keystore::{Certificate, KeyStore, KeyStoreEntry, PrivateKey, PrivateKeyChain};
    let key = rcgen::KeyPair::generate().unwrap();
    let leaf = rcgen::CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let mut store = KeyStore::new();
    store.add_entry(
        "local",
        KeyStoreEntry::PrivateKeyChain(PrivateKeyChain::new(
            "local",
            PrivateKey::from_der(&key.serialize_der()).unwrap(),
            [Certificate::from_der(leaf.der()).unwrap()],
        )),
    );
    let bytes = store.writer("test-pass").write().unwrap();
    exercise_bundle(&bytes, leaf.der()).await;
}

async fn exercise_bundle(bytes: &[u8], expected: &[u8]) {
    use iced::futures::StreamExt;
    use std::io::{Read, Write};
    use tokio_rustls::rustls::{
        ClientConfig, ClientConnection, RootCertStore, StreamOwned, crypto::aws_lc_rs,
    };

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sample.pfx");
    std::fs::write(&path, bytes).unwrap();
    let local = port();
    let mut app = App::default();
    app.settings.file = Some(dir.path().join("settings.json"));
    app.settings.store.proxy.listeners[0].port = local;
    let _ = app.update(Page::Proxy.open());
    for a in [
        A::Running(0, true),
        A::Listener(false),
        A::Tab(2),
        A::Certificate(Cert::Custom),
    ] {
        update(&mut app, a);
    }
    let Some(Dialog::Listener { bundle, .. }) = app.settings.proxy.dialog.as_mut() else {
        panic!("missing listener editor")
    };
    bundle.selected = Some(path.clone());
    for pass in ["wrong-password", "test-pass"] {
        let change = A::Password(Password(Zeroizing::new(pass.to_owned())));
        assert!(!format!("{change:?}").contains(pass));
        update(&mut app, change);
        let task = app.update(M::Settings(Event::Proxy(A::LoadBundle)));
        let mut events = iced_runtime::task::into_stream(task).unwrap();
        while let Some(action) = events.next().await {
            if let iced_runtime::Action::Output(message) = action {
                let _ = app.update(message);
            }
        }
        assert_eq!(
            app.settings.listener_url(local).unwrap(),
            format!("http://127.0.0.1:{local}")
        );
        if pass == "wrong-password" {
            assert!(app.settings.proxy.error.contains("password"));
            update(&mut app, A::Save);
            assert!(app.settings.proxy.dialog.is_some());
        }
    }
    assert!(
        app.settings.proxy.error.is_empty(),
        "{}",
        app.settings.proxy.error
    );
    update(&mut app, A::Save);
    assert_eq!(
        app.settings.listener_url(local).unwrap(),
        format!("https://localhost:{local}")
    );
    let public = app.settings.store.proxy.listeners[0]
        .custom
        .as_ref()
        .unwrap();
    assert_eq!(public.der(), expected);
    assert!(public.pem().starts_with("-----BEGIN CERTIFICATE-----"));
    let stored = serde_json::to_string(&app.settings.store.proxy).unwrap();
    for secret in [
        "test-pass",
        "sample.pfx",
        "certPassword",
        "certFile",
        "PRIVATE KEY",
    ] {
        assert!(!stored.contains(secret));
    }
    let reopened: Config = serde_json::from_str(&stored).unwrap();
    assert_eq!(reopened.listeners[0].cert, Cert::Custom);
    assert!(reopened.listeners[0].custom.is_none());
    assert!(!reopened.listeners[0].running);
    update(&mut app, A::Regenerate);
    update(&mut app, A::ConfirmRegenerate);
    let mut roots = RootCertStore::empty();
    roots.add(expected.to_vec().into()).unwrap();
    let client = ClientConfig::builder_with_provider(aws_lc_rs::default_provider().into())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let conn = ClientConnection::new(client.into(), "localhost".try_into().unwrap()).unwrap();
    let tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, local)).unwrap();
    tcp.set_read_timeout(Some(std::time::Duration::from_secs(3)))
        .unwrap();
    let mut tls = StreamOwned::new(conn, tcp);
    tls.write_all(b"GET /cert HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut response = Vec::new();
    tls.read_to_end(&mut response).unwrap();
    assert_eq!(tls.conn.peer_certificates().unwrap()[0].as_ref(), expected);
    assert!(response.ends_with(expected));
}

#[test]
fn editing_live_listeners_is_transactional_and_reopening_settings_keeps_them() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("profile.json");
    let mut app = App::default();
    app.settings.file = Some(path.clone());
    let _ = app.update(Page::Proxy.open());
    let local = port();
    for a in [A::Listener(true), A::Port(local.to_string()), A::Save] {
        update(&mut app, a)
    }
    assert!(app.settings.proxy.runtime.active().contains_key(&local));
    assert!(TcpStream::connect((Ipv4Addr::LOCALHOST, local)).is_ok());
    let id = app.settings.id.unwrap();
    let _ = app.update(M::Close(id));
    assert!(app.settings.proxy.runtime.active().contains_key(&local));
    let _ = app.update(Page::Proxy.open());
    let occupied = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    for a in [
        A::Listener(false),
        A::Port(occupied.local_addr().unwrap().port().to_string()),
        A::Save,
    ] {
        update(&mut app, a)
    }
    assert!(app.settings.proxy.error.contains("Find free port"));
    update(&mut app, A::FreePort);
    assert!(
        matches!(&app.settings.proxy.dialog,Some(Dialog::Listener{port,..}) if port.parse::<u16>().is_ok_and(|p|p!=0&&p!=local))
    );
    assert!(app.settings.proxy.dialog.is_some());
    assert_eq!(app.settings.store.proxy.listeners[1].port, local);
    assert!(TcpStream::connect((Ipv4Addr::LOCALHOST, local)).is_ok());
    for a in [A::Port("8080".into()), A::Save] {
        update(&mut app, a)
    }
    assert!(app.settings.proxy.error.contains("already"));
    for a in [
        A::Port(local.to_string()),
        A::Tls(true),
        A::Http2(false),
        A::Tab(2),
        A::Certificate(Cert::SpecificHostname),
        A::Hostname("localhost".into()),
        A::Protocols("TLS 1.3".into()),
        A::Save,
    ] {
        update(&mut app, a)
    }
    assert_eq!(
        app.settings.listener_url(local),
        Some(format!("https://localhost:{local}"))
    );
    let config = Store::load(&path).unwrap().proxy;
    assert_eq!(config.listeners[1].port, local);
    assert!(config.listeners[1].running);
    assert_eq!(config.listeners[1].tls_protocols, "TLS 1.3");
    assert!(!config.listeners[1].http2);
    assert_eq!(config.listeners[1].cert, Cert::SpecificHostname);
    assert_eq!(config.listeners[1].cert_hostname, "localhost");
    let fingerprint = app
        .settings
        .proxy
        .runtime
        .current_identity()
        .unwrap()
        .fingerprint();
    update(&mut app, A::Regenerate);
    update(&mut app, A::Close);
    assert_eq!(
        app.settings
            .proxy
            .runtime
            .current_identity()
            .unwrap()
            .fingerprint(),
        fingerprint
    );
    update(&mut app, A::Regenerate);
    update(&mut app, A::ConfirmRegenerate);
    assert_ne!(
        app.settings
            .proxy
            .runtime
            .current_identity()
            .unwrap()
            .fingerprint(),
        fingerprint
    );
    let saved = std::fs::read_to_string(path).unwrap();
    assert!(!saved.contains("PRIVATE KEY") && !saved.contains(&fingerprint));
    for a in [A::Close, A::Remove, A::ConfirmRemove(1)] {
        update(&mut app, a)
    }
    assert_eq!(app.settings.store.proxy.listeners.len(), 1);
    assert!(TcpListener::bind((Ipv4Addr::LOCALHOST, local)).is_ok());
    assert!(!app.dirty);
}

#[test]
fn project_http_options_reach_running_sockets_and_survive_save_and_reopen() {
    use kibo::proxy::local_listener::HttpOptions;
    use std::io::{BufRead, BufReader, Read, Write};
    let local = port();
    let mut app = App::default();
    app.settings.store.proxy.listeners[0].port = local;
    update(&mut app, A::Running(0, true));
    let request = |path: &str| {
        let mut socket = TcpStream::connect((Ipv4Addr::LOCALHOST, local)).unwrap();
        socket
            .set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .unwrap();
        write!(socket, "GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
        let mut response = String::new();
        socket.read_to_string(&mut response).unwrap();
        response
    };
    let change = |app: &mut App, options| {
        let _ = app.update(M::Settings(Event::ProxyHttp(options)));
    };
    change(
        &mut app,
        HttpOptions {
            close_responses: true,
            suppress_errors: true,
            ..Default::default()
        },
    );
    let missing = request("/missing").to_ascii_lowercase();
    assert!(missing.starts_with("http/1.1 404"));
    assert!(missing.contains("connection: close"));
    assert!(missing.ends_with("\r\n\r\n"));
    let options = HttpOptions {
        timeouts: local_listener::Timeouts {
            connect: 0,
            normal: 30,
            open_ended: 2,
        },
        keep_alive: true,
        log_parameter_names: true,
        stream_events: false,
        strip_ws_extensions: false,
        http10_requests: true,
        http10_responses: true,
        close_requests: true,
        disable_web_interface: true,
        ..Default::default()
    };
    change(&mut app, options);
    assert!(app.dirty);
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("http.osrust");
    app.project.save(&file).unwrap();
    app.replace(Default::default(), "next".into());
    change(
        &mut app,
        HttpOptions {
            close_responses: true,
            ..Default::default()
        },
    );
    assert!(request("/").starts_with("HTTP/1.1 200"));
    app.replace(kibo::Project::load(&file).unwrap(), "saved".into());
    assert_eq!(app.project.proxy_http, options);
    for path in ["/", "/cert"] {
        let response = request(path);
        assert!(response.starts_with("HTTP/1.0 404"), "{response}");
        assert!(response.ends_with("\r\n\r\n"));
    }
    let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let dest = origin.local_addr().unwrap().port();
    for action in [A::Listener(false), A::Upstream(dest.to_string()), A::Save] {
        update(&mut app, action);
    }
    let worker = std::thread::spawn(move || {
        let (mut server, _) = origin.accept().unwrap();
        server
            .set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .unwrap();
        let mut reader = BufReader::new(&server);
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            assert_ne!(reader.read_line(&mut head).unwrap(), 0);
        }
        server
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .unwrap();
        head
    });
    let response = request("/local");
    let head = worker.join().unwrap();
    assert!(head.starts_with("GET /local HTTP/1.0"), "{head}");
    assert!(head.to_ascii_lowercase().contains("connection: close"));
    assert!(response.starts_with("HTTP/1.0 200"), "{response}");
    assert!(response.ends_with("ok"));
    let _ = app.update(M::ListenerTick);
    assert!(
        app.project
            .entries
            .last()
            .unwrap()
            .response
            .starts_with("HTTP/1.0 200")
    );
}

#[test]
fn local_history_templates_reach_proxy_and_target_shortcuts_without_values() {
    use std::io::{BufRead, BufReader, Read, Write};
    const BODY: &str = "qty=4&sku=local&qty=9";
    let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let dest = origin.local_addr().unwrap().port();
    let local = port();
    let mut app = App::default();
    app.settings.store.proxy.listeners[0].port = local;
    for action in [
        A::Running(0, true),
        A::Listener(false),
        A::Upstream(dest.to_string()),
        A::Save,
    ] {
        update(&mut app, action);
    }
    let _ = app.update(M::Settings(Event::ProxyHttp(local_listener::HttpOptions {
        log_parameter_names: true,
        ..Default::default()
    })));
    let timeout = Some(std::time::Duration::from_secs(3));
    let worker = std::thread::spawn(move || {
        let (mut server, _) = origin.accept().unwrap();
        server.set_read_timeout(timeout).unwrap();
        let mut reader = BufReader::new(&server);
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            assert_ne!(reader.read_line(&mut head).unwrap(), 0);
        }
        assert!(head.starts_with("POST /cart?tag=one&tag=two&page=3&bare HTTP/"));
        let mut body = [0; BODY.len()];
        reader.read_exact(&mut body).unwrap();
        assert_eq!(body, BODY.as_bytes());
        server
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .unwrap();
    });
    let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, local)).unwrap();
    client.set_read_timeout(timeout).unwrap();
    write!(client, "POST /cart?tag=one&tag=two&page=3&bare HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded; charset=utf-8\r\nContent-Length: {}\r\nCookie: private=discard\r\nConnection: close\r\n\r\n{BODY}", BODY.len()).unwrap();
    let mut response = String::new();
    client.read_to_string(&mut response).unwrap();
    assert!(response.ends_with("\r\n\r\nok"));
    worker.join().unwrap();
    let _ = app.update(M::ListenerTick);
    let row = &app.project.entries[0];
    assert_eq!(row.url.query(), Some("tag=one&tag=two&page=3&bare"));
    assert!(row.has_parameters());
    let captured = row.request.clone();
    assert!(captured.starts_with("POST /cart?tag=one&tag=two&page=3&bare HTTP/1.1\r\n"));
    assert!(
        captured
            .to_ascii_lowercase()
            .contains("cookie: private=discard")
    );
    assert!(captured.ends_with(BODY));
    for (tab, page) in [(Tab::Proxy, 1), (Tab::Target, 0)] {
        app.go(tab, page);
        let _ = app.update(M::Traffic(crate::traffic::Event::Select(0)));
        let _ = app.update(app.named_shortcut("Send to Repeater"));
        assert!(app.tab == Tab::Repeater);
        assert_eq!(app.project.drafts[app.draft], captured);
    }
}

#[test]
fn local_history_follows_logging_and_project_boundaries() {
    use kibo::core::history_filter::ProxyLogging;
    use std::io::{Read, Write};
    let mut app = App::default();
    let port = port();
    app.settings.store.proxy.listeners[0].port = port;
    app.go(Tab::Proxy, 0);
    let mut click = proxy_clicker(app.main_window);
    click(&mut app, 774., 127.);
    assert!(app.settings.proxy.runtime.active().contains_key(&port));
    let get = || {
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .unwrap();
        write!(
            stream,
            "GET /?hidden=yes HTTP/1.1\r\nHost: localhost\r\nCookie: hidden=yes\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut reply = String::new();
        stream.read_to_string(&mut reply).unwrap();
        assert!(reply.starts_with("HTTP/1.1 200"));
    };
    get();
    let _ = app.update(M::ListenerTick);
    assert_eq!(app.page(), 0);
    click(&mut app, 135., 90.);
    assert_eq!(app.page(), 1);
    assert_eq!(app.filtered(), [0]);
    assert_eq!(app.project.entries.len(), 1);
    let row = &app.project.entries[0];
    assert_eq!(row.listener_port, Some(port));
    assert_eq!(row.status, 200);
    assert!(row.url.query().is_none());
    assert!(!row.request.contains("hidden"));
    assert!(!row.response.contains("<html"));
    assert!(app.dirty);
    for mode in [ProxyLogging::InScope, ProxyLogging::Off] {
        let _ = app.update(M::Settings(Event::ProxyLogging(mode)));
        get();
        let _ = app.update(M::ListenerTick);
        assert_eq!(app.project.entries.len(), 1);
    }
    let _ = app.update(M::Settings(Event::ProxyLogging(ProxyLogging::All)));
    get();
    app.replace(Default::default(), "New".into());
    let _ = app.update(M::ListenerTick);
    assert!(app.project.entries.is_empty());
    get();
    let _ = app.update(M::ListenerTick);
    assert_eq!(app.project.entries.len(), 1);
    get();
    update(&mut app, A::Running(0, false));
    assert_eq!(app.project.entries.len(), 2);
    assert_eq!(app.settings.proxy.runtime.recorded(), 2);
}

#[test]
fn section_files_round_trip_without_copying_session_state_or_other_sections() {
    let mut cfg = Config::default();
    cfg.listeners[0].port = 8888;
    cfg.listeners[0].cert = Cert::SelfSigned;
    cfg.listeners[0].cert_password = "not-for-export".to_owned();
    cfg.listeners[0].force_tls = true;
    cfg.listeners[0].tls_protocols = "TLS 1.3".into();
    cfg.enabled = [false, true];
    cfg.update_length = false;
    cfg.fix_newlines = true;
    let mut state = State::default();
    let mut output = Config::default();
    let file = Section::Listeners.serialize(&cfg).unwrap();
    let text = std::str::from_utf8(&file).unwrap();
    for key in ["not-for-export", "running", "rules", "cert", "password"] {
        assert!(!text.contains(key));
    }
    state
        .replace_section(&mut output, Section::Listeners, Some(&file))
        .unwrap();
    assert_eq!(output.listeners[0].port, 8888);
    assert!(!output.listeners[0].running);
    assert!(output.listeners[0].force_tls);
    assert!(output.listeners[0].http2);
    assert_eq!(output.listeners[0].cert, Cert::SelfSigned);
    let mut legacy: serde_json::Value = serde_json::from_slice(&file).unwrap();
    legacy["items"][0].as_object_mut().unwrap().remove("http2");
    legacy["items"][0]
        .as_object_mut()
        .unwrap()
        .remove("signing");
    state
        .replace_section(
            &mut output,
            Section::Listeners,
            Some(&serde_json::to_vec(&legacy).unwrap()),
        )
        .unwrap();
    assert!(!output.listeners[0].http2);
    assert_eq!(output.listeners[0].cert, Cert::PerHost);
    assert!(state.runtime.active().is_empty() && state.runtime.current_identity().is_none());
    assert_eq!(output.enabled, [true, false]);

    let request = Section::Request.serialize(&cfg).unwrap();
    let response = Section::Response.serialize(&cfg).unwrap();
    assert!(
        state
            .replace_section(&mut output, Section::Request, Some(&response))
            .is_err()
    );
    assert!(output.update_length);
    state
        .replace_section(&mut output, Section::Request, Some(&request))
        .unwrap();
    assert!(!output.update_length && output.fix_newlines);
    assert_eq!(output.enabled, [false, false]);
    state
        .replace_section(&mut output, Section::Response, Some(&response))
        .unwrap();
    assert_eq!(output.enabled, [false, true]);
    state
        .replace_section(&mut output, Section::Request, None)
        .unwrap();
    assert!(output.update_length && !output.fix_newlines);
    assert_eq!(output.enabled, [true, true]);
    assert_eq!(output.listeners[0].port, 8888);
}

#[test]
fn invalid_section_data_or_listener_changes_fail_atomically() {
    let mut state = State::default();
    let mut cfg = Config::default();
    let local = port();
    cfg.listeners[0].port = local;
    state.update(&mut cfg, A::Running(0, true)).unwrap();
    let initial = Section::Listeners.serialize(&cfg).unwrap();
    let mut invalid = Config::default();
    invalid.listeners.clear();
    assert!(
        state
            .replace_section(
                &mut cfg,
                Section::Listeners,
                Some(&Section::Listeners.serialize(&invalid).unwrap())
            )
            .is_err()
    );
    assert!(state.runtime.active().contains_key(&local));
    assert_eq!(Section::Listeners.serialize(&cfg).unwrap(), initial);
    let original = cfg.rules.clone();
    invalid.rules[0][2].condition = "[".into();
    invalid.rules[1][0].match_item = "unknown".into();
    for part in [Section::Request, Section::Response] {
        let bad = part.serialize(&invalid).unwrap();
        assert!(state.replace_section(&mut cfg, part, Some(&bad)).is_err());
        assert_eq!(cfg.rules, original);
    }
    state.update(&mut cfg, A::Running(0, false)).unwrap();
}
fn proxy_clicker(id: iced::window::Id) -> impl FnMut(&mut App, f32, f32) {
    let mut runner = proxy_click_runner(id);
    move |app: &mut App, x: f32, y: f32| runner(app, x, y, 1)
}

fn proxy_click_runner(id: iced::window::Id) -> impl FnMut(&mut App, f32, f32, usize) {
    use iced::{Point, Size, mouse};
    use iced_runtime::{
        UserInterface,
        core::{clipboard, renderer},
        user_interface::Cache,
    };
    let mut cache = Cache::new();
    let mut renderer = crate::tests::renderer(FACE, iced::Pixels(16.));
    move |app: &mut App, x: f32, y: f32, count: usize| {
        let cursor = mouse::Cursor::Available(Point::new(x, y));
        let mut tree = UserInterface::build(
            app.window_view(id),
            Size::new(1280., 800.),
            std::mem::take(&mut cache),
            &mut renderer,
        );
        let mut messages = vec![];
        let mut events = vec![iced::Event::Mouse(mouse::Event::CursorMoved {
            position: Point::new(x, y),
        })];
        for _ in 0..count {
            events.push(iced::Event::Mouse(mouse::Event::ButtonPressed(
                mouse::Button::Left,
            )));
            events.push(iced::Event::Mouse(mouse::Event::ButtonReleased(
                mouse::Button::Left,
            )));
        }
        let _ = tree.update(
            &events,
            cursor,
            &mut renderer,
            &mut clipboard::Null,
            &mut messages,
        );
        tree.draw(
            &mut renderer,
            &app.settings.store.current.theme(),
            &renderer::Style::default(),
            cursor,
        );
        cache = tree.into_cache();
        for m in messages {
            let _ = app.update(m);
        }
    }
}

#[test]
fn settings_clicks_toggle_running_and_reach_the_listener_and_certificate_dialogs() {
    use crate::tests::TestLayout;
    let mut app = App::default();
    let _ = app.update(Page::Proxy.open());
    let id = app.settings.id.unwrap();
    // Reserve the port while Iced builds the layout and other tests start listeners.
    let reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let local = reservation.local_addr().unwrap().port();
    app.settings.store.proxy.listeners[0].port = local;
    let mut click = proxy_clicker(id);
    let endpoint = app.settings.store.proxy.listeners[0].interface_label();
    let layout = TestLayout::window(&app, id);
    let running = layout.checkbox("Running", &endpoint);
    drop(reservation);
    click(&mut app, running.x, running.y);
    assert!(
        app.settings.proxy.runtime.active().contains_key(&local),
        "listener {endpoint} did not start: {} / {}",
        app.settings.proxy.listener_error,
        app.settings.notice,
    );
    let running = TestLayout::window(&app, id).checkbox("Running", &endpoint);
    click(&mut app, running.x, running.y);
    assert!(app.settings.proxy.runtime.active().is_empty());
    assert!(app.settings.proxy.dialog.is_none());
    let edit = layout.point("Edit", 0);
    click(&mut app, edit.x, edit.y);
    assert!(matches!(
        app.settings.proxy.dialog,
        Some(Dialog::Listener { index: Some(0), .. })
    ));
    click(&mut app, 51., 144.);
    assert!(app.settings.proxy.dialog.is_some());
    update(&mut app, A::Close);
    let cert = layout.point("Import / export CA certificate", 0);
    click(&mut app, cert.x, cert.y);
    assert!(matches!(
        app.settings.proxy.dialog,
        Some(Dialog::Certificates)
    ));
    click(&mut app, 51., 144.);
    assert!(app.settings.proxy.runtime.current_identity().is_some());
    update(&mut app, A::Close);
    let regenerate = layout.point("Regenerate CA certificate", 0);
    click(&mut app, regenerate.x, regenerate.y);
    assert!(matches!(
        app.settings.proxy.dialog,
        Some(Dialog::Regenerate)
    ));
    update(&mut app, A::Close);
    let gear = layout.point(if cfg!(windows) { "\u{e713}" } else { "⚙" }, 0);
    click(&mut app, gear.x, gear.y);
    assert!(matches!(
        app.settings.proxy.dialog,
        Some(Dialog::Menu(Section::Listeners))
    ));
    assert_eq!(app.settings.pointer, gear);
    let reset = TestLayout::window(&app, id).point("Restore defaults", 0);
    click(&mut app, reset.x, reset.y);
    assert!(matches!(
        app.settings.proxy.dialog,
        Some(Dialog::Reset(Section::Listeners))
    ));
    update(&mut app, A::Close);
    let mut dbl_click = proxy_click_runner(id);
    let listener = TestLayout::window(&app, id).point(&endpoint, 0);
    dbl_click(&mut app, listener.x, listener.y, 2);
    assert!(matches!(
        app.settings.proxy.dialog,
        Some(Dialog::Listener { index: Some(0), .. })
    ));
    update(&mut app, A::Close);
    let expand = layout.after("Match type", if cfg!(windows) { "\u{e76c}" } else { "›" });
    click(&mut app, expand.x, expand.y);
    assert!(app.settings.proxy.expanded[1]);
    let collapse = TestLayout::window(&app, id)
        .after("Match type", if cfg!(windows) { "\u{e76b}" } else { "‹" });
    click(&mut app, collapse.x, collapse.y);
    assert!(!app.settings.proxy.expanded[1]);
    let rule = TestLayout::window(&app, id).point("Contains parameters", 0);
    dbl_click(&mut app, rule.x, rule.y, 2);
    assert!(matches!(
        app.settings.proxy.dialog,
        Some(Dialog::Rule {
            side: 0,
            index: Some(1),
            ..
        })
    ));
    update(&mut app, A::Close);
    let add = layout.point("Add", 1);
    click(&mut app, add.x, add.y);
    assert!(matches!(
        app.settings.proxy.dialog,
        Some(Dialog::Rule {
            side: 0,
            index: None,
            ..
        })
    ));
    click(&mut app, 51., 144.);
}

#[test]
fn archived_intercept_merges_http_and_frames_by_capture_time() {
    use crate::traffic::{Event as Traffic, intercept::Action as Review};
    let mut app = App {
        project: kibo::Project::from_har(br#"{"log":{"entries":[
            {"startedDateTime":"2026-01-01T00:00:01Z","request":{"method":"GET","url":"https://a.invalid/"},"response":{"status":101},"_webSocketMessages":[
                {"type":"send","opcode":1,"time":1767225603,"data":"third"},
                {"type":"send","opcode":1,"time":1767225605,"data":"fifth"}]},
            {"startedDateTime":"2026-01-01T00:00:02Z","request":{"method":"GET","url":"https://b.invalid/"},"response":{"status":101},"_webSocketMessages":[
                {"type":"send","opcode":1,"time":1767225604,"data":"fourth"},
                {"type":"send","opcode":1,"data":"undated"},
                {"type":"send","opcode":1,"time":1767225600,"data":"last"}]}
        ]}}"#).unwrap(),
        ..App::default()
    };
    app.go(Tab::Proxy, 0);
    let cfg = &mut app.settings.store.proxy;
    cfg.enabled = [true, false];
    cfg.rules[0] = vec![ProxyRule::new(
        true,
        "or",
        "HTTP method",
        "matches",
        "^GET$",
    )];
    cfg.websocket_review.client_to_server = true;
    let review = |app: &mut App, action| {
        let _ = app.update(M::Traffic(Traffic::Intercept(action)));
    };
    review(&mut app, Review::Toggle);
    app.queue_local_history(0..2);
    assert_eq!(app.message_selection(), Some(0));
    review(&mut app, Review::Forward);
    assert_eq!(app.message_selection(), Some(1));
    review(&mut app, Review::ForwardAll);
    assert_eq!(
        app.project.drafts,
        ["third", "fourth", "fifth", "undated", "last"]
    );
}

#[test]
fn rust_v7_archive_queue_respects_direction_and_scope_without_changing_history() {
    use crate::traffic::{Event as Traffic, intercept::Action as Review};
    let mut app = App::default();
    app.go(Tab::Proxy, 0);
    let cfg = &mut app.settings.store.proxy;
    cfg.enabled = [false, false];
    cfg.websocket_review = local_listener::WebSocketReview {
        client_to_server: false,
        server_to_client: true,
        in_scope_only: true,
    };
    let _ = app.update(M::Traffic(Traffic::Intercept(Review::Toggle)));
    app.load_capture(std::path::Path::new(
        "src/iced_ui/projects/fixtures/rust-v7.otr1",
    ))
    .unwrap();
    assert!(!app.intercept_waiting());
    app.project
        .scope
        .add("https://archive.test/", false, false)
        .unwrap();
    app.queue_local_history(0..2);
    assert!(app.intercept_waiting());
    let _ = app.update(M::Traffic(Traffic::Intercept(Review::Forward)));
    assert!(!app.intercept_waiting());
    assert_eq!(app.project.entries[1].frames.len(), 2);
    assert_eq!(
        app.project
            .draft_info
            .last()
            .unwrap()
            .recorded_frame
            .unwrap()
            .direction,
        kibo::websocket::Direction::Incoming
    );
}

#[test]
fn rules_route_completed_entries_and_test_history_reports_the_same_matches() {
    use crate::traffic::{Event as Traffic, intercept::Action as Review};
    let mut app = App {
        project: kibo::Project::from_har(br#"{"log":{"entries":[
            {"request":{"method":"GET","url":"https://docs.invalid/style.css"},"response":{"status":200}},
            {"request":{"method":"POST","url":"https://docs.invalid/cart"},"response":{"status":201}},
            {"request":{"method":"GET","url":"https://docs.invalid/check"},"response":{"status":404}},
            {"request":{"method":"POST","url":"https://other.invalid/page"},"response":{"status":200}}
        ]}}"#).unwrap(),
        ..App::default()
    };
    let review = |app: &mut App, action| {
        let _ = app.update(M::Traffic(Traffic::Intercept(action)));
    };
    app.go(Tab::Proxy, 0);
    review(&mut app, Review::Toggle);
    app.queue_local_history(0..1);
    assert!(!app.intercept_waiting());
    app.project
        .scope
        .add("https://docs.invalid/", false, false)
        .unwrap();
    let cfg = &mut app.settings.store.proxy;
    cfg.enabled = [true, true];
    cfg.rules = [
        vec![
            ProxyRule::new(true, "or", "HTTP method", "matches", "^post$"),
            ProxyRule::new(true, "and", "URL", "is in target scope", ""),
        ],
        vec![
            ProxyRule::new(true, "or", "request", "was intercepted", ""),
            ProxyRule::new(true, "or", "response code", "matches", "^404$"),
        ],
    ];
    for (side, count) in [(0, "1 of 4"), (1, "2 of 4")] {
        update(&mut app, A::Test(side));
        assert!(
            app.settings.notice.contains(count),
            "{}",
            app.settings.notice
        );
    }
    app.queue_local_history(1..4);
    assert_eq!(app.message_selection(), Some(1));
    assert!(!app.intercept_response());
    review(&mut app, Review::Forward);
    assert_eq!(app.message_selection(), Some(1));
    assert!(app.intercept_response());
    review(&mut app, Review::Forward);
    assert_eq!(app.message_selection(), Some(2));
    assert!(app.intercept_response());
    review(&mut app, Review::Forward);
    assert!(!app.intercept_waiting());
    assert_eq!(app.project.entries.len(), 4);
    assert!(!app.dirty);
}

#[test]
fn proxy_intercept_saved_copy_applies_http_edit_preferences_without_mutating_history() {
    use crate::traffic::{Event as Traffic, intercept::Action as Review};
    use iced::widget::text_editor::{Action as EditAction, Edit};

    let make_copy = |normalize: bool, forward: bool| {
        let mut app = App {
            project: kibo::Project::from_har(br#"{"log":{"entries":[{"request":{"method":"GET","url":"https://docs.invalid/demo"},"response":{"status":200}}]}}"#).unwrap(),
            ..App::default()
        };
        app.go(Tab::Proxy, 0);
        update(&mut app, A::FixNewlines(normalize));
        update(&mut app, A::UpdateLength(normalize));
        update(&mut app, A::UpdateResponseLength(normalize));
        let review = |app: &mut App, action| {
            let _ = app.update(M::Traffic(Traffic::Intercept(action)));
        };
        let original = app.project.entries[0].clone();
        review(&mut app, Review::LoadHistory);
        let request =
            "POST /demo HTTP/1.1\r\nHost: docs.invalid\r\nContent-Length: 99\r\n\r\ncafé\r\n\r\n";
        let response = "HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\ncafé\r\n";
        for (is_response, text) in [(false, request), (true, response)] {
            if is_response {
                review(&mut app, Review::ShowResponse);
            }
            review(&mut app, Review::Edit);
            review(
                &mut app,
                Review::Input(0, is_response, EditAction::SelectAll),
            );
            review(
                &mut app,
                Review::Input(
                    0,
                    is_response,
                    EditAction::Edit(Edit::Paste(text.to_owned().into())),
                ),
            );
            assert_eq!(app.traffic.intercept.draft(0, is_response), Some(text));
        }
        review(
            &mut app,
            if forward {
                Review::Forward
            } else {
                Review::SaveCopy
            },
        );

        assert_eq!(app.project.entries[0].request, original.request);
        assert_eq!(app.project.entries[0].response, original.response);
        assert_eq!(app.project.entries.len(), 2);
        assert!(app.settings.held_http().is_empty());
        let copy = &app.project.entries[1];
        if normalize {
            assert_eq!(
                copy.request,
                "POST /demo HTTP/1.1\r\nHost: docs.invalid\r\nContent-Length: 5\r\n\r\ncafé"
            );
            assert_eq!(
                copy.response,
                "HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\ncafé\r\n"
            );
        } else {
            assert_eq!(copy.request, request);
            assert_eq!(copy.response, response);
        }
    };
    make_copy(true, false);
    make_copy(true, true);
    make_copy(false, false);
}

#[test]
fn proxy_intercept_saved_copy_leaves_noneditable_body_framing_untouched() {
    let mut app = App::default();
    update(&mut app, A::FixNewlines(true));
    for (raw, method) in [
        (
            "POST /demo HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n",
            None,
        ),
        (
            "HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\n",
            Some("HEAD"),
        ),
        (
            "HTTP/1.1 304 Not Modified\r\nContent-Length: 14\r\n\r\n",
            Some("GET"),
        ),
        (
            "POST /demo HTTP/1.1\r\nHost: docs.invalid\r\nContent-Length: 14",
            None,
        ),
    ] {
        assert_eq!(
            app.settings
                .copy_options()
                .format_message(raw.to_owned(), method),
            raw
        );
    }
    update(&mut app, A::UpdateLength(false));
    let encoded = "POST /demo HTTP/1.1\r\nContent-Encoding: gzip\r\n\r\nsaved bytes\r\n";
    assert_eq!(
        app.settings
            .copy_options()
            .format_message(encoded.to_owned(), None),
        encoded
    );
}

#[test]
fn rules_apply_to_local_copies_and_can_be_reordered() {
    let project = kibo::Project::from_har(
        br#"{"log":{"entries":[
        {"request":{"method":"GET","url":"https://docs.invalid/page"},"response":{"status":200}},
        {"request":{"method":"POST","url":"https://docs.invalid/page"},"response":{"status":201}}
    ]}}"#,
    )
    .unwrap();
    let mut app = App {
        project,
        ..App::default()
    };
    let original = app.project.entries[1].request.clone();
    for a in [
        A::Rule(0, true),
        A::Item("HTTP method".into()),
        A::Relationship("matches".into()),
        A::Condition("[".into()),
        A::Save,
    ] {
        update(&mut app, a)
    }
    assert!(!app.settings.proxy.error.is_empty());
    for a in [
        A::Condition("^POST$".into()),
        A::Save,
        A::Move(0, true),
        A::ToggleRule(0, 0, false),
        A::Test(0),
    ] {
        update(&mut app, a)
    }
    assert_eq!(app.settings.store.proxy.rules[0][3].condition, "^POST$");
    assert!(
        app.settings.notice.contains("1 of 2"),
        "{}",
        app.settings.notice
    );
    assert_eq!(original, app.project.entries[1].request);
    assert!(!app.dirty);
}
#[test]
fn retry_failed_and_stop_all_follow_real_sockets_and_profile() {
    use local_listener::ListenerEvent;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("listeners.json");
    let mut app = App::default();
    app.settings.file = Some(path.clone());
    let held = TcpListener::bind((IPV4, 0)).unwrap();
    let busy = held.local_addr().unwrap().port();
    let ready = port();
    app.settings.store.proxy.listeners = vec![initial(ready), initial(busy)];
    update(&mut app, A::EnableListeners);
    assert!(app.settings.proxy.runtime.failure(busy).is_some());
    assert!(app.events.newest().next().unwrap().1.is_error());
    let unused = port();
    app.settings.store.proxy.listeners.push(initial(unused));
    update(&mut app, A::Select(0));
    let _ = app.settings.proxy_page(false);
    let _ = app.listener_panel();
    assert!(app.settings.proxy.runtime.failure(busy).is_some());
    let count = app.events.newest().len();
    drop(held);
    update(&mut app, A::RetryFailed);
    assert_eq!(app.events.newest().len(), count + 1);
    assert!(app.settings.proxy.runtime.failure(busy).is_none());
    assert!(app.settings.listener_url(unused).is_none());
    assert!(TcpStream::connect((IPV4, ready)).is_ok());
    assert!(TcpStream::connect((IPV4, busy)).is_ok());
    assert!(Store::load(&path).unwrap().proxy.listeners[1].running);
    update(&mut app, A::StopAll);
    assert!(app.settings.running_ports().next().is_none());
    assert!(
        app.events
            .newest()
            .take(2)
            .all(|(_, ev)| matches!(ev, Activity::Listener(ListenerEvent::Stopped(_))))
    );
    assert!(
        Store::load(&path)
            .unwrap()
            .proxy
            .listeners
            .iter()
            .all(|l| !l.running)
    );
    let _released = [ready, busy].map(|port| TcpListener::bind((IPV4, port)).unwrap());
}

#[test]
fn editing_a_failed_listener_retries_the_new_port_unless_disabled() {
    let mut app = App::default();
    let dir = tempfile::tempdir().unwrap();
    app.settings.file = Some(dir.path().join("listeners.json"));
    let held = TcpListener::bind((IPV4, 0)).unwrap();
    let busy = held.local_addr().unwrap().port();
    app.settings.store.proxy.listeners = vec![initial(busy)];
    update(&mut app, A::Running(0, true));
    let replacement = port();
    for a in [
        A::Listener(false),
        A::Port(replacement.to_string()),
        A::Save,
    ] {
        update(&mut app, a);
    }
    assert!(app.settings.proxy.runtime.failure(busy).is_none());
    assert!(TcpStream::connect((IPV4, replacement)).is_ok());
    update(&mut app, A::Running(0, false));
    app.settings.store.proxy.listeners[0].port = busy;
    for a in [
        A::Running(0, true),
        A::Listener(false),
        A::Port(replacement.to_string()),
        A::Start(false),
        A::Save,
    ] {
        update(&mut app, a);
    }
    assert!(app.settings.running_ports().next().is_none());
    assert!(app.settings.proxy.runtime.failure(busy).is_none());
}

fn wait_for_intercept(app: &mut App, count: usize) {
    use std::time::{Duration, Instant};
    let until = Instant::now() + Duration::from_secs(2);
    while app.settings.held_http().len() != count {
        assert!(Instant::now() < until, "Expected {count} held operations");
        std::thread::sleep(Duration::from_millis(5));
    }
    let _ = app.update(M::ListenerTick);
}

#[test]
fn held_messages_do_not_offer_metadata_to_extensions() {
    use crate::{
        tests::TestLayout,
        traffic::{Event as Traffic, intercept::Action as I},
    };
    use std::{
        io::{BufRead, BufReader, Read, Write},
        time::{Duration, Instant},
    };

    let origin = TcpListener::bind((IPV4, 0)).unwrap();
    let dest = origin.local_addr().unwrap().port();
    let local = port();
    let mut app = App::default();
    app.settings.store.proxy.listeners = vec![initial(local)];
    app.go(Tab::Proxy, 0);
    update(&mut app, A::Running(0, true));
    let _ = app.update(M::Traffic(Traffic::Intercept(I::Toggle)));
    let client = std::thread::spawn(move || {
        let mut socket = TcpStream::connect((IPV4, local)).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        write!(
            socket,
            "GET http://127.0.0.1:{dest}/?token=private HTTP/1.1\r\nHost: 127.0.0.1:{dest}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut reply = String::new();
        socket.read_to_string(&mut reply).unwrap();
        reply
    });

    let check_menu = |app: &mut App, id| {
        let _ = app.update(M::Traffic(Traffic::Intercept(I::LiveContext(id))));
        let layout = TestLayout::window(app, app.main_window);
        assert!(layout.has_text("Save item"));
        assert!(!layout.has_text("Open metadata in Extensions"));
        assert!(
            app.settings
                .held_http()
                .iter()
                .any(|item| item.id == id && item.is_pending())
        );
        app.go(Tab::Proxy, 0);
    };

    wait_for_intercept(&mut app, 1);
    let request = app.settings.held_http()[0].id;
    check_menu(&mut app, request);
    let server = std::thread::spawn(move || {
        let (mut socket, _) = origin.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut reader = BufReader::new(&socket);
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            assert_ne!(reader.read_line(&mut head).unwrap(), 0);
        }
        socket
            .write_all(
                b"HTTP/1.1 201 Created\r\nContent-Length: 7\r\nConnection: close\r\n\r\nprivate",
            )
            .unwrap();
    });
    let _ = app.update(app.traffic.intercept.command(I::ShowResponse));
    let deadline = Instant::now() + Duration::from_secs(3);
    let reply = loop {
        if let Some(item) = app
            .settings
            .held_http()
            .into_iter()
            .find(|item| item.response)
        {
            let _ = app.update(M::ListenerTick);
            break item.id;
        }
        assert!(Instant::now() < deadline, "response was not held");
        std::thread::sleep(Duration::from_millis(5));
    };
    check_menu(&mut app, reply);
    let _ = app.update(app.traffic.intercept.command(I::Forward));
    assert!(client.join().unwrap().ends_with("private"));
    server.join().unwrap();
    update(&mut app, A::Running(0, false));
}

#[test]
fn live_intercept_exclusions_apply_to_new_requests_and_survive_reload() {
    use crate::traffic::{
        Event as Traffic,
        intercept::{Action as I, Menu},
    };
    use intercept_exclusion::Kind;
    use std::io::{Read, Write};
    let dir = tempfile::tempdir().unwrap();
    let profile = dir.path().join("profile.json");
    let mut app = App::default();
    app.settings.file = Some(profile.clone());
    let port = port();
    app.settings.store.proxy.listeners = vec![initial(port)];
    app.go(Tab::Proxy, 0);
    update(&mut app, A::Running(0, true));
    let _ = app.update(app.named_shortcut("Toggle interception on/off"));
    let fetch = |path: &'static str| {
        std::thread::spawn(move || {
            let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                .unwrap();
            write!(
                stream,
                "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
            let mut response = String::new();
            stream.read_to_string(&mut response).unwrap();
            response
        })
    };
    let start = app.settings.store.proxy.rules[0].len();
    let exclude = |id, kind| M::Traffic(Traffic::Intercept(I::LiveExclude(id, kind)));
    let first = fetch("/logs/one.DAT?value=omitted");
    wait_for_intercept(&mut app, 1);
    let id = app.traffic.intercept.live().unwrap().id;
    let _ = app.update(M::Toggle(crate::Popup::Intercept(Menu::Exclude(id))));
    let _ = app.intercept_dialog(Menu::Exclude(id));
    let _ = app.update(exclude(id, Kind::Extension));
    assert!(first.join().unwrap().starts_with("HTTP/1.1 404"));
    assert!(app.popup.is_none());
    assert!(matches!(
        app.events.newest().next(),
        Some((_, Activity::InterceptExclusion(Kind::Extension)))
    ));
    assert!(
        fetch("/other/two.dat")
            .join()
            .unwrap()
            .starts_with("HTTP/1.1 404")
    );
    let second = fetch("/");
    wait_for_intercept(&mut app, 1);
    let _ = app.update(exclude(id, Kind::Host));
    assert_eq!(app.settings.store.proxy.rules[0].len(), start + 1);
    let current = app.traffic.intercept.live().unwrap().id;
    let _ = app.update(exclude(current, Kind::Extension));
    assert_eq!(app.settings.held_http().len(), 1);
    let _ = app.update(exclude(current, Kind::Host));
    assert!(second.join().unwrap().starts_with("HTTP/1.1 200"));
    let saved = Store::load(&profile).unwrap();
    let rules = &saved.proxy.rules[0];
    assert_eq!(rules.len(), start + 2);
    assert_eq!(rules[start].condition, "^dat$");
    assert_eq!(rules[start + 1].match_item, "domain name");
    assert!(
        !std::fs::read_to_string(profile)
            .unwrap()
            .contains("omitted")
    );
    update(&mut app, A::Running(0, false));
}

#[test]
fn live_intercept_event_stream_opens_once_from_the_toolbar() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::time::Duration;
    let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut app = App::default();
    let port = port();
    let cfg = &mut app.settings.store.proxy.listeners[0];
    cfg.port = port;
    cfg.redirect_host = "127.0.0.1".into();
    cfg.redirect_port = origin.local_addr().unwrap().port();
    app.go(Tab::Proxy, 0);
    update(&mut app, A::Running(0, true));
    let _ = app.update(app.named_shortcut("Toggle interception on/off"));
    let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    client
        .write_all(b"GET /events HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    wait_for_intercept(&mut app, 1);
    let _ =
        app.update(app.named_shortcut("Forward intercepted request and intercept the response"));
    let (mut service, _) = origin.accept().unwrap();
    service
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut input = BufReader::new(&service);
    let mut header = String::new();
    while !header.ends_with("\r\n\r\n") {
        assert_ne!(input.read_line(&mut header).unwrap(), 0);
    }
    service.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n").unwrap();
    wait_for_intercept(&mut app, 1);
    let held = app.traffic.intercept.live().unwrap();
    assert!(held.is_event_stream() && held.response);
    assert!(app.project.entries.is_empty());
    let mut click = proxy_clicker(app.main_window);
    click(&mut app, 255., 143.);
    assert!(!app.intercept_waiting());
    service
        .write_all(b"b\r\ndata: one\n\n\r\n0\r\n\r\n")
        .unwrap();
    let mut reply = String::new();
    client.read_to_string(&mut reply).unwrap();
    assert!(reply.contains("data: one"));
    let _ = app.update(M::ListenerTick);
    assert_eq!(app.project.entries.len(), 1);
    assert!(!app.project.entries[0].response.contains("data: one"));
    update(&mut app, A::Running(0, false));
}

#[test]
fn live_websocket_intercept_preferences_apply_to_an_existing_connection() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::time::Duration;

    let origin = TcpListener::bind((IPV4, 0)).unwrap();
    let mut app = App::default();
    let dir = tempfile::tempdir().unwrap();
    let profile = dir.path().join("profile.json");
    app.settings.file = Some(profile.clone());
    let port = port();
    let listener = &mut app.settings.store.proxy.listeners[0];
    listener.port = port;
    listener.redirect_host = "127.0.0.1".into();
    listener.redirect_port = origin.local_addr().unwrap().port();
    app.go(Tab::Proxy, 0);
    update(&mut app, A::Running(0, true));
    update(&mut app, A::Enable(0, false));
    let _ = app.update(app.named_shortcut("Toggle interception on/off"));

    let read_head = |io: &mut BufReader<TcpStream>| {
        io.get_mut()
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut data = String::new();
        while !data.ends_with("\r\n\r\n") {
            assert_ne!(io.read_line(&mut data).unwrap(), 0);
        }
        data
    };
    let mut client = BufReader::new(TcpStream::connect((IPV4, port)).unwrap());
    client.get_mut().write_all(b"GET /feed HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n").unwrap();
    origin.set_nonblocking(true).unwrap();
    let until = std::time::Instant::now() + Duration::from_secs(2);
    let mut service = loop {
        match origin.accept() {
            Ok((socket, _)) => break BufReader::new(socket),
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    && std::time::Instant::now() < until =>
            {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("loopback service did not get the handshake: {e}"),
        }
    };
    service.get_mut().set_nonblocking(false).unwrap();
    read_head(&mut service);
    service.get_mut().write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n").unwrap();
    assert!(read_head(&mut client).starts_with("HTTP/1.1 101"));

    update(
        &mut app,
        A::WebSocketReview(local_listener::WebSocketReview {
            server_to_client: true,
            in_scope_only: true,
            ..Default::default()
        }),
    );
    const FRAME: &[u8] = b"\x81\x02ok";
    let mut received = [0; FRAME.len()];
    service.get_mut().write_all(FRAME).unwrap();
    client.read_exact(&mut received).unwrap(); // Not in scope yet.
    assert_eq!(&received, FRAME);

    let url = format!("http://127.0.0.1:{port}/feed");
    app.project
        .scope
        .put(
            None,
            kibo::core::scope::Rule::from_prefix(&url, false, false).unwrap(),
        )
        .unwrap();
    app.settings.update_listener_scope(&app.project.scope);
    const OUTGOING: &[u8] = b"\x81\x82\x01\x02\x03\x04ik";
    client.get_mut().write_all(OUTGOING).unwrap();
    let mut sent = [0; OUTGOING.len()];
    service.read_exact(&mut sent).unwrap(); // This direction is disabled, despite matching scope.
    assert_eq!(&sent, OUTGOING);

    service.get_mut().write_all(FRAME).unwrap();
    wait_for_intercept(&mut app, 1);
    let held = app.traffic.intercept.live().unwrap();
    assert_eq!(
        held.websocket_frame(),
        Some(local_listener::WebSocketFrameKind::Text)
    );
    let held_id = held.id;
    let shortcut = app.repeater_shortcut();
    let _ = app.update(shortcut);
    assert_eq!(app.tab, Tab::Repeater);
    assert_eq!(app.project.drafts[app.draft], "ok");
    let info = &app.project.draft_info[app.draft];
    assert!(info.websocket && info.socket_connection_id.is_none());
    let frame = info.recorded_frame.unwrap();
    assert_eq!(frame.direction, kibo::websocket::Direction::Incoming);
    assert_eq!(frame.opcode, 1);
    assert_eq!(app.traffic.intercept.live().unwrap().id, held_id);
    app.go(Tab::Proxy, 0);
    assert!(matches!(
        app.named_shortcut("Copy URL"),
        M::Copy(url) if url == format!("ws://127.0.0.1:{port}/feed")
    ));
    let _ = app.update(app.named_shortcut("Drop intercepted message"));
    assert!(!app.intercept_waiting());

    const NEXT: &[u8] = b"\x81\x02go";
    service.get_mut().write_all(NEXT).unwrap();
    wait_for_intercept(&mut app, 1);
    let _ = app.update(app.named_shortcut("Toggle interception on/off"));
    client.read_exact(&mut received).unwrap();
    assert_eq!(&received, NEXT);
    assert!(app.settings.held_http().is_empty());
    let saved = Store::load(&profile).unwrap();
    assert_eq!(
        saved.proxy.websocket_review,
        app.settings.store.proxy.websocket_review
    );
    assert!(saved.proxy.websocket_review.in_scope_only);
    assert!(!saved.proxy.websocket_review.client_to_server);
}

#[test]
fn live_intercept_drops_a_local_websocket_opening_from_the_toolbar() {
    use std::io::{Read, Write};
    use std::time::Duration;
    let service = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    service.set_nonblocking(true).unwrap();
    let mut app = App::default();
    let port = port();
    let cfg = &mut app.settings.store.proxy.listeners[0];
    cfg.port = port;
    cfg.redirect_host = "127.0.0.1".into();
    cfg.redirect_port = service.local_addr().unwrap().port();
    app.go(Tab::Proxy, 0);
    update(&mut app, A::Running(0, true));
    let _ = app.update(app.named_shortcut("Toggle interception on/off"));
    let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    client.write_all(b"GET /chat HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n").unwrap();
    wait_for_intercept(&mut app, 1);
    assert!(app.traffic.intercept.live().unwrap().is_websocket_upgrade());
    let mut click = proxy_clicker(app.main_window);
    click(&mut app, 448., 143.);
    let mut response = String::new();
    client.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 403"));
    assert_eq!(
        service.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    let _ = app.update(M::ListenerTick);
    assert!(!app.intercept_waiting());
    assert_eq!(app.project.entries[0].status, 403);
    update(&mut app, A::Running(0, false));
}

#[test]
fn live_intercept_toolbar_controls_listener_before_history_and_preserves_offline_edits() {
    use crate::traffic::{Event as Traffic, intercept::Action as I};
    use std::{
        io::{Read, Write},
        time::Duration,
    };
    let mut app = App::default();
    if app.project.drafts.is_empty() {
        app.create_draft(String::new(), None);
    }
    assert_eq!(app.project.drafts, [String::new()]);
    let port = port();
    app.settings.store.proxy.listeners[0].port = port;
    app.go(Tab::Proxy, 0);
    update(&mut app, A::Running(0, true));
    let mut click = proxy_clicker(app.main_window);
    let action = |app: &mut App, a| {
        let _ = app.update(M::Traffic(Traffic::Intercept(a)));
    };
    let request = || {
        std::thread::spawn(move || {
            let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(4)))
                .unwrap();
            write!(
                stream,
                "GET /?value=omitted HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
            let mut response = String::new();
            stream.read_to_string(&mut response).unwrap();
            response
        })
    };
    action(&mut app, I::Toggle);
    let first = request();
    wait_for_intercept(&mut app, 1);
    assert!(app.project.entries.is_empty());
    assert!(app.intercept_waiting());
    assert!(!app.intercept_response());
    let request_id = app.traffic.intercept.live().unwrap().id;
    use crate::message_view::Action as Pane;
    use crate::shortcuts::tests::press;
    let ctrl = |app: &App, key| app.shortcut(press(key, iced::keyboard::Modifiers::empty()));
    assert!(
        matches!(ctrl(&app, "s"), M::Traffic(Traffic::Intercept(I::LivePane(id, Pane::FocusSearch))) if id == request_id)
    );
    assert!(matches!(app.named_shortcut("Copy URL"), M::Copy(url) if !url.contains("omitted")));
    action(&mut app, I::LivePane(request_id, Pane::Select(0..3)));
    assert!(matches!(ctrl(&app, "c"), M::Copy(text) if text == "GET"));
    assert_eq!(
        app.traffic.intercept.live_selection(),
        Some((request_id, "GET"))
    );
    let _ = app.update(ctrl(&app, "a"));
    assert!(
        matches!(ctrl(&app, "c"), M::Copy(text) if text.starts_with("GET ") && text.contains("Host:") && !text.contains("omitted"))
    );
    let stale_forward = ctrl(&app, "f");
    let _ = app.update(app.named_shortcut("Add notes"));
    use iced::widget::text_editor::{Action as NoteAction, Edit};
    use kibo::core::Highlight;
    let note = NoteAction::Edit(Edit::Paste("verify release".to_owned().into()));
    action(&mut app, I::LiveNote(request_id, note));
    action(&mut app, I::LiveColor(request_id, Some(Highlight::Cyan)));
    assert_eq!(
        app.traffic.intercept.live().unwrap().note(),
        "verify release"
    );
    let _ = app.update(ctrl(&app, "r"));
    assert_eq!(app.tab, Tab::Repeater);
    assert_eq!(app.project.drafts.len(), 1);
    let origin = format!("http://127.0.0.1:{port}");
    assert_eq!(
        app.project.draft_info[0].target_origin.as_deref(),
        Some(origin.as_str())
    );
    assert!(app.project.draft_info[0].source.is_none());
    assert!(!app.project.drafts[app.draft].contains("omitted"));
    app.go(Tab::Proxy, 0);
    let _ = app.sync_panes();
    let _ =
        app.update(app.named_shortcut("Forward intercepted request and intercept the response"));
    wait_for_intercept(&mut app, 1);
    assert!(app.intercept_response());
    assert!(app.project.entries.is_empty());
    assert!(app.traffic.intercept.live().unwrap().request_was_held());
    let _ = app.update(ctrl(&app, "r"));
    assert_eq!(app.project.drafts.len(), 2);
    assert_eq!(app.project.drafts[1], app.project.drafts[0]);
    assert!(app.project.drafts[1].starts_with("GET "));
    assert_eq!(
        app.project.draft_info[1].target_origin.as_deref(),
        Some(origin.as_str())
    );
    app.go(Tab::Proxy, 0);
    let _ = app.sync_panes();
    assert_eq!(
        app.traffic.intercept.live().unwrap().note(),
        "verify release"
    );
    // An event from the old request view must not clear the response's mark.
    action(&mut app, I::LiveColor(request_id, None));
    let _ = app.update(stale_forward);
    action(&mut app, I::LivePane(request_id, Pane::SelectAll));
    assert!(app.intercept_response());
    assert!(app.traffic.intercept.live_selection().is_none());
    click(&mut app, 255., 143.);
    assert!(first.join().unwrap().starts_with("HTTP/1.1 200"));
    let _ = app.update(M::ListenerTick);
    assert_eq!(app.project.entries.len(), 1);
    assert!(!app.intercept_waiting());
    let saved = &app.project.entries[0];
    assert_eq!(saved.annotation.as_ref().unwrap().notes, "verify release");
    assert_eq!(saved.highlight, Some(Highlight::Cyan));
    let _ = app.update(M::Traffic(Traffic::Notes(false)));
    let second = request();
    wait_for_intercept(&mut app, 1);
    let _ = app.update(M::Traffic(Traffic::DockLeft(true)));
    let _ = app.update(M::Traffic(Traffic::ExpandAll(true)));
    let _ = app.update(M::Traffic(Traffic::Inspector));
    assert!(app.inspector_closed());
    let _ = app.update(M::Traffic(Traffic::Inspector));
    assert!(!app.inspector_closed());
    click(&mut app, 448., 143.);
    assert!(second.join().unwrap().starts_with("HTTP/1.1 403"));
    let _ = app.update(M::ListenerTick);
    assert_eq!(app.project.entries.len(), 2);
    assert!(!app.intercept_waiting());
    action(&mut app, I::LoadHistory);
    action(&mut app, I::Edit);
    let id = app.message_selection().unwrap();
    let third = request();
    wait_for_intercept(&mut app, 1);
    let batch = app.named_shortcut("Forward all intercepted messages");
    let fourth = request();
    wait_for_intercept(&mut app, 2);
    assert!(app.message_selection().is_none());
    let _ = app.update(batch);
    assert_eq!(app.settings.held_http().len(), 1);
    let _ = app.update(ctrl(&app, "f"));
    for job in [third, fourth] {
        assert!(job.join().unwrap().starts_with("HTTP/1.1 200"));
    }
    let _ = app.update(M::ListenerTick);
    assert_eq!(app.message_selection(), Some(id));
    assert!(app.traffic.intercept.editor(id, false).is_some());
    action(&mut app, I::Toggle);
    assert!(!app.intercept_waiting());
    update(&mut app, A::Running(0, false));
}

#[test]
fn iced_live_intercept_edit_and_proxy_settings_sync_to_runtime() {
    use crate::settings::{TlsPassThroughAction, UpstreamProxyAction};
    use crate::traffic::{Event as Traffic, intercept::Action as I};
    use iced::widget::text_editor;
    use kibo::{
        core::upstream_proxy::ProxyType,
        proxy::{local_listener::ResponseModifiers, match_replace_rule::MatchReplaceRule},
    };
    use std::io::{BufRead, BufReader, Read, Write};

    let origin = TcpListener::bind((IPV4, 0)).unwrap();
    let dest = origin.local_addr().unwrap().port();
    let local = port();
    let mut app = App::default();
    app.settings.store.proxy.listeners[0].port = local;

    // 1) Listener dialog accepts non-loopback Bind::All, SpecificHostname, and custom redirect host
    for a in [
        A::Listener(false),
        A::BindMode(Bind::All),
        A::Tab(2),
        A::Certificate(Cert::SpecificHostname),
        A::Hostname("api.thirdparty.test".into()),
        A::Start(false),
        A::Save,
    ] {
        update(&mut app, a);
    }
    assert_eq!(app.settings.store.proxy.listeners[0].bind, Bind::All);
    assert_eq!(
        app.settings.store.proxy.listeners[0].cert_hostname,
        "api.thirdparty.test"
    );

    // Switch back to loopback so we can connect reliably and start listener
    for a in [
        A::Listener(false),
        A::BindMode(Bind::Loopback),
        A::Certificate(Cert::PerHost),
        A::Start(true),
        A::Save,
    ] {
        update(&mut app, a);
    }
    assert!(app.settings.proxy.runtime.active().contains_key(&local));

    // 2) Response modifiers, TLS pass-through, and Upstream proxy UI events update project & sync
    let _ = app.update(M::Settings(Event::ResponseMod(ResponseModifiers {
        remove_secure_flag: true,
        ..Default::default()
    })));
    assert!(app.project.response_modifiers.remove_secure_flag);
    assert!(app.dirty);

    let _ = app.update(M::Settings(Event::TlsPassThrough(
        TlsPassThroughAction::Input("*.pinned.test".into()),
    )));
    let _ = app.update(M::Settings(Event::TlsPassThrough(
        TlsPassThroughAction::Add,
    )));
    assert_eq!(app.project.tls_passthrough, vec!["*.pinned.test"]);
    let _ = app.update(M::Settings(Event::TlsPassThrough(
        TlsPassThroughAction::AutoAdd(true),
    )));
    assert!(app.project.tls_passthrough_auto_add);

    let _ = app.update(M::Settings(Event::UpstreamProxy(
        UpstreamProxyAction::Kind(ProxyType::Socks),
    )));
    let _ = app.update(M::Settings(Event::UpstreamProxy(
        UpstreamProxyAction::Pattern("*.corp.local".into()),
    )));
    let _ = app.update(M::Settings(Event::UpstreamProxy(
        UpstreamProxyAction::Host("127.0.0.1".into()),
    )));
    let _ = app.update(M::Settings(Event::UpstreamProxy(
        UpstreamProxyAction::Port("1080".into()),
    )));
    let _ = app.update(M::Settings(Event::UpstreamProxy(UpstreamProxyAction::Add)));
    assert_eq!(app.project.upstream_proxies.len(), 1);
    assert_eq!(app.project.upstream_proxies[0].kind, ProxyType::Socks);
    // Remove upstream proxy so direct connect to mock origin works
    let _ = app.update(M::Settings(Event::UpstreamProxy(
        UpstreamProxyAction::Remove(0),
    )));
    assert!(app.project.upstream_proxies.is_empty());

    // 3) Import CA PKCS#12 via Certificates dialog actions
    let imported_ca = local_listener::Identity::generate().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let p12_path = dir.path().join("ca.p12");
    std::fs::write(&p12_path, imported_ca.export_pkcs12("pw123").unwrap()).unwrap();
    update(&mut app, A::Certificates);
    app.settings.proxy.ca_import_path = Some(p12_path);
    update(
        &mut app,
        A::CaPassword(Password(Zeroizing::new("pw123".into()))),
    );
    update(&mut app, A::ImportCaPkcs12);
    assert_eq!(
        app.settings
            .proxy
            .runtime
            .current_identity()
            .unwrap()
            .fingerprint(),
        imported_ca.fingerprint()
    );
    update(&mut app, A::Close);

    // 4) Enable live Match & Replace rule via settings and edit a live intercepted request in Iced UI
    app.project.match_rules.http.push(MatchReplaceRule {
        enabled: true,
        rule_type: kibo::proxy::match_replace_rule::RESP_BODY.into(),
        name: String::new(),
        match_expr: "BEFORE".into(),
        replace: "AFTER".into(),
        comment: String::new(),
        literal: true,
    });
    app.settings.sync_proxy_runtime(&app.project);

    app.go(Tab::Proxy, 0);
    let _ = app.update(M::Traffic(Traffic::Intercept(I::Toggle)));

    let worker = std::thread::spawn(move || {
        let (mut sock, _) = origin.accept().unwrap();
        sock.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let mut reader = BufReader::new(&sock);
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            assert_ne!(reader.read_line(&mut head).unwrap(), 0);
        }
        let len: usize = head
            .to_ascii_lowercase()
            .lines()
            .find_map(|l| l.strip_prefix("content-length:"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let mut body = vec![0u8; len];
        reader.read_exact(&mut body).unwrap();
        sock.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 6\r\nConnection: close\r\n\r\nBEFORE",
        )
        .unwrap();
        (head, String::from_utf8(body).unwrap())
    });

    let client_job = std::thread::spawn(move || {
        let mut client = TcpStream::connect((IPV4, local)).unwrap();
        client
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        write!(
            client,
            "POST http://127.0.0.1:{dest}/edit HTTP/1.1\r\nHost: 127.0.0.1:{dest}\r\nContent-Length: 4\r\nConnection: close\r\n\r\norig"
        )
        .unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).unwrap();
        resp
    });

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while app.traffic.intercept.live().is_none() {
        assert!(std::time::Instant::now() < deadline);
        let _ = app.update(M::ListenerTick);
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let held_id = app.traffic.intercept.live().unwrap().id;
    let _ = app.update(M::Traffic(Traffic::Intercept(I::LiveEdit(held_id))));
    assert!(app.traffic.intercept.live_editor(held_id).is_some());
    let _ = app.update(M::Traffic(Traffic::Intercept(I::LiveInput(
        held_id,
        text_editor::Action::SelectAll,
    ))));
    let edited = format!(
        "POST /edit HTTP/1.1\r\nHost: 127.0.0.1:{dest}\r\nX-Live-Edit: yes\r\nContent-Length: 4\r\nConnection: close\r\n\r\ntampered"
    );
    let _ = app.update(M::Traffic(Traffic::Intercept(I::LiveInput(
        held_id,
        text_editor::Action::Edit(text_editor::Edit::Paste(std::sync::Arc::new(edited))),
    ))));
    let _ = app.update(M::Traffic(Traffic::Intercept(I::LiveDecide(
        held_id,
        local_listener::Decision::Forward,
    ))));

    let (up_head, up_body) = worker.join().unwrap();
    assert!(
        up_head.to_ascii_lowercase().contains("x-live-edit: yes"),
        "{up_head}"
    );
    assert_eq!(up_body, "tampered");

    let client_resp = client_job.join().unwrap();
    assert!(client_resp.ends_with("AFTER"), "{client_resp}");

    let _ = app.update(M::ListenerTick);
    assert_eq!(app.project.entries.len(), 1);
    assert_eq!(app.project.entries[0].edited, Some(true));
    assert!(app.project.entries[0].request.contains("tampered"));
    assert!(app.project.entries[0].response.contains("AFTER"));
    update(&mut app, A::Running(0, false));
}

#[test]
fn proxy_ui_parity_http2_tls_pt_upstream_browser_scope_prompt_and_history_actions() {
    use crate::{
        edit_menu::{Command as EditCmd, Menu as EditMenu},
        settings::{
            Change, OutOfScopeAction, Page, Preferences, TlsPassThroughAction, UpstreamProxyAction,
        },
        traffic::{Event as Traffic, intercept::Menu as InterceptMenu},
    };
    use kibo::core::{history_filter::ProxyLogging, upstream_proxy::ProxyType};

    let mut app = App::default();
    let local = port();
    app.settings.store.proxy.listeners[0].port = local;

    // 1) Listeners table HTTP/2 inline toggle updates running listener without stopping it
    update(&mut app, A::Running(0, true));
    assert!(app.settings.store.proxy.listeners[0].http2);
    update(&mut app, A::ToggleHttp2(0, false));
    assert!(!app.settings.store.proxy.listeners[0].http2);
    assert!(app.settings.proxy.runtime.active().contains_key(&local));

    // 2) Certificates dialog supports importing CA from separate DER/PEM cert + key files
    let custom_ca = local_listener::Identity::generate().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let cert_file = dir.path().join("ca.der");
    let key_file = dir.path().join("ca-key.der");
    custom_ca.export_ca_der(&cert_file).unwrap();
    custom_ca.export_ca_key_der(&key_file).unwrap();
    update(&mut app, A::Certificates);
    app.settings.proxy.ca_cert_file = Some(cert_file);
    app.settings.proxy.ca_key_file = Some(key_file);
    update(&mut app, A::ImportCaCertAndKey);
    assert_eq!(
        app.settings
            .proxy
            .runtime
            .current_identity()
            .unwrap()
            .fingerprint(),
        custom_ca.fingerprint()
    );
    update(&mut app, A::Close);

    // 3) TLS pass-through Edit + Paste multi-line hosts
    let _ = app.update(M::Settings(Event::TlsPassThrough(
        TlsPassThroughAction::Pasted(Some("alpha.example\n*.beta.example\nalpha.example".into())),
    )));
    assert_eq!(
        app.project.tls_passthrough,
        vec!["alpha.example", "*.beta.example"]
    );
    let _ = app.update(M::Settings(Event::TlsPassThrough(
        TlsPassThroughAction::Edit(0),
    )));
    let _ = app.update(M::Settings(Event::TlsPassThrough(
        TlsPassThroughAction::Input("edited.example".into()),
    )));
    let _ = app.update(M::Settings(Event::TlsPassThrough(
        TlsPassThroughAction::Add,
    )));
    assert_eq!(
        app.project.tls_passthrough,
        vec!["edited.example", "*.beta.example"]
    );

    // 4) Upstream proxy Edit + Up/Down reorder
    for (pattern, host, p) in [
        ("*.one.test", "127.0.0.1", "8081"),
        ("*.two.test", "127.0.0.1", "8082"),
    ] {
        let _ = app.update(M::Settings(Event::UpstreamProxy(
            UpstreamProxyAction::Kind(ProxyType::Http),
        )));
        let _ = app.update(M::Settings(Event::UpstreamProxy(
            UpstreamProxyAction::Pattern(pattern.into()),
        )));
        let _ = app.update(M::Settings(Event::UpstreamProxy(
            UpstreamProxyAction::Host(host.into()),
        )));
        let _ = app.update(M::Settings(Event::UpstreamProxy(
            UpstreamProxyAction::Port(p.into()),
        )));
        let _ = app.update(M::Settings(Event::UpstreamProxy(UpstreamProxyAction::Add)));
    }
    assert_eq!(app.project.upstream_proxies.len(), 2);
    let _ = app.update(M::Settings(Event::UpstreamProxy(
        UpstreamProxyAction::Move(1, true),
    )));
    assert_eq!(app.project.upstream_proxies[0].port, 8082);
    let _ = app.update(M::Settings(Event::UpstreamProxy(
        UpstreamProxyAction::Edit(0),
    )));
    let _ = app.update(M::Settings(Event::UpstreamProxy(
        UpstreamProxyAction::Port("9090".into()),
    )));
    let _ = app.update(M::Settings(Event::UpstreamProxy(UpstreamProxyAction::Add)));
    assert_eq!(app.project.upstream_proxies[0].port, 9090);

    // 5) Browser settings page preferences, Clear all confirmation, and JSON persistence
    let browser_dir = dir.path().join("browser-profile");
    std::fs::create_dir_all(&browser_dir).unwrap();
    std::fs::write(browser_dir.join("marker.txt"), b"data").unwrap();
    let _ = app.update(M::Settings(Event::Select(Page::Browser)));
    let _ = app.update(M::Settings(Event::Change(Change::BrowserDataFolder(
        browser_dir.display().to_string(),
    ))));
    let _ = app.update(M::Settings(Event::Change(Change::BrowserGpu(false))));
    let _ = app.update(M::Settings(Event::Change(Change::BrowserNoSandbox(true))));
    let _ = app.update(M::Settings(Event::Change(Change::BrowserRelaxSecurity(
        false,
    ))));
    let _ = app.update(M::Settings(Event::Change(Change::BrowserLog(true))));
    let _ = app.update(M::Settings(Event::ClearBrowserData));
    assert!(app.settings.confirm_clear_browser);
    drop(app.settings_view());
    let _ = app.update(M::Settings(Event::ConfirmClearBrowserData));
    assert!(!browser_dir.exists());
    let browser_cfg = app.settings.store.current.browser_settings();
    assert!(!browser_cfg.get_bool(kibo::proxy::browser_flags::GPU, true));
    assert!(browser_cfg.get_bool(kibo::proxy::browser_flags::NO_SANDBOX, false));
    assert!(!browser_cfg.get_bool(kibo::proxy::browser_flags::RELAX_KEY, true));
    let round_trip: Preferences =
        serde_json::from_slice(&serde_json::to_vec(&app.settings.store.current).unwrap()).unwrap();
    assert_eq!(round_trip.browser_gpu, false);
    assert_eq!(round_trip.browser_no_sandbox, true);

    // 6) Strip Proxy-* headers toggle on Proxy HTTP options
    let mut http = app.project.proxy_http;
    http.strip_proxy_headers = false;
    let _ = app.update(M::Settings(Event::ProxyHttp(http)));
    assert!(!app.project.proxy_http.strip_proxy_headers);

    // 7) Out-of-scope prompt when adding an item to target scope while ProxyLogging::All
    let entry = kibo::Entry {
        transaction_id: None,
        tool: Some("Proxy".into()),
        method: "GET".into(),
        url: url::Url::parse("https://target.example/page?k=1").unwrap(),
        status: 200,
        request: "GET /page?k=1 HTTP/1.1\r\nHost: target.example\r\n\r\n".into(),
        response: "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<a href=\"/next\">Next</a>"
            .into(),
        original_request: None,
        original_response: None,
        original_http_encoding: None,
        http_encoding: Default::default(),
        time: "2026-01-01T00:00:00Z".into(),
        response_bytes: None,
        server_ip: None,
        listener_port: Some(local),
        edited: Some(false),
        duration_ms: None,
        annotation: None,
        highlight: None,
        frames: Vec::new(),
    };
    app.project.entries.push(entry);
    app.go(Tab::Proxy, 1);
    let _ = app.update(M::Traffic(Traffic::Select(0)));
    assert_eq!(app.project.proxy_logging, ProxyLogging::All);
    assert_eq!(
        app.settings.store.current.out_of_scope_action,
        OutOfScopeAction::Ask
    );
    let _ = app.update(M::Traffic(Traffic::ScopeSelection(true)));
    assert_eq!(app.popup, Some(crate::Popup::OutOfScopePrompt));
    drop(app.window_view(app.main_window));
    let _ = app.update(M::OutOfScopePrompt {
        stop: None,
        remember: Some(true),
    });
    let _ = app.update(M::OutOfScopePrompt {
        stop: Some(true),
        remember: None,
    });
    assert_eq!(app.popup, None);
    assert_eq!(app.project.proxy_logging, ProxyLogging::InScope);
    assert_eq!(
        app.settings.store.current.out_of_scope_action,
        OutOfScopeAction::Stop
    );

    // 8) HTTP history actions: Open response in browser, Record an issue, Copy curl, non-GET warning
    app.popup = Some(crate::Popup::Editor(EditMenu::Saved(true)));
    let _ = app.update(M::EditMenu(EditCmd::OpenResponseInBrowser));
    assert_eq!(app.popup, Some(crate::Popup::ShowInBrowser));
    assert!(
        app.show_in_browser_url
            .starts_with("http://opensuite/show/")
    );
    drop(app.window_view(app.main_window));

    app.popup = Some(crate::Popup::Editor(EditMenu::Saved(false)));
    let _ = app.update(M::EditMenu(EditCmd::CopyCurl));
    assert_eq!(app.status, "Copied curl command.");

    app.popup = Some(crate::Popup::Editor(EditMenu::Saved(false)));
    let _ = app.update(M::EditMenu(EditCmd::RecordHistoryIssue));
    assert_eq!(
        app.popup,
        Some(crate::Popup::Intercept(InterceptMenu::RecordIssue))
    );

    app.project.entries[0].method = "POST".into();
    app.popup = Some(crate::Popup::Editor(EditMenu::Saved(false)));
    let _ = app.update(M::EditMenu(EditCmd::RequestInBrowser { proxied: true }));
    assert!(app.status.contains("Only GET requests"));

    update(&mut app, A::Running(0, false));
}

#[test]
fn match_replace_properties_import_export_and_response_security_events() {
    use kibo::dashboard::activity::Activity;
    use kibo::proxy::local_listener::ResponseModifiers;
    use kibo::proxy::match_replace_rule::{self as mr, MatchReplaceRule};

    // Arrange
    let dir = tempfile::TempDir::new().unwrap();
    let props_path = dir.path().join("kibo-proxy-rules.properties");
    let mut app = App::default();
    app.project.match_rules.http = vec![MatchReplaceRule::new(
        true,
        mr::REQ_HEADER,
        "^X-Test.*$",
        "X-Test: rust",
        "Test rule",
    )];
    app.project.match_rules.http_in_scope = true;
    app.project.match_rules.websocket = vec![MatchReplaceRule {
        enabled: true,
        rule_type: mr::WS_BOTH.into(),
        name: String::new(),
        match_expr: "ping".into(),
        replace: "pong".into(),
        comment: "WS swap".into(),
        literal: true,
    }];
    app.project.match_rules.websocket_in_scope = true;

    // Act: export `.properties`
    let _ = app.update(M::Settings(Event::Replace(
        crate::settings::matching::Action::ExportFile(props_path.clone()),
    )));
    assert!(props_path.exists());

    // Mutate rules and verify invalid `.properties` reports failure without clobbering
    app.project.match_rules = Default::default();
    app.dirty = false;
    let bad_path = dir.path().join("bad.properties");
    std::fs::write(&bad_path, "opensuite.rules.version=99\n").unwrap();
    let _ = app.update(M::Settings(Event::Replace(
        crate::settings::matching::Action::ImportFile(bad_path),
    )));
    assert!(matches!(
        app.events.newest().next(),
        Some((_, Activity::FileActionFailed))
    ));
    assert!(!app.dirty);

    // Act: import valid exported `.properties`
    let _ = app.update(M::Settings(Event::Replace(
        crate::settings::matching::Action::ImportFile(props_path),
    )));

    // Assert imported rules & scope flags
    assert!(app.dirty);
    assert!(app.project.match_rules.http_in_scope);
    assert!(app.project.match_rules.websocket_in_scope);
    assert_eq!(app.project.match_rules.http.len(), 1);
    assert_eq!(app.project.match_rules.websocket.len(), 1);
    assert_eq!(app.project.match_rules.websocket[0].replace, "pong");

    // Act: toggle strip_security_headers emits Event Log notification
    let _ = app.update(M::Settings(Event::ResponseMod(ResponseModifiers {
        strip_security_headers: true,
        ..Default::default()
    })));
    assert_eq!(
        app.events.newest().next().map(|(_, a)| a),
        Some(Activity::ResponseSecurityHeaders { stripped: true })
    );
    let _ = app.update(M::Settings(
        Event::ResponseMod(ResponseModifiers::default()),
    ));
    assert_eq!(
        app.events.newest().next().map(|(_, a)| a),
        Some(Activity::ResponseSecurityHeaders { stripped: false })
    );

    // Act: WebSockets virtual scroll message updates cleanly and renders view
    app.go(Tab::Proxy, 2);
    let _ = app.update(M::Traffic(crate::traffic::Event::FrameScroll(42.0)));
    drop(app.window_view(app.main_window));
}

#[test]
fn live_test_capture_db_is_temporary_and_does_not_persist_with_project() {
    use kibo::{
        Project,
        proxy::capture_db::{CaptureDb, TempCaptureDb},
    };
    use std::io::{Read, Write};
    use std::net::TcpListener;

    // Arrange
    let dir = tempfile::TempDir::new().unwrap();
    let project_path = dir.path().join("live_capture.osrust");
    Project::default().create(&project_path).unwrap();

    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    let origin_thread = std::thread::spawn(move || {
        let (mut sock, _) = origin.accept().unwrap();
        let mut buf = [0u8; 2048];
        let _ = sock.read(&mut buf);
        let _ = sock.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 7\r\nConnection: close\r\n\r\nsqlite!",
        );
    });

    let mut app = App::default();
    let _ = app.finish_project_start(Project::default(), Some(project_path.clone()), true, None);
    let listener_port = port();
    app.settings.store.proxy.listeners[0].port = listener_port;
    update(&mut app, A::Running(0, true));
    let active_port = app
        .settings
        .proxy
        .runtime
        .active()
        .values()
        .next()
        .unwrap()
        .port();

    // Act: route a request through the local listener into memory history
    let mut client = std::net::TcpStream::connect(("127.0.0.1", active_port)).unwrap();
    client
        .set_read_timeout(Some(std::time::Duration::from_secs(3)))
        .unwrap();
    write!(
        client,
        "GET http://127.0.0.1:{origin_port}/sqlite-live HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut reply = String::new();
    client.read_to_string(&mut reply).unwrap();
    origin_thread.join().unwrap();
    assert!(reply.ends_with("sqlite!"));

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while app.project.entries.is_empty() && std::time::Instant::now() < deadline {
        let _ = app.update(M::ListenerTick);
        std::thread::sleep(std::time::Duration::from_millis(15));
    }
    assert_eq!(app.project.entries.len(), 1);
    update(&mut app, A::Running(0, false));

    // Assert project directory never gains permanent `.sqlite3` storage
    assert!(!project_path.with_extension("sqlite3").exists());
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);

    // Assert: inspect live capture via ephemeral TempCaptureDb, then drop it
    let temp_path;
    {
        let mut temp_db = TempCaptureDb::open().unwrap();
        temp_path = temp_db.path().to_path_buf();
        temp_db.append(&app.project.entries, "live-ca").unwrap();
        let recent = CaptureDb::recent(&temp_path).unwrap();
        assert_eq!(recent.len(), 1);
        assert_eq!(recent[0].response, "sqlite!");
    }
    assert!(!temp_path.exists());
}

#[test]
fn startup_default_fallback_updates_ui_status_local_links_and_rejects_explicit_8080() {
    use std::io::{Read, Write};
    let _guard = DEFAULT_PORT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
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

    // Explicit choice of port 8080 in Add dialog must fail rather than fall back.
    let explicit_port_other = port();
    let mut explicit_app = App::default();
    explicit_app.settings.store.proxy.listeners = vec![initial(explicit_port_other)];
    for action in [
        A::Listener(true),
        A::Port(DEFAULT_PORT.to_string()),
        A::Save,
    ] {
        update(&mut explicit_app, action);
    }
    assert!(
        explicit_app.settings.proxy.error.contains("is in use"),
        "expected busy port error, got: {}",
        explicit_app.settings.proxy.error
    );
    assert!(explicit_app.settings.proxy.runtime.active().is_empty());

    // Default listener on 127.0.0.1 at startup falls back when 8080 & 8081 are busy.
    let mut app = App::default();
    app.settings.restore_listeners();
    app.settings.record_listener_events(&mut app.events);

    let actual = app
        .settings
        .running_ports()
        .next()
        .expect("default listener should bind fallback port");
    assert_eq!(actual, expected);
    let expected_url = format!("http://127.0.0.1:{actual}");
    assert_eq!(
        app.settings.listener_url(actual),
        Some(expected_url.clone())
    );
    assert_eq!(
        app.settings.listener_page_url(actual),
        Ok(expected_url.clone())
    );
    assert_eq!(app.settings.listener_status(), expected_url);
    assert_eq!(
        app.settings.intercept_listener_label(false),
        Some(format!("Local · {expected_url}"))
    );
    assert!(app.settings.notice.contains(&DEFAULT_PORT.to_string()));
    assert!(app.settings.notice.contains(&expected_url));
    assert!(matches!(
        app.events.newest().next(),
        Some((_, Activity::Listener(local_listener::ListenerEvent::Started { requested: DEFAULT_PORT, address })))
        if address == std::net::SocketAddr::new(IPV4, actual)
    ));
    let _ = app.settings.proxy_page(false);
    let _ = app.listener_panel();

    // Local status page and CA DER link work directly on the bound fallback port without 8080.
    for path in ["/", "/cert/der"] {
        let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, actual)).unwrap();
        client
            .set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .unwrap();
        write!(
            client,
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{actual}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).unwrap();
        assert!(
            response.starts_with(b"HTTP/1.1 200"),
            "{path} on bound port {actual} returned: {:?}",
            String::from_utf8_lossy(&response[..response.len().min(120)])
        );
        if path == "/" {
            let html = String::from_utf8_lossy(&response);
            assert!(
                html.contains(&format!("http://127.0.0.1:{actual}/")),
                "{html}"
            );
            assert!(html.contains("href=\"/cert/der\""), "{html}");
            assert!(!html.contains(":8080"), "{html}");
        }
    }

    // Explicitly saving port 8080 via Edit rejects while leaving the fallback listener live.
    for action in [
        A::Listener(false),
        A::Port(DEFAULT_PORT.to_string()),
        A::Save,
    ] {
        update(&mut app, action);
    }
    assert!(app.settings.proxy.error.contains("is in use"));
    assert_eq!(app.settings.running_ports().next(), Some(actual));
    update(&mut app, A::Running(0, false));
}

#[test]
fn downloaded_ca_der_matches_ui_fingerprint_without_private_key_and_preserves_identity_on_error() {
    use std::io::{Read, Write};

    let dir = tempfile::tempdir().unwrap();
    let local = port();
    let mut app = App::default();
    app.settings.store.proxy.listeners[0].port = local;
    app.settings
        .proxy
        .runtime
        .use_persistent_ca(dir.path())
        .unwrap();
    update(&mut app, A::Running(0, true));

    // Open Certificates dialog so UI identity state is loaded and inspectable.
    update(&mut app, A::Certificates);
    let initial_id = app
        .settings
        .proxy
        .runtime
        .current_identity()
        .unwrap()
        .clone();
    let expected_fp = initial_id.fingerprint();
    let expected_spki = initial_id.spki_fingerprint();

    // 1) Download public CA DER over the running listener & verify against UI fingerprint + no private key.
    let fetch = |path: &str| {
        let mut sock = TcpStream::connect((Ipv4Addr::LOCALHOST, local)).unwrap();
        sock.set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .unwrap();
        write!(
            sock,
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{local}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut raw = Vec::new();
        sock.read_to_end(&mut raw).unwrap();
        let sep = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let head = String::from_utf8_lossy(&raw[..sep]).to_string();
        (head, raw[sep + 4..].to_vec())
    };
    let (der_head, der_body) = fetch("/cert/der");
    assert!(der_head.starts_with("HTTP/1.1 200"));
    assert_eq!(der_body, initial_id.der());
    assert!(
        !der_body
            .windows(initial_id.ca_key_der().len())
            .any(|w| w == initial_id.ca_key_der())
    );
    assert!(!String::from_utf8_lossy(&der_body).contains("PRIVATE KEY"));
    let (_, parsed_fp) = local_listener::inspect_ca(&der_body).unwrap();
    assert_eq!(parsed_fp, expected_fp);
    assert_eq!(
        local_listener::spki_fingerprint_der(&der_body).unwrap(),
        expected_spki
    );

    let (_, html_body) = fetch("/");
    let html = String::from_utf8(html_body).unwrap();
    assert!(html.contains(&expected_fp));

    // Exported public CA DER file matches the same identity and omits private key material.
    let exported_der = dir.path().join("kibo-ca.der");
    initial_id.export_ca_der(&exported_der).unwrap();
    let exported_bytes = std::fs::read(&exported_der).unwrap();
    assert_eq!(exported_bytes, der_body);
    assert_eq!(
        local_listener::inspect_ca(&exported_bytes).unwrap().1,
        expected_fp
    );

    // 2) Failed CA import attempts keep previous UI identity, disk store, and /cert/der intact.
    let replacement = local_listener::Identity::generate().unwrap();
    let bad_p12 = dir.path().join("bad.p12");
    std::fs::write(&bad_p12, replacement.export_pkcs12("secret").unwrap()).unwrap();
    app.settings.proxy.ca_import_path = Some(bad_p12);
    update(
        &mut app,
        A::CaPassword(Password(Zeroizing::new("wrong-password".into()))),
    );
    update(&mut app, A::ImportCaPkcs12);
    assert!(!app.settings.proxy.error.is_empty());
    assert_eq!(
        app.settings
            .proxy
            .runtime
            .current_identity()
            .unwrap()
            .fingerprint(),
        expected_fp
    );
    assert_eq!(fetch("/cert/der").1, initial_id.der());

    // 3) Valid CA update immediately updates UI identity, start page, and public /cert/der download.
    update(
        &mut app,
        A::CaPassword(Password(Zeroizing::new("secret".into()))),
    );
    update(&mut app, A::ImportCaPkcs12);
    assert!(app.settings.proxy.error.is_empty());
    assert_eq!(
        app.settings
            .proxy
            .runtime
            .current_identity()
            .unwrap()
            .fingerprint(),
        replacement.fingerprint()
    );
    let (_, updated_der) = fetch("/cert/der");
    assert_eq!(updated_der, replacement.der());
    assert_eq!(
        local_listener::inspect_ca(&updated_der).unwrap().1,
        replacement.fingerprint()
    );
    let (_, updated_html) = fetch("/");
    assert!(
        String::from_utf8(updated_html)
            .unwrap()
            .contains(&replacement.fingerprint())
    );

    update(&mut app, A::Close);
    update(&mut app, A::Running(0, false));
}

#[test]
fn listener_tick_surfaces_oversized_head_431_and_completed_status_with_duration_once() {
    use std::io::{Read, Write};
    let origin = TcpListener::bind((IPV4, 0)).unwrap();
    let dest = origin.local_addr().unwrap().port();
    let worker = std::thread::spawn(move || {
        let (mut s, _) = origin.accept().unwrap();
        s.set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .unwrap();
        let mut buf = [0u8; 1024];
        let _ = s.read(&mut buf);
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .unwrap();
    });

    let local = port();
    let mut app = App::default();
    app.settings.store.proxy.listeners[0].port = local;
    for action in [
        A::Listener(false),
        A::Upstream(dest.to_string()),
        A::Start(true),
        A::Save,
    ] {
        update(&mut app, action);
    }

    let mut c1 = TcpStream::connect((IPV4, local)).unwrap();
    c1.set_read_timeout(Some(std::time::Duration::from_secs(3)))
        .unwrap();
    c1.write_all(b"GET /ok HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut r1 = String::new();
    c1.read_to_string(&mut r1).unwrap();
    assert!(r1.starts_with("HTTP/1.1 200"));

    let big_head = format!(
        "GET /too-big HTTP/1.1\r\nHost: localhost\r\nX-Pad: {}\r\n\r\n",
        "a".repeat(1024 * 1024 + 64)
    );
    let mut c2 = TcpStream::connect((IPV4, local)).unwrap();
    c2.set_read_timeout(Some(std::time::Duration::from_secs(3)))
        .unwrap();
    let _ = c2.write_all(big_head.as_bytes());
    let mut r2 = String::new();
    let _ = c2.read_to_string(&mut r2);
    assert!(r2.starts_with("HTTP/1.1 431"), "{r2}");

    worker.join().unwrap();
    let _ = app.update(M::ListenerTick);
    assert_eq!(app.project.entries.len(), 2);
    assert_eq!(app.project.entries[0].status, 200);
    assert!(app.project.entries[0].duration_ms.is_some());
    assert_eq!(app.project.entries[0].listener_port, Some(local));
    assert_eq!(app.project.entries[1].status, 431);
    assert!(app.project.entries[1].duration_ms.is_some());
    update(&mut app, A::Running(0, false));
}

#[test]
fn live_intercept_draft_per_id_capture_response_isolation_and_forward_all_discards_drafts() {
    use crate::{
        Popup,
        traffic::{
            Event as Traffic,
            intercept::{Action as I, Menu as InterceptMenu},
        },
    };
    use iced::widget::text_editor;
    use kibo::dashboard::activity::Activity;
    use std::{
        io::{BufRead, BufReader, Read, Write},
        sync::{Arc, Mutex},
        time::Duration,
    };

    // Arrange: local origin fixture recording exact requests received by upstream
    let origin = TcpListener::bind((IPV4, 0)).unwrap();
    let dest = origin.local_addr().unwrap().port();
    let seen_requests: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen_requests);
    let worker = std::thread::spawn(move || {
        for _ in 0..4 {
            let (mut sock, _) = origin.accept().unwrap();
            sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut reader = BufReader::new(&sock);
            let mut head = String::new();
            while !head.ends_with("\r\n\r\n") {
                assert_ne!(reader.read_line(&mut head).unwrap(), 0);
            }
            let len: usize = head
                .to_ascii_lowercase()
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .and_then(|v| v.trim().parse().ok())
                .unwrap_or(0);
            let mut body = vec![0u8; len];
            if len > 0 {
                reader.read_exact(&mut body).unwrap();
            }
            let body_str = String::from_utf8_lossy(&body).into_owned();
            let path = head
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("/")
                .to_owned();
            seen_clone.lock().unwrap().push((head, body_str));
            let reply_body = format!("reply:{path}");
            write!(
                sock,
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                reply_body.len(),
                reply_body
            )
            .unwrap();
        }
    });

    let local = port();
    let mut app = App::default();
    app.settings.store.proxy.listeners[0].port = local;
    update(&mut app, A::Running(0, true));
    app.go(Tab::Proxy, 0);
    let _ = app.update(M::Traffic(Traffic::Intercept(I::Toggle)));

    let send_req = |method: &str, path: &str, body: &str| {
        let req = format!(
            "{method} http://127.0.0.1:{dest}{path} HTTP/1.1\r\nHost: 127.0.0.1:{dest}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        std::thread::spawn(move || {
            let mut stream = TcpStream::connect((IPV4, local)).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream.write_all(req.as_bytes()).unwrap();
            let mut resp = String::new();
            stream.read_to_string(&mut resp).unwrap();
            resp
        })
    };
    let paste_edit = |app: &mut App, id: u64, raw: String| {
        let _ = app.update(M::Traffic(Traffic::Intercept(I::LiveEdit(id))));
        let _ = app.update(M::Traffic(Traffic::Intercept(I::LiveInput(
            id,
            text_editor::Action::SelectAll,
        ))));
        let _ = app.update(M::Traffic(Traffic::Intercept(I::LiveInput(
            id,
            text_editor::Action::Edit(text_editor::Edit::Paste(Arc::new(raw))),
        ))));
    };

    // Act 1 (Example): Queue contains A and B simultaneously
    let client_a = send_req("POST", "/alpha", "orig-a");
    wait_for_intercept(&mut app, 1);
    let client_b = send_req("POST", "/beta", "orig-b");
    wait_for_intercept(&mut app, 2);

    let held = app.settings.held_http();
    let id_a = held[0].id;
    let id_b = held[1].id;
    assert_ne!(id_a, id_b);
    assert_eq!(app.traffic.intercept.live().unwrap().id, id_a);

    // Edit A, switch to B, then return to A: Draft A stays intact & isolated from B
    let draft_a = format!(
        "POST /alpha HTTP/1.1\r\nHost: 127.0.0.1:{dest}\r\nX-Draft-A: kept\r\nContent-Length: 8\r\nConnection: close\r\n\r\nedited-a"
    );
    paste_edit(&mut app, id_a, draft_a.clone());
    assert_eq!(app.live_intercept_edit_count(), 1);

    let _ = app.update(M::Traffic(Traffic::Intercept(I::LiveSelect(id_b))));
    assert_eq!(app.traffic.intercept.live().unwrap().id, id_b);
    assert_eq!(app.live_intercept_edit_count(), 1);
    let b_text = app.traffic.intercept.live_draft(id_b).unwrap();
    assert!(b_text.contains("orig-b") && !b_text.contains("X-Draft-A"));

    let _ = app.update(M::Traffic(Traffic::Intercept(I::LiveSelect(id_a))));
    assert_eq!(app.traffic.intercept.live().unwrap().id, id_a);
    assert_eq!(
        app.traffic.intercept.live_draft(id_a),
        Some(draft_a.as_str())
    );

    // Right-click menu -> Capture response on A
    let _ = app.update(M::Traffic(Traffic::Intercept(I::LiveContext(id_a))));
    assert_eq!(
        app.popup,
        Some(Popup::Intercept(InterceptMenu::LiveContext(id_a)))
    );
    let capture_cmd = app.traffic.intercept.command(I::ShowResponse);
    let _ = app.update(capture_cmd);
    assert!(app.popup.is_none());

    // Wait until ONLY A's response pauses in the queue alongside still-waiting B
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    loop {
        let _ = app.update(M::ListenerTick);
        let held_now = app.settings.held_http();
        if held_now.iter().any(|h| h.captured_for() == Some(id_a)) {
            let _ = app.update(M::ListenerTick);
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "captured response for A did not arrive"
        );
        std::thread::sleep(Duration::from_millis(10));
    }

    let held_now = app.settings.held_http();
    assert_eq!(held_now.len(), 2);
    let resp_a = held_now
        .iter()
        .find(|h| h.captured_for() == Some(id_a))
        .unwrap()
        .id;
    let still_b = held_now.iter().find(|h| h.id == id_b).unwrap();
    assert!(still_b.is_pending());
    assert!(!still_b.response);
    assert_eq!(still_b.captured_for(), None);

    // Switch to B then back to resp_A and forward resp_A; B keeps waiting and gets NO capture
    let _ = app.update(M::Traffic(Traffic::Intercept(I::LiveSelect(id_b))));
    assert_eq!(app.traffic.intercept.live().unwrap().id, id_b);
    let _ = app.update(M::Traffic(Traffic::Intercept(I::LiveSelect(resp_a))));
    assert_eq!(app.traffic.intercept.live().unwrap().id, resp_a);
    let forward_cmd = app.traffic.intercept.command(I::Forward);
    let _ = app.update(forward_cmd);

    let reply_a = client_a.join().unwrap();
    assert!(reply_a.ends_with("reply:/alpha"), "{reply_a}");

    // B must still be waiting in queue
    let held_after_a = app.settings.held_http();
    assert_eq!(held_after_a.len(), 1);
    assert_eq!(held_after_a[0].id, id_b);
    assert!(!app.awaiting_intercept_response());

    // Now forward B normally: its response is NOT intercepted and completes directly
    let _ = app.update(M::ListenerTick);
    let forward_b = app.traffic.intercept.command(I::Forward);
    let _ = app.update(forward_b);
    let reply_b = client_b.join().unwrap();
    assert!(reply_b.ends_with("reply:/beta"), "{reply_b}");
    let _ = app.update(M::ListenerTick);
    assert!(app.settings.held_http().is_empty());

    // Act 2: Bulk ForwardAll on C & D with drafts releases originals and logs skipped drafts
    let client_c = send_req("POST", "/bulk-one", "orig-c");
    wait_for_intercept(&mut app, 1);
    let client_d = send_req("POST", "/bulk-two", "orig-d");
    wait_for_intercept(&mut app, 2);

    let bulk_held = app.settings.held_http();
    let (id_c, id_d) = (bulk_held[0].id, bulk_held[1].id);
    paste_edit(
        &mut app,
        id_c,
        format!(
            "POST /bulk-one HTTP/1.1\r\nHost: 127.0.0.1:{dest}\r\nX-Skip-C: yes\r\nContent-Length: 9\r\nConnection: close\r\n\r\nskipped-c"
        ),
    );
    let _ = app.update(M::Traffic(Traffic::Intercept(I::LiveSelect(id_d))));
    paste_edit(
        &mut app,
        id_d,
        format!(
            "POST /bulk-two HTTP/1.1\r\nHost: 127.0.0.1:{dest}\r\nX-Skip-D: yes\r\nContent-Length: 9\r\nConnection: close\r\n\r\nskipped-d"
        ),
    );
    assert_eq!(app.live_intercept_edit_count(), 2);

    let forward_all = app.traffic.intercept.command(I::ForwardAll);
    let _ = app.update(forward_all);
    let _ = app.update(M::ListenerTick);

    assert!(client_c.join().unwrap().ends_with("reply:/bulk-one"));
    assert!(client_d.join().unwrap().ends_with("reply:/bulk-two"));
    worker.join().unwrap();

    // Assert: Draft A reached upstream on A, B stayed unmodified, and ForwardAll sent C & D originals
    let seen = seen_requests.lock().unwrap();
    assert_eq!(seen.len(), 4);
    assert!(seen[0].0.to_ascii_lowercase().contains("x-draft-a: kept"));
    assert_eq!(seen[0].1, "edited-a");
    assert_eq!(seen[1].1, "orig-b");
    let bulk_bodies: Vec<&str> = seen[2..].iter().map(|(_, body)| body.as_str()).collect();
    assert!(
        bulk_bodies.contains(&"orig-c") && bulk_bodies.contains(&"orig-d"),
        "{seen:?}"
    );
    assert!(seen[2..].iter().all(|(head, _)| {
        let lower = head.to_ascii_lowercase();
        !lower.contains("x-skip-c") && !lower.contains("x-skip-d")
    }));
    assert_eq!(app.live_intercept_edit_count(), 0);
    assert!(
        app.events
            .newest()
            .any(|(_, ev)| ev == Activity::InterceptEditsSkipped(2))
    );

    let _ = app.update(M::Traffic(Traffic::Intercept(I::Toggle)));
    update(&mut app, A::Running(0, false));
}

#[test]
fn request_rules_preserve_order_status_operator_reopen_and_match_quick_exclusion() {
    use kibo::{
        core::{http_message::HttpMessage, http_service::HttpService},
        proxy::intercept_exclusion::{self, Kind},
    };

    // Arrange: two saved conditions A then B on an active settings profile + project interception
    let dir = tempfile::tempdir().unwrap();
    let profile = dir.path().join("rules-profile.json");
    let mut app = App::default();
    app.settings.file = Some(profile.clone());
    app.settings.store.proxy.rules[0] = vec![
        ProxyRule::new(true, "or", "HTTP method", "matches", "^POST$"),
        ProxyRule::new(true, "and", "URL", "matches", "^/api/"),
    ];
    let _ = app.settings.capture_interception(&mut app.project);
    let rev_before = app.project_revision;

    // Act (Example): select B (index 1), move B up to 0, disable A (now at index 1), reopen dialog
    update(&mut app, A::SelectRule(0, 1));
    update(&mut app, A::Move(0, true));
    let rev_after_move = app.project_revision;
    assert_eq!(rev_after_move, rev_before + 1);

    update(&mut app, A::ToggleRule(0, 1, false));
    let rev_after_toggle = app.project_revision;
    assert_eq!(rev_after_toggle, rev_after_move + 1);

    // Reopen dialog on B (index 0) and verify first-row operator stays preserved; cancel back
    update(&mut app, A::SelectRule(0, 0));
    update(&mut app, A::Rule(0, false));
    assert!(matches!(
        app.settings.proxy.dialog,
        Some(Dialog::Rule {
            side: 0,
            index: Some(0),
            ref rule,
        }) if rule.condition == "^/api/" && rule.enabled && rule.boolean_op == "and"
    ));
    update(&mut app, A::Close);

    // Reopen dialog on A (index 1), verify A is disabled and keeps status when edited & saved
    update(&mut app, A::SelectRule(0, 1));
    update(&mut app, A::Rule(0, false));
    assert!(matches!(
        app.settings.proxy.dialog,
        Some(Dialog::Rule {
            side: 0,
            index: Some(1),
            ref rule,
        }) if rule.condition == "^POST$" && !rule.enabled && rule.boolean_op == "or"
    ));
    update(&mut app, A::Operator("and".into()));
    update(&mut app, A::Save);
    assert_eq!(app.project_revision, rev_after_toggle + 1);

    // Assert order [B, A], statuses, and project persistence across save/load
    let active_rules = &app.settings.store.proxy.rules[0];
    assert_eq!(active_rules[0].condition, "^/api/");
    assert!(active_rules[0].enabled);
    assert_eq!(active_rules[1].condition, "^POST$");
    assert!(!active_rules[1].enabled);
    assert_eq!(active_rules[1].boolean_op, "and");

    let saved_proj = app
        .project
        .proxy_interception
        .as_ref()
        .expect("project interception snapshot captured");
    assert_eq!(saved_proj.rules[0], *active_rules);

    // Reopening editor view on saved exclusion rule yields identical schema fields
    let svc = HttpService::new("shop.test", 443, true);
    let req = HttpMessage::new(b"GET /admin/panel HTTP/1.1\r\nHost: shop.test\r\n\r\n".to_vec());
    assert!(intercept_exclusion::add(
        &mut app.settings.store.proxy.rules[0],
        Kind::Directory,
        Some(&svc),
        Some(&req),
    ));
    let excl_idx = app.settings.store.proxy.rules[0].len() - 1;
    let added_rule = app.settings.store.proxy.rules[0][excl_idx].clone();
    update(&mut app, A::SelectRule(0, excl_idx));
    update(&mut app, A::Rule(0, false));
    assert!(matches!(
        app.settings.proxy.dialog,
        Some(Dialog::Rule {
            side: 0,
            index: Some(idx),
            ref rule,
        }) if idx == excl_idx && *rule == added_rule
    ));
    update(&mut app, A::Save);
    assert_eq!(app.settings.store.proxy.rules[0][excl_idx], added_rule);
}

#[test]
fn response_single_message_capture_leaves_global_settings_and_other_transactions_unchanged_and_preserves_original_response()
 {
    use crate::traffic::{Event as Traffic, intercept::Action as I};
    use iced::widget::text_editor;
    use kibo::dashboard::activity::Activity;
    use kibo::proxy::local_listener::{Decision, ResponseModifiers};
    use std::io::{BufRead, BufReader, Read, Write};

    // Arrange: unmodified global settings (enabled[1] == false, ResponseModifiers::default)
    let origin = TcpListener::bind((IPV4, 0)).unwrap();
    let dest = origin.local_addr().unwrap().port();
    let worker = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut sock, _) = origin.accept().unwrap();
            sock.set_read_timeout(Some(std::time::Duration::from_secs(3)))
                .unwrap();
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
            let body = format!("<title>View</title><p>{path}</p>");
            write!(
                sock,
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
            .unwrap();
        }
    });

    let local = port();
    let mut app = App::default();
    app.settings.store.proxy.listeners[0].port = local;
    let _ = app.settings.capture_interception(&mut app.project);
    app.dirty = false;
    update(&mut app, A::Running(0, true));
    app.go(Tab::Proxy, 0);
    let _ = app.update(M::Traffic(Traffic::Intercept(I::Toggle)));

    assert!(!app.settings.store.proxy.enabled[1]);
    assert_eq!(app.project.response_modifiers, ResponseModifiers::default());

    let fetch = |path: &'static str| {
        std::thread::spawn(move || {
            let mut sock = TcpStream::connect((IPV4, local)).unwrap();
            sock.set_read_timeout(Some(std::time::Duration::from_secs(4)))
                .unwrap();
            write!(
                sock,
                "GET http://127.0.0.1:{dest}{path} HTTP/1.1\r\nHost: 127.0.0.1:{dest}\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
            let mut resp = String::new();
            sock.read_to_string(&mut resp).unwrap();
            resp
        })
    };

    // Hold request A and B simultaneously; mark ONLY A once via Capture response
    let client_a = fetch("/fixture-a");
    wait_for_intercept(&mut app, 1);
    let client_b = fetch("/fixture-b");
    wait_for_intercept(&mut app, 2);

    let held = app.settings.held_http();
    let (id_a, id_b) = (held[0].id, held[1].id);
    let _ = app.update(M::Traffic(Traffic::Intercept(I::LiveDecide(
        id_a,
        Decision::ForwardAndPauseResponse,
    ))));

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    let resp_a_id = loop {
        let _ = app.update(M::ListenerTick);
        if let Some(found) = app
            .settings
            .held_http()
            .into_iter()
            .find(|h| h.captured_for() == Some(id_a))
        {
            break found.id;
        }
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(std::time::Duration::from_millis(10));
    };

    // Forward B normally: B's synthetic response skips response intercept (A's mark does not leak)
    let _ = app.update(M::Traffic(Traffic::Intercept(I::LiveSelect(id_b))));
    let _ = app.update(M::Traffic(Traffic::Intercept(I::LiveDecide(
        id_b,
        Decision::Forward,
    ))));
    let resp_b = client_b.join().unwrap();
    assert!(resp_b.contains("<p>/fixture-b</p>"), "{resp_b}");

    // Edit paused response A, forward it, and verify original_response + global settings untouched
    let _ = app.update(M::Traffic(Traffic::Intercept(I::LiveSelect(resp_a_id))));
    let _ = app.update(M::Traffic(Traffic::Intercept(I::LiveEdit(resp_a_id))));
    let edited_resp_a = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<title>Edited</title><p>/fixture-a</p>";
    let _ = app.update(M::Traffic(Traffic::Intercept(I::LiveInput(
        resp_a_id,
        text_editor::Action::SelectAll,
    ))));
    let _ = app.update(M::Traffic(Traffic::Intercept(I::LiveInput(
        resp_a_id,
        text_editor::Action::Edit(text_editor::Edit::Paste(Arc::new(edited_resp_a.to_owned()))),
    ))));
    let _ = app.update(M::Traffic(Traffic::Intercept(I::LiveDecide(
        resp_a_id,
        Decision::Forward,
    ))));

    let resp_a = client_a.join().unwrap();
    assert!(resp_a.contains("<title>Edited</title>"), "{resp_a}");
    worker.join().unwrap();
    let _ = app.update(M::ListenerTick);

    assert!(!app.settings.store.proxy.enabled[1]);
    assert!(!app.project.proxy_interception.as_ref().unwrap().enabled[1]);
    assert_eq!(app.project.response_modifiers, ResponseModifiers::default());
    let entry_a = app
        .project
        .entries
        .iter()
        .find(|e| e.url.path() == "/fixture-a")
        .unwrap();
    assert!(
        entry_a
            .original_response
            .as_deref()
            .is_some_and(|raw| raw.contains("<title>View</title>"))
    );

    // Changing project response modifiers emits security notification without toggling global enabled[1]
    let _ = app.update(M::Settings(Event::ResponseMod(ResponseModifiers {
        strip_security_headers: true,
        ..Default::default()
    })));
    assert!(!app.settings.store.proxy.enabled[1]);
    assert_eq!(
        app.events.newest().next().map(|(_, a)| a),
        Some(Activity::ResponseSecurityHeaders { stripped: true })
    );

    let _ = app.update(M::Traffic(Traffic::Intercept(I::Toggle)));
    update(&mut app, A::Running(0, false));
}

#[test]
fn tls_passthrough_editor_normalises_host_port_shows_conflict_cancel_and_save_result() {
    use crate::settings::{TlsPassThroughAction, TlsPtFeedbackKind};

    let mut app = App::default();
    app.project.tls_passthrough = vec!["Demo.invalid:443".into(), "Keep.example:8443".into()];
    app.settings.sync_proxy_runtime(&app.project);

    // Documented Example: adding demo.invalid on port 443 conflicts with Demo.invalid:443 without replacing it
    let _ = app.update(M::Settings(Event::TlsPassThrough(
        TlsPassThroughAction::Input(" https://demo.invalid : 0443/login?q=1 ".into()),
    )));
    let _ = app.update(M::Settings(Event::TlsPassThrough(
        TlsPassThroughAction::Add,
    )));
    assert_eq!(
        app.project.tls_passthrough,
        vec!["Demo.invalid:443", "Keep.example:8443"]
    );
    assert_eq!(
        app.settings.tls_pt_feedback.as_ref().map(|(k, _)| *k),
        Some(TlsPtFeedbackKind::Conflict)
    );
    let conflict = app.settings.notice.to_ascii_lowercase();
    assert!(conflict.contains("duplicate"), "{}", app.settings.notice);
    assert!(app.settings.notice.contains("Demo.invalid:443"));

    // Invalid host/port rejects cleanly and preserves existing entries
    let _ = app.update(M::Settings(Event::TlsPassThrough(
        TlsPassThroughAction::Input("bad.example:99999".into()),
    )));
    let _ = app.update(M::Settings(Event::TlsPassThrough(
        TlsPassThroughAction::Add,
    )));
    assert_eq!(
        app.project.tls_passthrough,
        vec!["Demo.invalid:443", "Keep.example:8443"]
    );
    assert_eq!(
        app.settings.tls_pt_feedback.as_ref().map(|(k, _)| *k),
        Some(TlsPtFeedbackKind::Conflict)
    );

    // Editing entry 1 to conflict with entry 0 rejects without replacing either entry
    let _ = app.update(M::Settings(Event::TlsPassThrough(
        TlsPassThroughAction::Edit(1),
    )));
    let _ = app.update(M::Settings(Event::TlsPassThrough(
        TlsPassThroughAction::Input("demo.invalid:443".into()),
    )));
    let _ = app.update(M::Settings(Event::TlsPassThrough(
        TlsPassThroughAction::Add,
    )));
    assert_eq!(
        app.project.tls_passthrough,
        vec!["Demo.invalid:443", "Keep.example:8443"]
    );
    assert_eq!(
        app.settings.tls_pt_feedback.as_ref().map(|(k, _)| *k),
        Some(TlsPtFeedbackKind::Conflict)
    );

    // Cancelling edit leaves all entries unchanged and explains cancellation
    let _ = app.update(M::Settings(Event::TlsPassThrough(
        TlsPassThroughAction::CancelEdit,
    )));
    assert_eq!(
        app.project.tls_passthrough,
        vec!["Demo.invalid:443", "Keep.example:8443"]
    );
    assert_eq!(
        app.settings.tls_pt_feedback.as_ref().map(|(k, _)| *k),
        Some(TlsPtFeedbackKind::Info)
    );
    assert!(app.settings.notice.to_ascii_lowercase().contains("cancel"));

    // Saving a normalised URL entry persists it and reports the save result
    let _ = app.update(M::Settings(Event::TlsPassThrough(
        TlsPassThroughAction::Input(" https://Api.Example.com : 08443/v1 ".into()),
    )));
    let _ = app.update(M::Settings(Event::TlsPassThrough(
        TlsPassThroughAction::Add,
    )));
    assert_eq!(
        app.project.tls_passthrough,
        vec![
            "Demo.invalid:443",
            "Keep.example:8443",
            "Api.Example.com:8443"
        ]
    );
    assert_eq!(
        app.settings.tls_pt_feedback.as_ref().map(|(k, _)| *k),
        Some(TlsPtFeedbackKind::Info)
    );
    assert!(app.settings.notice.contains("Api.Example.com:8443"));

    // Updating entry 1 without conflict updates only entry 1 and shows save result
    let _ = app.update(M::Settings(Event::TlsPassThrough(
        TlsPassThroughAction::Edit(1),
    )));
    let _ = app.update(M::Settings(Event::TlsPassThrough(
        TlsPassThroughAction::Input("Updated.example:9443".into()),
    )));
    let _ = app.update(M::Settings(Event::TlsPassThrough(
        TlsPassThroughAction::Add,
    )));
    assert_eq!(
        app.project.tls_passthrough,
        vec![
            "Demo.invalid:443",
            "Updated.example:9443",
            "Api.Example.com:8443"
        ]
    );
    assert!(app.settings.notice.contains("Updated.example:9443"));

    // Paste skips duplicates without replacing existing entries
    let _ = app.update(M::Settings(Event::TlsPassThrough(
        TlsPassThroughAction::Pasted(Some(
            "https://Pasted.example:443/a\ndemo.invalid:443\nbad:0".into(),
        )),
    )));
    assert_eq!(
        app.project.tls_passthrough,
        vec![
            "Demo.invalid:443",
            "Updated.example:9443",
            "Api.Example.com:8443",
            "Pasted.example:443"
        ]
    );
    assert!(app.settings.notice.contains("skipped 1 duplicate"));

    // Remove deletes only target entry and reports result
    let _ = app.update(M::Settings(Event::TlsPassThrough(
        TlsPassThroughAction::Remove(3),
    )));
    assert_eq!(
        app.project.tls_passthrough,
        vec![
            "Demo.invalid:443",
            "Updated.example:9443",
            "Api.Example.com:8443"
        ]
    );
    assert!(app.settings.notice.contains("Removed Pasted.example:443"));

    // Auto-add preference and project disk round-trip persistence
    let _ = app.update(M::Settings(Event::TlsPassThrough(
        TlsPassThroughAction::AutoAdd(true),
    )));
    assert!(app.project.tls_passthrough_auto_add);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tls-pt.osrust");
    app.project.create(&path).unwrap();
    let reopened = kibo::Project::load(&path).unwrap();
    assert_eq!(reopened.tls_passthrough, app.project.tls_passthrough);
    assert!(reopened.tls_passthrough_auto_add);
}

#[test]
fn logging_off_then_filter_separates_not_recorded_from_filter_hidden_and_scope_enable_applies_policy()
 {
    use crate::{
        Tab,
        settings::{Change, OutOfScopeAction},
        traffic::{Event as TrafficEvent, scope},
    };
    use kibo::core::history_filter::{ProxyLogging, Status};
    use kibo::core::scope::Rule;
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, TcpListener};

    let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut sock, _) = origin.accept().unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf);
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .unwrap();
        }
    });

    let mut app = App::default();
    app.go(Tab::Proxy, 1);
    let proxy_port = {
        let probe = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        probe.local_addr().unwrap().port()
    };
    app.settings.store.proxy.listeners[0].port = proxy_port;
    app.settings.store.proxy.listeners[0].redirect_host = "127.0.0.1".into();
    app.settings.store.proxy.listeners[0].redirect_port = origin_port;
    let _ = app.update(M::Settings(Event::Proxy(A::EnableListeners)));
    let bound = app.settings.running_ports().next().unwrap();

    // 1. Record A in RAM.
    let mut a = TcpStream::connect((Ipv4Addr::LOCALHOST, bound)).unwrap();
    write!(
        a,
        "GET http://example.test/a HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut raw = Vec::new();
    a.read_to_end(&mut raw).unwrap();
    let _ = app.collect_listener_history();
    assert_eq!(app.project.entries.len(), 1);

    // 2. Turn logging Off, receive B, then re-enable All.
    let _ = app.update(M::Settings(Event::ProxyLogging(ProxyLogging::Off)));
    let mut b = TcpStream::connect((Ipv4Addr::LOCALHOST, bound)).unwrap();
    write!(
        b,
        "GET http://example.test/b HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    raw.clear();
    b.read_to_end(&mut raw).unwrap();
    let _ = app.collect_listener_history();
    let _ = app.update(M::Settings(Event::ProxyLogging(ProxyLogging::All)));
    assert_eq!(app.project.entries.len(), 1);
    assert_eq!(app.project.entries[0].url.path(), "/a");

    // 3. Apply a view filter hiding 200 Success so A is hidden by view filter,
    // while B remains counted strictly as "not recorded".
    app.traffic.proxy_history.filter.hidden_status = vec![Status::Success];
    app.project.proxy_history = app.traffic.proxy_history.clone();
    let visible = app.filtered().len();
    assert_eq!(visible, 0);
    let counts = app.history_visibility_counts(visible);
    assert_eq!(counts.recorded, 1);
    assert_eq!(counts.visible, 0);
    assert_eq!(counts.hidden_by_filter, 1);
    assert_eq!(counts.not_recorded, 1);
    assert_eq!(counts.not_recorded_off, 1);
    assert_eq!(counts.not_recorded_out_of_scope, 0);
    assert_eq!(counts.not_recorded_capacity, 0);
    assert!(
        app.proxy_history_summary()
            .contains("1 not recorded (1 off, 0 out of scope, 0 capacity)")
    );
    drop(app.view());

    // 4. Re-enabling an existing disabled include rule honors OutOfScopeAction::Stop.
    let mut rule = Rule::from_prefix("https://app.test/", false, false).unwrap();
    rule.enabled = false;
    app.project.scope.put(None, rule).unwrap();
    let _ = app.update(M::Settings(Event::Change(Change::OutOfScopeAction(
        OutOfScopeAction::Stop,
    ))));
    let _ = app.update(M::Traffic(TrafficEvent::EditScope(scope::Action::Enabled(
        0, true,
    ))));
    assert_eq!(app.project.proxy_logging, ProxyLogging::InScope);

    server.join().unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn proxy_start_auto_activates_live_passive_scanner_and_audits_every_incoming_request() {
    use iced::futures::StreamExt;
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, TcpListener, TcpStream};

    let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        for idx in 0..2 {
            let (mut sock, _) = origin.accept().unwrap();
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf);
            let body = if idx == 0 {
                "<html><body>const key = \"AIzaSyD9xK2mP7qR4tV8wZ1cF5hJ3nL6bN0pQ2s\";</body></html>"
            } else {
                "<html><title>Index of /backup</title><body>listing</body></html>"
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nServer: DemoServer/3.2\r\nContent-Type: text/html\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Credentials: true\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).unwrap();
        }
    });

    let mut app = App::default();
    // Simulate passive scanner initially paused before Proxy starts.
    app.paused = true;
    app.tasks[0].paused = true;
    assert!(!app.live_passive_enabled());

    let proxy_port = {
        let probe = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        probe.local_addr().unwrap().port()
    };
    app.settings.store.proxy.listeners[0].port = proxy_port;
    app.settings.store.proxy.listeners[0].redirect_host = "127.0.0.1".into();
    app.settings.store.proxy.listeners[0].redirect_port = origin_port;

    let _ = app.update(M::Settings(Event::Proxy(A::EnableListeners)));
    let bound = app.settings.running_ports().next().unwrap();

    // Starting Proxy must automatically activate the live passive scanner.
    assert!(!app.paused);
    assert!(!app.tasks[0].paused);
    assert!(app.live_passive_enabled());

    async fn pump(app: &mut App, task: Task<M>) {
        if let Some(mut stream) = iced_runtime::task::into_stream(task) {
            while let Some(action) = stream.next().await {
                if let iced_runtime::Action::Output(msg) = action {
                    let _ = app.update(msg);
                }
            }
        }
    }

    // Request #1 through live Proxy -> triggers automatic passive scan (headers, CORS, banner, SecretFinder).
    let mut c1 = TcpStream::connect((Ipv4Addr::LOCALHOST, bound)).unwrap();
    write!(
        c1,
        "GET http://example.test/page1 HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut raw = Vec::new();
    c1.read_to_end(&mut raw).unwrap();
    let t1 = app.collect_listener_history();
    pump(&mut app, t1).await;

    assert_eq!(app.project.entries.len(), 1);
    assert!(
        app.project
            .issues
            .iter()
            .any(|i| i.title.contains("SecretFinder:")),
        "first proxied request must automatically produce SecretFinder passive finding: {:?}",
        app.project
            .issues
            .iter()
            .map(|i| &i.title)
            .collect::<Vec<_>>()
    );
    assert!(
        app.project
            .issues
            .iter()
            .any(|i| i.title.contains("Permissive CORS")),
        "first proxied request must automatically produce CORS passive finding"
    );
    assert_eq!(app.tasks[0].requests, 1);
    assert!(app.tasks[0].issues_found > 0);

    // Request #2 through live Proxy -> also automatically passive-scanned (directory listing).
    let mut c2 = TcpStream::connect((Ipv4Addr::LOCALHOST, bound)).unwrap();
    write!(
        c2,
        "GET http://example.test/backup/ HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    raw.clear();
    c2.read_to_end(&mut raw).unwrap();
    let t2 = app.collect_listener_history();
    pump(&mut app, t2).await;

    assert_eq!(app.project.entries.len(), 2);
    assert!(
        app.project
            .issues
            .iter()
            .any(|i| i.title.contains("Directory listing")),
        "second proxied request must automatically produce directory listing passive finding: {:?}",
        app.project
            .issues
            .iter()
            .map(|i| &i.title)
            .collect::<Vec<_>>()
    );
    assert_eq!(app.tasks[0].requests, 2);
    drop(app.view());

    server.join().unwrap();
}
