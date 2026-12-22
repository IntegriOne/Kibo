//! Integration tests verifying that each Intruder attack executes in its own
//! OS-sandboxed subprocess (`kibo --type=intruder-worker`) with dedicated worker threads.

use kibo::{
    core::scope::Scope,
    intruder::intruder_tool::{AttackRun, AttackTab},
};
use std::{
    io::{Read, Write},
    net::{Shutdown, TcpListener, TcpStream},
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

fn read_http_head(stream: &mut TcpStream) -> String {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.windows(4).any(|w| w == b"\r\n\r\n") || raw.len() >= 16 * 1024 {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(1));
            }
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&raw).into_owned()
}

fn spawn_test_http_server(
    wait_for_concurrency: bool,
    delay: Duration,
) -> (
    u16,
    Arc<AtomicUsize>,
    Arc<AtomicUsize>,
    Arc<AtomicBool>,
    thread::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    listener.set_nonblocking(true).expect("set nonblocking");
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let in_flight = Arc::new(AtomicUsize::new(0));
    let max_in_flight = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));

    let hits_srv = Arc::clone(&hits);
    let in_flight_srv = Arc::clone(&in_flight);
    let max_srv = Arc::clone(&max_in_flight);
    let stop_srv = Arc::clone(&stop);
    let handle = thread::spawn(move || {
        let mut workers = Vec::new();
        while !stop_srv.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let hits_conn = Arc::clone(&hits_srv);
                    let in_flight_conn = Arc::clone(&in_flight_srv);
                    let max_conn = Arc::clone(&max_srv);
                    workers.push(thread::spawn(move || {
                        // On Windows, accepted sockets inherit non-blocking mode from the listener.
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let cur = in_flight_conn.fetch_add(1, Ordering::AcqRel) + 1;
                        max_conn.fetch_max(cur, Ordering::AcqRel);

                        let req = read_http_head(&mut stream);
                        let line = req.lines().next().unwrap_or("");

                        if wait_for_concurrency {
                            let wait_start = Instant::now();
                            while max_conn.load(Ordering::Acquire) < 2
                                && wait_start.elapsed() < Duration::from_secs(2)
                            {
                                thread::sleep(Duration::from_millis(5));
                            }
                        }
                        if !delay.is_zero() {
                            thread::sleep(delay);
                        }
                        hits_conn.fetch_add(1, Ordering::AcqRel);
                        let body = format!("ok:{line}");
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.flush();
                        let _ = stream.shutdown(Shutdown::Write);
                        in_flight_conn.fetch_sub(1, Ordering::AcqRel);
                    }));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        for w in workers {
            let _ = w.join();
        }
    });
    (port, hits, max_in_flight, stop, handle)
}

#[cfg(windows)]
fn assert_windows_low_integrity_and_job(pid: u32) {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::{
        Foundation::HANDLE,
        Security::{
            GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation,
            TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TokenIntegrityLevel,
        },
        System::{
            JobObjects::IsProcessInJob,
            Threading::{OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION},
        },
    };
    const SECURITY_MANDATORY_LOW_RID: u32 = 0x1000;

    // SAFETY: queries kernel token integrity & job membership of a live child PID.
    unsafe {
        let proc_raw = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        assert!(
            !proc_raw.is_null(),
            "OpenProcess failed for child PID {pid}"
        );
        let proc_handle = OwnedHandle::from_raw_handle(proc_raw);

        let mut in_job: i32 = 0;
        assert_ne!(
            IsProcessInJob(proc_handle.as_raw_handle(), null_mut(), &mut in_job),
            0,
            "IsProcessInJob failed"
        );
        assert_ne!(
            in_job, 0,
            "Intruder subprocess must be bound to a Job Object"
        );

        let mut tok_raw: HANDLE = null_mut();
        assert_ne!(
            OpenProcessToken(proc_handle.as_raw_handle(), TOKEN_QUERY, &mut tok_raw),
            0,
            "OpenProcessToken failed"
        );
        let token = OwnedHandle::from_raw_handle(tok_raw);

        let mut needed = 0u32;
        GetTokenInformation(
            token.as_raw_handle(),
            TokenIntegrityLevel,
            null_mut(),
            0,
            &mut needed,
        );
        assert!(needed > 0);
        let mut buf = vec![0u8; needed as usize];
        assert_ne!(
            GetTokenInformation(
                token.as_raw_handle(),
                TokenIntegrityLevel,
                buf.as_mut_ptr().cast(),
                needed,
                &mut needed,
            ),
            0
        );
        let label = &*buf.as_ptr().cast::<TOKEN_MANDATORY_LABEL>();
        let count_ptr = GetSidSubAuthorityCount(label.Label.Sid);
        assert!(!count_ptr.is_null() && *count_ptr > 0);
        let rid = *GetSidSubAuthority(label.Label.Sid, u32::from(*count_ptr - 1));
        assert!(
            rid <= SECURITY_MANDATORY_LOW_RID,
            "Expected Low integrity RID <= 0x1000, got {rid:#x}"
        );
        let _ = null::<u8>();
    }
}

#[test]
fn host_binary_refuses_unsandboxed_direct_launch() {
    let host = env!("CARGO_BIN_EXE_kibo");
    let status = Command::new(host)
        .arg(kibo::intruder::sandbox::WORKER_ARG)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("spawn intruder worker mode");
    assert!(
        !status.success(),
        "kibo --type=intruder-worker must refuse unsandboxed launch"
    );
}

#[test]
fn attack_runs_in_isolated_sandbox_subprocess_with_dedicated_concurrent_threads() {
    let expected_threads = kibo::intruder::sandbox::max_worker_threads();
    let expect_parallel = expected_threads >= 2;
    let (port, hits, max_in_flight, stop, srv) =
        spawn_test_http_server(expect_parallel, Duration::ZERO);

    let mut tab = AttackTab::new("sandbox-test");
    tab.target.url = format!("http://127.0.0.1:{port}");
    tab.options.baseline_request = false;
    tab.positions.text = format!(
        "GET /probe?p=§seed§ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    );
    tab.sync_positions();
    tab.payloads.sets[0].simple.items =
        vec!["one".into(), "two".into(), "three".into(), "four".into()];

    // Even when requesting 50 threads, the sandbox clamps worker threads to 1/4 of CPU threads (min 1).
    let spec = tab
        .build_job_spec(1, &[], Some(50), Scope::default(), false)
        .expect("job spec");
    let run = AttackRun::start_sandboxed(spec).expect("start sandboxed attack");

    let child_pid = run.sandbox_pid().expect("sandbox child pid");
    assert_ne!(child_pid, std::process::id());

    let deadline = Instant::now() + Duration::from_secs(15);
    let mut rows = Vec::new();
    while !run.sink.is_done() && Instant::now() < deadline {
        rows.extend(run.sink.drain());
        thread::sleep(Duration::from_millis(20));
    }
    rows.extend(run.sink.drain());

    stop.store(true, Ordering::Release);
    let _ = srv.join();

    assert!(run.sink.is_done(), "attack must complete within deadline");
    assert_eq!(run.sink.sandbox_error(), None);
    let meta = run.sandbox_meta().expect("sandbox attestation metadata");
    assert!(meta.isolated);
    assert_eq!(meta.pid, child_pid);
    assert_eq!(meta.worker_threads, expected_threads);
    if expect_parallel {
        assert!(
            max_in_flight.load(Ordering::Acquire) >= 2,
            "subprocess must run concurrent worker threads"
        );
    }
    assert_eq!(run.sink.total(), 4);
    assert_eq!(rows.len(), 4);
    assert_eq!(hits.load(Ordering::Acquire), 4);
    for row in &rows {
        assert_eq!(row.status, 200);
        let resp = row.response.as_ref().expect("stored response");
        let text = String::from_utf8_lossy(resp.raw());
        let payload = row.payload.as_deref().unwrap_or("");
        assert!(text.contains(&format!("ok:GET /probe?p={payload}")));
    }
}

#[test]
fn multiple_attacks_use_distinct_subprocesses_and_respect_pause_resume_stop() {
    let (port, hits, _max_in_flight, stop, srv) =
        spawn_test_http_server(false, Duration::from_millis(25));

    let make_spec = |num: usize, items: Vec<String>, start_paused: bool| {
        let mut tab = AttackTab::new(num.to_string());
        tab.target.url = format!("http://127.0.0.1:{port}");
        tab.options.baseline_request = false;
        tab.positions.text =
            format!("GET /?k=§v§ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
        tab.sync_positions();
        tab.payloads.sets[0].simple.items = items;
        tab.build_job_spec(num, &[], Some(2), Scope::default(), start_paused)
            .expect("job spec")
    };

    // Launch two concurrent attacks, with attack 1 starting paused.
    let spec1 = make_spec(1, (0..30).map(|i| format!("p{i}")).collect(), true);
    let spec2 = make_spec(2, vec!["fast1".into(), "fast2".into()], false);

    let run1 = AttackRun::start_sandboxed(spec1).expect("start run 1");
    let run2 = AttackRun::start_sandboxed(spec2).expect("start run 2");

    let pid1 = run1.sandbox_pid().expect("pid1");
    let pid2 = run2.sandbox_pid().expect("pid2");
    assert_ne!(pid1, pid2);
    assert_ne!(pid1, std::process::id());
    assert_ne!(pid2, std::process::id());

    #[cfg(windows)]
    assert_windows_low_integrity_and_job(pid1);

    // Wait for attack 2 to finish while attack 1 stays paused (only attack 2's 2 hits).
    let deadline = Instant::now() + Duration::from_secs(10);
    while !run2.sink.is_done() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(run2.sink.is_done());
    assert_eq!(run2.sink.drain().len(), 2);
    assert!(!run1.sink.is_done());
    assert_eq!(hits.load(Ordering::Acquire), 2);

    // Resume attack 1 briefly, then stop it early over sandbox IPC.
    run1.set_paused(false);
    let resume_deadline = Instant::now() + Duration::from_secs(10);
    while hits.load(Ordering::Acquire) < 4 && Instant::now() < resume_deadline {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(hits.load(Ordering::Acquire) >= 4);

    run1.stop();
    let stop_deadline = Instant::now() + Duration::from_secs(5);
    while !run1.sink.is_done() && Instant::now() < stop_deadline {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(run1.sink.is_done());
    assert!(run1.sink.completed() < 30);

    stop.store(true, Ordering::Release);
    let _ = srv.join();
}

#[test]
fn sandbox_auto_pause_options_and_prefers_h2_execute_in_subprocess() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    listener.set_nonblocking(true).expect("set nonblocking");
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let hits_srv = Arc::clone(&hits);
    let stop_srv = Arc::clone(&stop);

    let srv = thread::spawn(move || {
        let mut workers = Vec::new();
        while !stop_srv.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let hits_conn = Arc::clone(&hits_srv);
                    workers.push(thread::spawn(move || {
                        // On Windows, accepted sockets inherit non-blocking mode from the listener.
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let req = read_http_head(&mut stream);
                        let line = req.lines().next().unwrap_or("");
                        let idx = hits_conn.fetch_add(1, Ordering::AcqRel);
                        let body = if line.contains("p=trigger") {
                            "TRIGGER_PAUSE"
                        } else {
                            "ok"
                        };
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}:{idx}",
                            body.len() + idx.to_string().len() + 1
                        );
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.flush();
                        let _ = stream.shutdown(Shutdown::Write);
                    }));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        for w in workers {
            let _ = w.join();
        }
    });

    // Build an attack with prefers_h2=true (ScopedH2AttackTransport with HTTP/1 fallback),
    // auto_pause on "TRIGGER_PAUSE", single worker thread (for deterministic ordering before pause),
    // store_requests=false, store_responses=true, and store_full_payloads=true.
    let mut tab = AttackTab::new("1");
    tab.target.url = format!("http://127.0.0.1:{port}");
    tab.positions.text = format!(
        "GET /item?p=§base§ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    );
    tab.sync_positions();
    let long_payload = "z".repeat(140);
    tab.payloads.sets[0].simple.items = vec!["trigger".into(), long_payload.clone()];
    tab.options.baseline_request = false;
    tab.options.store_requests = false;
    tab.options.store_responses = true;
    tab.options.store_full_payloads = true;
    tab.options.auto_pause = true;
    tab.options.pause_expressions = vec!["TRIGGER_PAUSE".into()];
    tab.options.h2_override = true;
    tab.options.h2_default = true;

    let spec = tab
        .build_job_spec(1, &[], Some(1), Scope::default(), false)
        .expect("job spec");
    assert!(spec.prefers_h2);
    assert_eq!(spec.effective_threads(), 1);
    assert_eq!(spec.build_engine().payloads_per_set[0].len(), 2);

    let run = AttackRun::start_sandboxed(spec).expect("start sandboxed attack");
    let deadline = Instant::now() + Duration::from_secs(10);
    while run.sink.auto_paused_at().is_none() && !run.sink.is_done() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        run.sink.take_auto_paused_at(),
        Some(1),
        "auto_pause must trigger on request 1 in subprocess"
    );
    assert!(!run.sink.is_done());

    // Resume via sandbox IPC and verify completion + AttackOptions fidelity.
    run.set_paused(false);
    let done_deadline = Instant::now() + Duration::from_secs(10);
    let mut rows = Vec::new();
    while !run.sink.is_done() && Instant::now() < done_deadline {
        rows.extend(run.sink.drain());
        thread::sleep(Duration::from_millis(20));
    }
    rows.extend(run.sink.drain());

    stop.store(true, Ordering::Release);
    let _ = srv.join();

    assert!(run.sink.is_done());
    assert_eq!(run.sink.sandbox_error(), None);
    assert_eq!(rows.len(), 2);
    assert_eq!(hits.load(Ordering::Acquire), 2);
    assert!(
        rows.iter().all(|r| r.request.is_none()),
        "store_requests=false must omit raw request"
    );
    assert!(
        rows.iter().all(|r| r.response.is_some()),
        "store_responses=true must keep responses"
    );
    assert!(
        rows.iter()
            .any(|r| r.payload.as_deref() == Some(long_payload.as_str())),
        "store_full_payloads=true must preserve full 140-char payload without truncation"
    );
}
