//! Zero-dependency runtime engine benchmark suite covering Kibo's 8 core engines:
//!   listener, proxy, repeater, intruder, sequencer, decoder, agents
//!   (plus comparer diff engine).
//!
//! Build & run (without needing the desktop GUI binary):
//!   cargo bench --lib --bench runtime_engines
//!   cargo bench --bench runtime_engines -- sequencer

use kibo::{
    agents::kibo::{
        budget::{KiboBudget, lookup_model_price},
        facts::KiboProvenance,
        target_graph::{TargetGraph, TraceDirection},
        target_memory::{TargetMemory, load_or_create_target, save_target},
        web_assets::extract_html_scripts,
        web_index::{search_index, sync_manifest_to_index},
        web_memory::{WebManifest, extract_js_from_exchange, record_exchange, save_manifest},
    },
    comparer::diff::{Mode, compare},
    core::{http_message::HttpMessage, http_mode::HttpMode, http_service::HttpService},
    decoder::{Codec, transform},
    intruder::{numbers_generator::NumbersGenerator, payload_generator::PayloadGenerator},
    proxy::memory_guard::{compress_bytes, decompress_bytes},
    repeater::{
        http_engine::{CancelToken, H1ConnectionPool, H2ConnectionPool, prepare_request, send_request_with_pools},
        settings::RepeaterSettings,
    },
    sequencer::sequencer_tool::{Options as SeqOptions, analyse as seq_analyse},
};
use std::{
    collections::BTreeMap,
    hint::black_box,
    io::{Read, Write},
    net::TcpListener,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

#[derive(Debug)]
struct BenchRow {
    name: &'static str,
    iters: usize,
    median: Duration,
    p95: Duration,
    bytes_per_iter: Option<usize>,
}

impl BenchRow {
    fn ops_per_sec(&self) -> f64 {
        let secs = self.median.as_secs_f64();
        if secs > 0.0 { 1.0 / secs } else { 0.0 }
    }

    fn mib_per_sec(&self) -> Option<f64> {
        let bytes = self.bytes_per_iter?;
        let secs = self.median.as_secs_f64();
        if secs > 0.0 {
            Some((bytes as f64 / (1024.0 * 1024.0)) / secs)
        } else {
            None
        }
    }
}

fn fmt_duration(d: Duration) -> String {
    let nanos = d.as_nanos();
    if nanos < 1_000 {
        format!("{nanos} ns")
    } else if nanos < 1_000_000 {
        format!("{:.2} us", d.as_secs_f64() * 1_000_000.0)
    } else if nanos < 1_000_000_000 {
        format!("{:.2} ms", d.as_secs_f64() * 1_000.0)
    } else {
        format!("{:.3} s", d.as_secs_f64())
    }
}

fn run_bench<F>(
    name: &'static str,
    warmup: usize,
    iters: usize,
    bytes_per_iter: Option<usize>,
    filter: Option<&str>,
    mut f: F,
) -> Option<BenchRow>
where
    F: FnMut(),
{
    if let Some(pat) = filter
        && !name.contains(pat)
    {
        return None;
    }
    for _ in 0..warmup {
        f();
    }
    let mut samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let start = Instant::now();
        f();
        samples.push(start.elapsed());
    }
    samples.sort_unstable();
    let median = samples[samples.len() / 2];
    let p95_idx = ((samples.len() as f64 * 0.95).ceil() as usize)
        .saturating_sub(1)
        .min(samples.len() - 1);
    let p95 = samples[p95_idx];
    let row = BenchRow {
        name,
        iters,
        median,
        p95,
        bytes_per_iter,
    };
    let throughput = row
        .mib_per_sec()
        .map(|m| format!("{m:>8.1} MiB/s"))
        .unwrap_or_else(|| "           -".to_owned());
    println!(
        "{:<46} {:>6} {:>10} {:>10} {:>12.0}/s {}",
        row.name,
        row.iters,
        fmt_duration(row.median),
        fmt_duration(row.p95),
        row.ops_per_sec(),
        throughput
    );
    Some(row)
}

fn make_json_payload(target_bytes: usize) -> Vec<u8> {
    let mut out = String::with_capacity(target_bytes + 128);
    out.push_str(r#"{"items":["#);
    let mut i = 0usize;
    while out.len() < target_bytes {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            r#"{{"id":{i},"user":"alice_{i}","role":"member","endpoint":"/api/v1/orders/{i}","status":"ok"}}"#
        ));
        i += 1;
    }
    out.push_str("]}");
    out.into_bytes()
}

fn make_http_response(body: &[u8]) -> Vec<u8> {
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nX-Request-Id: req-9f8e7d6c\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    let mut raw = Vec::with_capacity(head.len() + body.len());
    raw.extend_from_slice(head.as_bytes());
    raw.extend_from_slice(body);
    raw
}

fn make_html_page(scripts: usize) -> String {
    let mut html = String::with_capacity(scripts * 120 + 256);
    html.push_str("<!doctype html><html><head><title>Bench</title>");
    for i in 0..scripts {
        html.push_str(&format!(
            r#"<link rel="modulepreload" href="/_next/static/chunks/chunk-{i}.js">"#
        ));
        html.push_str(&format!(r#"<script src="/assets/app-{i}.js"></script>"#));
    }
    html.push_str("</head><body>");
    for i in 0..5 {
        html.push_str(&format!(
            r#"<script>window.__DATA_{i} = {{ api: "/api/v1/items/{i}", active: true }};</script>"#
        ));
    }
    html.push_str("</body></html>");
    html
}

fn build_populated_graph(nodes: usize) -> TargetGraph {
    let mut graph = TargetGraph::default();
    let prov = KiboProvenance {
        worker: "bench".into(),
        tool: Some("runtime_engines".into()),
        intent_id: None,
        recorded_at: 100,
    };
    for i in 0..nodes {
        let ep = format!("GET /api/v1/resource/{i}");
        let (ep_id, _) = graph
            .upsert_node("endpoint", &ep, Some(&ep), BTreeMap::new(), Some(prov.clone()), 100)
            .expect("upsert endpoint");
        let bc = format!("idor_{}", i % 10);
        let (bc_id, _) = graph
            .upsert_node("bug_class", &bc, Some(&bc), BTreeMap::new(), Some(prov.clone()), 100)
            .expect("upsert bug_class");
        let _ = graph
            .upsert_edge(&ep_id, &bc_id, "TESTS", BTreeMap::new(), 100)
            .expect("upsert edge");
    }
    graph
}

fn start_echo_server() -> Result<(u16, Arc<AtomicBool>, thread::JoinHandle<()>), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    listener.set_nonblocking(true)?;
    let stop = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&stop);
    let handle = thread::spawn(move || {
        let mut buf = [0u8; 4096];
        let body = b"{\"ok\":true}";
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: keep-alive\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        while !flag.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                    let _ = stream.set_nodelay(true);
                    while !flag.load(Ordering::Relaxed) {
                        match stream.read(&mut buf) {
                            Ok(0) => break,
                            Ok(_) => {
                                if stream.write_all(reply.as_bytes()).is_err()
                                    || stream.write_all(body).is_err()
                                {
                                    break;
                                }
                            }
                            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                thread::sleep(Duration::from_millis(1));
                            }
                            Err(_) => break,
                        }
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(1));
                }
                Err(_) => break,
            }
        }
    });
    Ok((port, stop, handle))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let quick = args.iter().any(|a| a == "--quick");
    let filter = args
        .iter()
        .find(|a| !a.starts_with('-') && a.as_str() != "--bench")
        .map(String::as_str);

    let scale = |full: usize, fast: usize| if quick { fast } else { full };

    println!(
        "Kibo Runtime Engine Benchmarks ({})",
        if quick { "quick" } else { "full" }
    );
    println!(
        "{:<46} {:>6} {:>10} {:>10} {:>14} {:>12}",
        "Benchmark", "Iters", "Median", "p95", "Throughput", "Bandwidth"
    );
    println!("{}", "-".repeat(106));

    // --- 1. Listener & Proxy Runtime ---
    let (echo_port, echo_stop, echo_handle) = start_echo_server()?;
    run_bench(
        "listener/localhost_tcp_http1_roundtrip",
        5,
        scale(50, 10),
        None,
        filter,
        || {
            let mut s = std::net::TcpStream::connect(("127.0.0.1", echo_port)).expect("connect");
            let _ = s.set_nodelay(true);
            s.write_all(b"GET /ping HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                .expect("write");
            let mut resp = [0u8; 512];
            let n = s.read(&mut resp).expect("read");
            black_box(&resp[..n]);
        },
    );

    let json_64k = make_json_payload(64 * 1024);
    let lz4_64k = compress_bytes(&json_64k).ok_or("expected 64 KiB JSON to compress")?;
    let raw_http = make_http_response(&json_64k);

    run_bench(
        "proxy/memory_guard/compress_64k_json",
        10,
        scale(200, 30),
        Some(json_64k.len()),
        filter,
        || {
            black_box(compress_bytes(black_box(&json_64k)));
        },
    );
    run_bench(
        "proxy/memory_guard/decompress_64k_json",
        10,
        scale(300, 40),
        Some(json_64k.len()),
        filter,
        || {
            black_box(decompress_bytes(black_box(&lz4_64k), 1024 * 1024));
        },
    );
    run_bench(
        "proxy/http_message/parse_headers_and_body",
        20,
        scale(500, 50),
        Some(raw_http.len()),
        filter,
        || {
            let msg = HttpMessage::new(black_box(raw_http.clone()));
            black_box(msg.body_offset());
            black_box(msg.header("content-type"));
            black_box(msg.body().len());
        },
    );
    run_bench(
        "proxy/http_message/set_header_and_len",
        10,
        scale(300, 40),
        Some(raw_http.len()),
        filter,
        || {
            let mut msg = HttpMessage::new(black_box(raw_http.clone()));
            msg.set_header("X-Bench", "1");
            msg.update_content_length();
            black_box(msg.len());
        },
    );

    // --- 2. Repeater Engine ---
    let rep_raw = format!(
        "GET /api/ping HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\nUser-Agent: kibo-bench\r\nConnection: keep-alive\r\n\r\n"
    )
    .into_bytes();
    let rep_service = HttpService::new("127.0.0.1", echo_port, false);
    run_bench(
        "repeater/prepare_request_http1",
        20,
        scale(500, 50),
        Some(rep_raw.len()),
        filter,
        || {
            let p = prepare_request(
                black_box(&rep_raw),
                rep_service.clone(),
                HttpMode::Http1,
                false,
                RepeaterSettings::default(),
                None,
                Vec::new(),
            );
            black_box(p.request.len());
        },
    );
    let h1_pool = H1ConnectionPool::default();
    let h2_pool = H2ConnectionPool::default();
    let cancel = CancelToken::new();
    let rep_prepared = prepare_request(
        &rep_raw,
        rep_service,
        HttpMode::Http1,
        false,
        RepeaterSettings::default(),
        None,
        Vec::new(),
    );
    run_bench(
        "repeater/http1_pool_roundtrip_localhost",
        3,
        scale(30, 8),
        None,
        filter,
        || {
            let res = send_request_with_pools(
                &rep_prepared,
                &cancel,
                Some(&h1_pool),
                Some(&h2_pool),
                true,
                None,
            )
            .expect("repeater send");
            black_box(res.response.len());
        },
    );

    echo_stop.store(true, Ordering::Relaxed);
    let _ = echo_handle.join();

    // --- 3. Intruder Engine ---
    run_bench(
        "intruder/numbers_gen_10k",
        5,
        scale(60, 10),
        None,
        filter,
        || {
            let generator = NumbersGenerator {
                from_text: "1".into(),
                to_text: "10000".into(),
                step_text: "1".into(),
                random: false,
                hex: false,
            };
            black_box(generator.generate().len());
        },
    );

    // --- 4. Sequencer Engine ---
    let seq_tokens: Vec<Arc<str>> = (0..200u64)
        .map(|i| {
            let v = i
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            Arc::from(format!("{v:016x}"))
        })
        .collect();
    let seq_opts = SeqOptions::default();
    let seq_stop = AtomicBool::new(false);
    run_bench(
        "sequencer/analyse_200_hex_tokens",
        2,
        scale(15, 4),
        None,
        filter,
        || {
            let report = seq_analyse(black_box(&seq_tokens), &seq_opts, &seq_stop);
            black_box(report.is_ok());
        },
    );

    // --- 5. Decoder / Codec Engine ---
    let payload_16k = make_json_payload(16 * 1024);
    for (label, codec) in [
        ("decoder/base64_roundtrip_16k", Codec::Base64),
        ("decoder/url_roundtrip_16k", Codec::Url),
        ("decoder/lz4_roundtrip_16k", Codec::Lz4),
        ("decoder/gzip_roundtrip_16k", Codec::Gzip),
        ("decoder/brotli_roundtrip_16k", Codec::Brotli),
    ] {
        let iters = if codec == Codec::Brotli {
            scale(20, 5)
        } else {
            scale(80, 15)
        };
        run_bench(label, 3, iters, Some(payload_16k.len()), filter, || {
            let enc = transform(codec, true, black_box(&payload_16k)).expect("encode");
            let dec = transform(codec, false, black_box(&enc)).expect("decode");
            black_box(dec);
        });
    }

    // --- 6. Comparer Diff Engine ---
    let diff_a = make_json_payload(8 * 1024);
    let mut diff_b = diff_a.clone();
    let diff_len = diff_b.len();
    if diff_len > 200 {
        diff_b[100..112].copy_from_slice(b"MODIFIED_VAL");
        diff_b[diff_len - 60..diff_len - 50].copy_from_slice(b"CHANGED_99");
    }
    run_bench(
        "comparer/words_diff_8k",
        5,
        scale(50, 10),
        Some(diff_a.len()),
        filter,
        || {
            black_box(compare(black_box(&diff_a), black_box(&diff_b), Mode::Words));
        },
    );
    run_bench(
        "comparer/bytes_diff_8k",
        5,
        scale(50, 10),
        Some(diff_a.len()),
        filter,
        || {
            black_box(compare(black_box(&diff_a), black_box(&diff_b), Mode::Bytes));
        },
    );

    // --- 7. Agents (Target Graph, LZ4 Target Memory, Web Memory, SQLite FTS5, Budget) ---
    run_bench(
        "agents/target_graph/upsert_500_nodes",
        2,
        scale(20, 5),
        None,
        filter,
        || {
            black_box(build_populated_graph(500));
        },
    );
    let graph_500 = build_populated_graph(500);
    run_bench(
        "agents/target_graph/trace_bfs_depth3",
        10,
        scale(150, 20),
        None,
        filter,
        || {
            black_box(graph_500.trace(
                "endpoint:GET /api/v1/resource/0",
                3,
                TraceDirection::Both,
                &[],
                100,
            ));
        },
    );

    let tm_dir = tempfile::tempdir()?;
    let mut tm = TargetMemory::new("bench.example.com")?;
    tm.graph = build_populated_graph(200);
    run_bench(
        "agents/target_memory/lz4_save_load",
        3,
        scale(30, 8),
        None,
        filter,
        || {
            save_target(tm_dir.path(), &tm).expect("save kmem");
            let loaded =
                load_or_create_target(tm_dir.path(), "bench.example.com").expect("load kmem");
            black_box(loaded.graph.nodes.len());
        },
    );

    let html = make_html_page(25);
    run_bench(
        "agents/web_assets/extract_html_25_scripts",
        10,
        scale(100, 20),
        Some(html.len()),
        filter,
        || {
            black_box(extract_html_scripts(
                black_box(&html),
                "https://bench.example.com/app",
                "bench.example.com",
            ));
        },
    );

    let web_dir = tempfile::tempdir()?;
    let web_root = web_dir.path();
    let req_bytes = b"GET /app HTTP/1.1\r\nHost: bench.example.com\r\n\r\n";
    let resp_bytes = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{html}",
        html.len()
    )
    .into_bytes();
    let mut wm = WebManifest::new("bench.example.com", 100)?;
    let (eid, _, _) = record_exchange(
        web_root,
        &mut wm,
        "proxy_history",
        "bench:1",
        "GET",
        "https://bench.example.com/app",
        Some(200),
        req_bytes,
        Some(&resp_bytes),
        100,
    )?;
    extract_js_from_exchange(web_root, &mut wm, eid.ok_or("missing exchange id")?, false, 100)?;
    save_manifest(web_root, &mut wm)?;

    run_bench(
        "agents/web_index/sync_unchanged_and_fts5",
        5,
        scale(60, 10),
        None,
        filter,
        || {
            let sync = sync_manifest_to_index(web_root, &wm, false).expect("sync unchanged");
            let hits = search_index(
                web_root,
                Some("bench.example.com"),
                "inline-script",
                Some("asset"),
                false,
                25,
                None,
            )
            .expect("fts5 search");
            black_box((sync.generation, hits));
        },
    );

    let mut budget = KiboBudget::new(1_000).with_spend_limit_usd(10.0);
    budget.consume_cost_usage("gpt-5-mini-2026-01", 10_000, 2_000, 1_500, None);
    run_bench(
        "agents/budget/price_lookup_and_admit",
        20,
        scale(1_000, 100),
        None,
        filter,
        || {
            black_box(lookup_model_price(black_box("gpt-5-mini-2026-01-15")));
            black_box(budget.admit(1_010).is_ok());
        },
    );

    Ok(())
}
