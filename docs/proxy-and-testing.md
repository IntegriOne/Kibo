# Proxy Listener & Security Testing Engines

This document covers Kibo's core network interception, replay, race, fuzzing, scanning, and utility engines.

---

## 1. HTTP/HTTPS & WebSocket Proxy (`src/proxy/`)

The local listener lives in `src/proxy/local_listener/` and supports **HTTP/1.1**, **HTTP/2**, and **WebSocket** traffic:

- **Identity & CA (`identity.rs`, `custom.rs`):** Generates a local proxy root Certificate Authority (`rcgen`, `x509-parser`, `p12-keystore`), computes SPKI fingerprints (`spki_fingerprint_der`), supports importing custom certificates (`CustomCertificate`), and writes CA files under `default_ca_dir()`.
- **Live History (`history.rs`):** Assigns monotonically increasing `TransactionId`s, records `HistorySkips` / `PolicySkips`, and exposes `ListenerActivity` metrics to the Dashboard and Logger.
- **Intercept Queue (`intercept.rs`):** Holds matching HTTP requests/responses and WebSocket frames (`WebSocketReview`, `WebSocketFrameKind`) for `Decision` actions (forward/drop/modify).
- **Rules & Modifiers (`modifiers.rs`, `match_replace_rule/`, `proxy_rule/`):** Applies live match/replace rules across request/response start lines, headers, and bodies without restarting the listener.
- **Live WebSocket Tracking (`websocket.rs`):** Maintains `LiveProxySocketInfo`, `LiveProxyFrame`, and `LiveProxySocketHandle` (`live_websockets()`, `find_live_websocket(id)`) so Repeater and agents can inspect frames by direction, opcode, and UTF-8/Base64/Latin1 encoding.
- **Settings Export/Import (`rust_settings.rs`):** Serializes and validates proxy interception options alongside `.osrust` projects.
- **Persistence & Interop:** `capture_db.rs`, `archive_queue/`, `har` import/export, and `items_xml`.

---

## 2. Repeater & Synchronized Group Send (`src/repeater/`, `src/race/`)

### Repeater Tabs
- Supports **HTTP/1.1**, **HTTP/2**, and **WebSocket** tabs (`http_engine.rs`, `web_socket_tab.rs`, `ws_client.rs`).
- **Tab numbering contract:** UI tabs and agent tools (`edit_repeater_request`, `send_repeater_http`, `send_repeater_websocket`, `create_repeater_group`) strictly use **1-based `info.number`**, never 0-based slice indices.
- Each send captures raw request/response bytes, ALPN protocol (`http2`), `elapsed_ms`, `first_byte_ms`, redirect count, and appends to tab history and `project.entries`.

### Synchronized Group Send / Single-Packet
- Groups are created via `DraftGroup.id` (1-based) and executed with `src/race/` primitives:
  - `single_packet_h2.rs` — HTTP/2 single-packet release
  - `last_byte_release.rs` — Last-byte synchronization for HTTP/1.1
  - `batch_sender.rs` / `rendezvous.rs` / `start_together.rs` — Parallel barrier-synchronized dispatch (`SendMode::Parallel`)
- Exposed to AI agents via `create_repeater_group([tab_ids])` and `send_group_single_packet(group_id)`.

---

## 3. OS-Sandboxed Intruder (`src/intruder/`)

Live Intruder attacks execute inside a dedicated short-lived subprocess:

```text
kibo (desktop) ──IPC──▶ kibo --type=intruder-worker (sandboxed subprocess)
```

- **Isolation (`sandbox.rs`):** Minimal inherited handles, bounded worker threads (`max_worker_threads()`), memory caps, no child-process creation, and OS write containment while keeping outbound TCP/TLS/DNS access to targets.
- **Attack Types (`attack_type.rs`):** `Sniper`, `Battering Ram`, `Pitchfork`, `Cluster Bomb`.
- **Payload Generators:** `simple_list`, `numbers`, `brute_forcer`, `custom_iterator`, `dates`, `runtime_file`, `character_blocks`, `character_frobber`, `case_substitution`, `character_substitution`, `bit_flipper`, `null_payloads`.
- **Processors & Rules:** `payload_processor.rs`, `payload_rules.rs`, and built-in SQLi wordlists (`src/intruder/sqli/`).
- **Analysis & Baseline:** Optional baseline request is always row `request: 0`. Results include status, length/time deltas, `response_grep.rs` match/extract columns, and `attack_filter.rs`.
- **Stability:** Each Intruder tab uses a stable 1-based `Sheet.number`.

---

## 4. Scanner, Passive Engine & Discovery (`src/engine/`, `src/scanner/`, `src/discovery/`, `src/spider/`)

- **Passive Engine (`src/engine/`):** `live_passive_scanner.rs` and `engine/checks/` inspect captured HTTP responses with zero extra network I/O.
- **Active Scan Orchestration (`src/scanner/`, `engine/rust_scanner.rs`):** Scan configs, session/auth guards (`engine_login.rs`, `login_flow.rs`, `scan_auth.rs`, `session_guard.rs`), loop checks, crawl watching, and alert/rule feeds.
- **Discovery & Spidering (`src/discovery/`, `src/spider/`):** Content discovery and link extraction integrated into the `Discover` tab.

---

## 5. Additional Workbench Tools

| Tool | Module | Capability |
|---|---|---|
| `Target` | `src/target/`, `src/site_diff.rs` | Scope include/exclude rules, site map tree, and cross-capture diff |
| `Collaborator` | `src/collaborator/` | **Offline** review of previously recorded interaction logs (no hosted callback server) |
| `Sequencer` | `src/sequencer/` | Entropy & randomness inspection of tokens |
| `Decoder` | `src/decoder/` (`codec`) | Multi-step encoding, decoding, and hashing |
| `Comparer` | `src/comparer/` | Word/byte diffing across responses |
| `Organizer` | `src/organizer/` | Saved triage items with annotations |
| `CSRF` / `Clickjack` | `src/csrf/`, `src/clickjack/` | Helper generators and checks |
| `Reports` | `src/report/`, `src/reports/` | Issue wizard and HTML/JSON/XML/HAR export |
