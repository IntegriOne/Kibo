# Architecture

Kibo is structured as a single-binary pure-Rust desktop application (`src/iced_ui/main.rs`) backed by modular library engines (`src/lib.rs`). All security, networking, memory, and agent logic resides in the library crate so it can be exercised cleanly by unit tests, integration tests, headless MCP mode, and isolated worker subprocesses.

---

## 1. Layered Design

```text
┌─────────────────────────────────────────────────────────────────────────┐
│                     Desktop UI Shell (iced 0.14)                        │
│  src/iced_ui/  — 15 tabs, dockable Chat, MCP panel                      │
└───────────────────────────────┬─────────────────────────────────────────┘
                                │
┌───────────────────────────────▼─────────────────────────────────────────┐
│                    Core & Engine Library (kibo)                         │
│  proxy/  repeater/  race/  intruder/  engine/  scanner/  target/        │
│  agents/ (providers, vault, runtime, orchestrator, tools, kibo/)        │
│  mcp/ (mcp_server, mcp_stdio, mcp_search, mcp_content)                  │
│  decoder/  comparer/  sequencer/  collaborator/  organizer/  reports/   │
└───────────────────────────────┬─────────────────────────────────────────┘
                                │
┌───────────────────────────────▼─────────────────────────────────────────┐
│              Isolated Subprocesses & Local Persistence                  │
│  kibo --type=intruder-worker   ·  Bubblewrap / AppContainer workers     │
│  kibo --mcp-stdio <project>    ·  ~/.kibo/ (vault, sessions.db, .kmem)  │
└─────────────────────────────────────────────────────────────────────────┘
```

### Multi-Process Entry Modes

`src/iced_ui/main.rs` uses a single executable (`kibo`) for multiple roles (similar to Chromium's `--type=...` model):

| Flag / Mode | Entry Point | Purpose |
|---|---|---|
| *(default)* | `iced` GUI | Full desktop workbench |
| `--type=intruder-worker` | `kibo::intruder::sandbox::maybe_run_worker_host()` | OS-isolated Intruder attack execution |
| `--mcp-stdio <project.osrust> [--allow-http]` | `maybe_run_mcp_stdio()` | Headless MCP JSON-RPC over stdin/stdout hydrated from a saved `.osrust` project |

---

## 2. Desktop UI Tabs (15)

Defined by `enum Tab` in `src/iced_ui/main.rs`:

1. `Dashboard` — Live activity, event log, and task overview
2. `Target` — Target scope rules, site map tree, and map diff
3. `Proxy` — Live HTTP/HTTPS & WebSocket listener, history table, intercept queue, match/replace
4. `Intruder` — Fuzzing & brute-force tabs, payload config, live sandbox results
5. `Repeater` — HTTP/1.1, HTTP/2, and WebSocket replay tabs + synchronized group sending
6. `Collaborator` — Offline review of previously recorded interaction logs
7. `Sequencer` — Token entropy and randomness analysis
8. `Decoder` — Encoding/decoding/hashing transforms (`codec`)
9. `Comparer` — Byte and text diffing
10. `Logger` — Workspace traffic/tool event log
11. `Organizer` — Saved items and triage annotations
12. [`Extensions`](extensions/README.md) — Session-only folder list and extension management UI
13. `Mcp` — Loopback MCP server configuration, bearer token, scope & active-HTTP controls
14. `Discover` — Content discovery and spidering UI
15. `Chat` — Dockable native AI agent & text chat workspace

---

## 3. Chat Sub-Tabs (14)

Defined by `enum Page` in `src/iced_ui/chat.rs`:

- **Primary bar:** `Chat`, `Sessions` (when wide sidebar is hidden), `Workflow` (`Goals`), `Tools` (`Context`), `Settings`, `Provider`
- **Overflow (`More`) menu:** `Orchestrator`, `Examples`, `Memory & skills` (`Library`), `Usage`, `Help`
- **Detail sub-pages:** `Tool permissions` (`Permissions` under `Help`), `Workflow help` (`WorkflowHelp` under `Workflow`), `Notes` (under `Library`)

The Chat tab can dock to the left side when agents send HTTP or WebSocket traffic to `Repeater` or `Intruder`, keeping the live tool panel visible on the right.

---

## 4. Library Module Map (`src/lib.rs`)

| Area | Modules |
|---|---|
| Core & Project | `core`, `target`, `har`, `items_xml`, `site_diff`, `engagement`, `gate`, `session`, `analysis`, `audit` |
| Proxy & Capture | `proxy` (`local_listener`, `certificate_authority`, `capture_db`, `archive_queue`, `match_replace_rule`, `proxy_rule`, `intercept_queue`) |
| Replay & Fuzzing | `repeater`, `race`, `intruder`, `websocket` |
| Scanning & Discovery | `engine`, `scanner`, `discovery`, `spider`, `csrf`, `clickjack`, `script` |
| Analysis & Reporting | `decoder` (`codec`), `comparer`, `sequencer`, `collaborator`, `oast`, `organizer`, `dashboard`, `report`, `reports` |
| AI Agents | `agents` (`providers`, `subscription`, `vault`, `runtime`, `orchestrator`, `tools`, `automation`, `blueprint`, `context`, `kibo`) |
| MCP Server | `mcp` (`mcp_server`, `mcp_stdio`, `mcp_search`, `mcp_content`) |
| Shared UI Helpers | `ui/*` (`app_icon`, `auto_backup`, `coalescer`, `convert`, `editor_keys`, `edt_watchdog`, `help_actions`, `issue_menu`, `pretty_print`, `recent_projects`, `state_io`) |

---

## 5. Vendored GUI Crates

`Cargo.toml` patches three `iced` crates locally via `[patch.crates-io]`:

- `vendor/iced_winit`
- `vendor/iced_renderer`
- `vendor/iced_tiny_skia`

This keeps desktop rendering, text sharpness, and cross-OS windowing deterministic under `--locked` builds.

---

## 6. Workspace Conventions

- **Edition & MSRV:** Rust `2024`, `rust-version = "1.100"`.
- **Release profile:** `strip = true`, `lto = "thin"`, `codegen-units = 1`.
- **Lints:** `[lints.clippy] all = "warn"`.
- **Zero-trust boundaries:** `Project::scope`, OS sandboxes, encrypted vault, and `wrap_untrusted_http_output` are enforced in Rust rather than relying on LLM prompts or UI hiding.
