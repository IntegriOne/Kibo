# Kibo Roadmap

This roadmap tracks what is **actually implemented in the repository today** alongside planned next steps. All completed items reflect verified code in `src/`, `tests/`, and `tools/`.

---

## Completed Milestones

### 1. Proxy Listener & Core Security Workbench ✅
- [x] Pure-Rust `iced 0.14` desktop workbench covering core security tabs (`Dashboard`, `Target`, `Proxy`, `Intruder`, `Repeater`, `Collaborator`, `Sequencer`, `Decoder`, `Comparer`, `Logger`, `Organizer`, `Mcp`, `Discover`, `Chat`).
- [x] Local HTTP/1.1, HTTP/2, and WebSocket MITM listener (`src/proxy/local_listener/`) with local CA generation (`rcgen`), custom cert loading, SPKI fingerprinting, upstream proxy chaining, and live WebSocket socket tracking.
- [x] Intercept queue, match/replace rules, response modifiers, project scope rules, HAR import/export, and archive queue.
- [x] Repeater with HTTP/1.1, HTTP/2, and WebSocket tabs (1-based UI numbering) and synchronized group send (`SinglePacketH2` / `LastByteRelease` / `SendMode::Parallel`).
- [x] OS-sandboxed Intruder (`kibo --type=intruder-worker`) supporting Sniper, Battering Ram, Pitchfork, Cluster Bomb, payload generators/processors, SQLi wordlists, grep match/extract, and baseline `#0` deltas.
- [x] Passive & active scan engine (`src/engine/`, `src/scanner/`), Decoder (`codec`), Comparer, Sequencer, Organizer, Discover/Spider, and reporting (HTML/JSON/XML/HAR).
- [x] Offline Collaborator log reviewer (`src/collaborator/`).

### 2. Native AI Agents, Orchestrator & Memory ✅
- [x] 7 provider integrations (`OpenAI`, `Anthropic`, `GLM / Z.ai`, `DeepSeek`, `Custom API`, `Codex` CLI, `Claude` CLI) with persistent per-provider/per-endpoint config (`provider_store.rs`).
- [x] Encrypted API key vault (`ChaCha20-Poly1305` under owner-only `vault.key` via `Zeroizing<String>`).
- [x] **27 live internal tools** (`src/agents/tools.rs`): 7 memory, 4 proxy, 5 repeater, 2 group/single-packet, and 9 intruder tools (`SUBAGENT_READONLY_SPECS` = 13).
- [x] Orchestrator & dynamic model routing (`src/agents/orchestrator.rs`): `Orchestrator`/`Easy`/`Medium`/`Complex` roles, adaptive reasoning per model, pricing metadata, `OrchestratorPhase` (`Full`, `ReconPassive`, `ReconWithFetch`, `Testing`, `DiscoveryExpansion`), `ReconStage` 1–6, `ReconProgress`, `TestingProgress`, and `DeadEndReason`.
- [x] Hardened `PhaseLoopGuard`: dry-run-safe `fetch_web_assets`, scoped `seen_calls` invalidation, `sync_index` non-reset, `stagnant_fetch_rounds` detection, `#fragment`-normalized bootloader URL tracking, and `record_test` settlement enforcement.
- [x] Global LZ4-compressed per-target memory (`.kmem.lz4`) with knowledge graph, test-coverage matrix, provenance, and secret rejection.
- [x] Project-scoped Web Memory (`web_memory.rs`), SQLite FTS5/BM25 metadata index (`web_index.rs`) with freshness digests and strict error propagation, and static JavaScript AST call graph (`js_call_graph.rs`: `js_symbols`, `callers`, `callees`, `js_trace`).
- [x] Click-to-resume SQLite session store (`sessions.db`) with secret redaction, `legacy_key` + `deleted_legacy` tombstone migration from `chats.json`, `/clear` boundary persistence, and `Ask First` consent reset on resume.
- [x] Dedicated English **`Examples`** sub-tab in Chat with live Target URL substitution, `Copy`, and `Use in chat` (review before send).
- [x] Untrusted output framing (`wrap_untrusted_http_output`) across active HTTP/WS/JS/Repeater/Intruder object-returning tools.

### 3. Built-in MCP Server ✅
- [x] **Local MCP server** with a runtime tool catalog, automatic startup on the saved port for text conversions, and authenticated project access.
- [x] `DesktopMcpBridge` enforcing `Project::scope`, optional wildcard `auto_approve_targets`, and explicit `allow_active_http` (default `false`).
- [x] Headless stdio mode (`kibo --mcp-stdio <project.osrust> [--allow-http]`) and `mcp_stdio` loopback relay bridge.
- [x] Bounded search filter (`mcp_search.rs`) for history and Organizer queries.

---

## Planned / Next Milestones

### 4. Extensions

- [x] [Extensions workspace](docs/extensions/README.md) with six navigation entries, a session-only folder list, search, reordering, and a native folder picker.
- [x] Standalone dynamic UI experiment in `examples/extension_renderer` (`kibo:lab/views@1`): strict manifest validation, responsive native widgets, per-view local state, hot reload, and 15 headless tests ([views.md](docs/extensions/views.md)).
- [x] Separate Wasm `.kiboext` lab demo in `docs/extensions/lab` (`kibo:lab/number-panel@0.1.0`): in-process Wasmi, `pack`/`inspect`/`run`/`preview`, and 5 tests ([lab.md](docs/extensions/lab.md)).
- [x] Core runtime primitives under `src/extensions/`: strict `kibo:ui/number-panel@1` manifest, folder inspection and approval digest, worker protocol with `--extension-worker` dispatch, bounded supervisor, and generation-aware registry; real subprocess tests in `tests/extensions_worker.rs`.
- [ ] Connect the runtime registry, dynamic view renderer, extension tabs, and persistence to the main Kibo desktop UI (`src/iced_ui`), then replace the session-only folder list with the tested end-to-end flow.

### 5. Packaging & Public GitHub Releases (High Priority)
- [x] Extend `.github/workflows/release.yml` to build and attach **Windows `.msi` (x64 WiX 3.14 & ARM64 WiX v4)**, **Windows portable `.exe` (x64 & ARM64)**, **Linux `.deb`**, **Linux `.rpm`**, **Linux portable binary**, and **macOS binary / `.pkg`** directly to **GitHub Releases** on `v*` tags (with unified `SHA256SUMS.txt`).
- [x] Pin Linux release builds to an LTS base (`ubuntu-26.04`) for broader `glibc` compatibility.
- [x] Add conditional code signing hooks (Windows Authenticode via `KIBO_WIN_CERT_B64` / `KIBO_WIN_CERT_PASSWORD`, Apple Developer ID signing + notarization via `KIBO_APPLE_CERT_P12_B64` / `KIBO_APPLE_CERT_PASSWORD` / `KIBO_SIGNING_IDENTITY` / `KIBO_INSTALLER_IDENTITY` / `KIBO_APPLE_ID` / `KIBO_APPLE_TEAM_ID` / `KIBO_APPLE_APP_PASSWORD`).
- [x] Add Windows ARM64 `.msi` target (`tools/packaging/windows-arm64.wxs`, WiX v4 `-arch arm64` + `WixToolset.UI.wixext`).
- [ ] Validate the workflow end-to-end on GitHub Actions (`workflow_dispatch` / first `v*` tag) and configure production signing certificates in GitHub Secrets when ready.

### 6. MCP Server Evolution
- [ ] Optionally expose Kibo's **Target Memory (`.kmem.lz4`)**, **Web Memory**, **JS AST call graph** (`js_symbols`/`callers`/`callees`/`js_trace`), **Intruder**, and **single-packet group** tools over MCP (guarded by the same `Scope` and `allow_active_http` policy).
- [ ] Expand MCP integration tests across live UI desktop sync and headless `--mcp-stdio` clients.
- [ ] Evaluate an optional MCP client/upstream connector (for importing external read-only MCP tools with explicit per-tool approval).

### 7. Orchestrator & Test Coverage Hardening
- [ ] Add optional UI/catalog pricing editors and per-model reasoning capability tables in the Orchestrator page.
- [ ] Add an optional startup chat-list load trigger so saved sessions are visible immediately before switching to the `Chat` tab.
- [ ] Keep `cargo fmt --check` green across the entire repository in CI.

### 8. Advanced Tooling & External Integrations
- [ ] Evaluate optional typed external recon wrappers (strict binary allowlist, no free-form shell) for active DNS/subdomain enumeration and mass HTTP probing.
- [ ] Evaluate an optional self-hosted OAST/Collaborator callback listener alongside the existing offline reviewer.
