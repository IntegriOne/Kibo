# AI Agents & Orchestrator

Kibo embeds a native AI agent workspace directly inside the desktop application (`src/agents/`, `src/iced_ui/chat/`). The Rust runtime enforces permissions, budgets, phase allowlists, loop guards, redaction, and evidence verification independently of the LLM prompt.

---

## 1. Providers & Encrypted Vault

Seven providers are supported (`src/agents/mod.rs`):

| Provider | Wire Format / Transport | Notes |
|---|---|---|
| `OpenAI` | `Format::Responses` | Default `https://api.openai.com/v1/responses` |
| `Anthropic` | `Format::Messages` | Default `https://api.anthropic.com/v1/messages` |
| `GLM / Z.ai` | `Format::Chat` | Default `https://api.z.ai/api/paas/v4/chat/completions` |
| `DeepSeek` | `Format::Chat` | Default `https://api.deepseek.com/chat/completions` |
| `Custom API` | Configurable (`Chat` / `Messages` / `Responses`) | Isolated per endpoint URL via `orchestrator::storage_key(provider, url)` |
| `Codex` | Local CLI (`codex`) | Per-chat explicit consent required |
| `Claude` | Local CLI (`claude`) | Per-chat explicit consent required |

- **Secret storage (`src/agents/vault.rs`):** API keys are sealed with `ChaCha20-Poly1305` under a per-install 32-byte `vault.key` protected by owner-only OS permissions (`core::private_files`: DACL / `0600`) and returned wrapped in `Zeroizing<String>`.
- **Provider persistence (`src/iced_ui/chat/provider_store.rs`):** Non-secret metadata lives in `~/.kibo/agents/providers/config.json`. Saving reads and validates `config.json` *before* touching directory permissions or writing, so a corrupt config file is never silently overwritten.

---

## 2. Live Internal Tool Catalog (27 Tools)

Defined in `src/agents/tools.rs` (`all_tool_specs()`). `SUBAGENT_READONLY_SPECS` contains 13 read-only tools for delegated triage.

| Category | Tool | Risk / Purpose |
|---|---|---|
| **Target Memory (`.kmem.lz4`)** | `find_memory` | Search across all global target memories |
| | `read_memory` | Inspect outline, coverage matrix, nodes, or BFS graph trace |
| | `save_memory` | Write facts, endpoints, graph nodes/edges, `ingest_batch`, or `record_test` verdicts |
| **Web Memory & JS AST** | `find_web_memory` | Metadata-only search across project Web Memory |
| | `read_web_memory` | Bounded HTTP/JS slices, route extract, SQLite `search_index`, `coverage`, `js_symbols`, `callers`, `callees`, `js_trace` |
| | `save_web_memory` | `sync_history`, `capture_repeater`, `extract_js`, `sync_index` |
| | `fetch_web_assets` | Unauthenticated GET fetch (no Cookie/Auth, SSRF-guarded) with optional explicit `urls: [...]` |
| **Proxy Inspection** | `search_http_proxy` | Compact `[{"id": number, "host": string}]` HTTP history search |
| | `search_websocket_proxy` | Compact `[{"id": number, "host": string}]` WebSocket history search |
| | `get_http_full` | Full raw HTTP request and response for a 1-based history ID |
| | `get_websocket_full` | Handshake and paginated UTF-8 decoded WebSocket frames |
| **Repeater & Groups** | `set_http_to_repeater` | Opens HTTP history item in Repeater (docks chat on left) |
| | `set_websocket_to_repeater` | Opens WebSocket history item in Repeater (docks chat on left) |
| | `edit_repeater_request` | Surgical edit (header/query/body/replace/raw) by 1-based tab number |
| | `send_repeater_http` | Sends HTTP Repeater tab by 1-based tab number |
| | `send_repeater_websocket` | Sends draft frame on a connected WebSocket Repeater tab |
| | `create_repeater_group` | Groups HTTP Repeater tabs by 1-based tab IDs |
| | `send_group_single_packet` | Synchronized group send (`SinglePacketH2` / `LastByteRelease` / `Parallel`) |
| **Sandboxed Intruder** | `set_http_to_intruder` | Opens Intruder tab from history or raw request (docks chat on left) |
| | `list_intruder_tabs` | Lists open Intruder tabs (1-based ID, positions, estimate) |
| | `configure_intruder` | Sets positions, `attack_type`, payload generators/processors, grep, options |
| | `start_intruder` | Launches attack in `kibo --type=intruder-worker` sandbox (with optional `max_requests`) |
| | `list_intruder_attacks` | Lists active/retained attacks with progress and worker PID |
| | `control_intruder` | Pause, resume, or stop an attack |
| | `await_engine_task` | Waits for an attack to finish or time out |
| | `get_intruder_results` | Paginated results with baseline `#0`, deltas, grep columns, filters |
| | `get_intruder_result_detail` | Full request/response and grep values for one row (`0` = baseline) |

### Untrusted Target Output Framing
`wrap_untrusted_http_output` (`src/agents/runtime.rs`) injects `untrusted_target_data: true` and `security_notice` on object-returning tools carrying raw target content (`get_http_full`, `get_websocket_full`, `read_web_memory`, `send_repeater_http`, `send_repeater_websocket`, `send_group_single_packet`, `get_intruder_results`, `get_intruder_result_detail`) while preserving the compact array contract of `search_http_proxy` and `search_websocket_proxy`.

---

## 3. Orchestrator, Dynamic Routing & Phases (`src/agents/orchestrator.rs`)

### Model Roles & Adaptive Reasoning
- **Roles (`ModelRole`):** `Orchestrator`, `Easy`, `Medium`, `Complex` — each configurable per provider (and per `Custom API` endpoint) with `Auto` or manual model selection and reasoning effort overrides (`ReasoningEffort`, `ReasoningCapability`).
- **Pricing (`ModelPricing`):** Distinguishes known free pricing from unknown cost; tracks reported vs. estimated token usage per goal and per session.
- **Execution Lifecycle (`ExecutionStatus`):** Explicitly tracks states (`Ready`, `Running`, `AwaitingApproval`, `Verifying`, `Paused`, `Blocked`, `Completed`, `Failed`, `Cancelled`).

### Phase Allowlists (`OrchestratorPhase`)
Enforced both when constructing tool schemas sent to the LLM (`filter_tools_for_phase`) and during dispatch (`PhaseLoopGuard::check_tool_call`):

| Phase | Allowed Tools | Description |
|---|---|---|
| `Full` | All 27 | Unconstrained default manual chat |
| `ReconPassive` | 10 | Memory + Proxy + Web Memory only (zero outbound requests) |
| `ReconWithFetch` | 11 | Adds unauthenticated `fetch_web_assets` (no Repeater/Intruder) |
| `Testing` | All 27 | Matrix-driven testing with `record_test` settlement guard |
| `DiscoveryExpansion` | 20 | Memory + Proxy + `fetch_web_assets` + Intruder (no Repeater) |

### Recon Stage Machine (`ReconStage`)
Six tracked stages with deterministic per-stage round limits and default roles:

1. `Stage1MemoryScope` (max 4 rounds, `Easy`) — `find_memory`, `read_memory`, `find_web_memory`
2. `Stage2ProxyInventory` (max 8 rounds, `Easy`) — `search_http_proxy`, `search_websocket_proxy`, `get_http_full`, `get_websocket_full`
3. `Stage3WebMemorySync` (max 8 rounds, `Medium`) — `save_web_memory`, `fetch_web_assets`
4. `Stage4StaticJsMapping` (max 12 rounds, `Medium`) — `read_web_memory` static JS & route analysis
5. `Stage5PersistTargetMap` (max 6 rounds, `Medium`) — `save_memory` with `URL:line:col` pointers only
6. `Stage6VerificationHandoff` (max 4 rounds, `Orchestrator`) — `read_memory(coverage)` + `read_web_memory(coverage)`

---

## 4. Anti-Loop Guards (`PhaseLoopGuard`)

All loop guards live in Rust (never entrusted solely to LLM instructions):

- **Canonical duplicate-call guard:** Sorts JSON object keys recursively (`canonical_json`) to catch identical read-only calls regardless of key order.
- **Scoped cache invalidation:** `save_memory` invalidates only `find_memory::*` / `read_memory::*`; `save_web_memory` and `fetch_web_assets` invalidate only `find_web_memory::*` / `read_web_memory::*` (never wiping unrelated Proxy dedup entries).
- **Dry-run safety:** `fetch_web_assets(dry_run: true)` never consumes `fetch_passes`/`bootloader_passes` or inserts URLs into `seen_js_urls` or `fetch_exhausted`.
- **Fetch convergence & stagnation:** `stagnant_fetch_rounds` stops non-explicit `fetch_web_assets` when `remaining_pending` fails to decrease, even if passive reads are interleaved. `save_web_memory(action="sync_index")` does *not* reset `fetch_exhausted` (only `sync_history`, `capture_repeater`, and `extract_js` do).
- **Bootloader URL normalization:** Strips `#fragment` (preserving query parameters) when tracking `seen_js_urls` against `max_bootloader_passes`.
- **Cell settlement guard (`Testing`):** After `send_repeater_*`, `send_group_single_packet`, or `get_intruder_result_detail`, allows at most 2 probes on the same target (baseline + variant) and blocks starting a new cell until `save_memory(action="record_test", status="vuln|refuted|skipped")` is recorded (`status="testing"` locks the cell without settling it).
- **Structured dead ends (`DeadEndReason`):** Surfaces actionable prompts when truly blocked (`NeedsClickCrawl`, `NeedsComparisonContext`, `NeedsScopeExpansion`, `NeedsApproval`, `GuardLimitReached`, `RepeatedErrors`).

---

## 5. Built-in Workflow Commands & `Examples` Tab

The Chat sub-navigation includes an English **`Examples`** tab (`Page::Examples`, accessible from `More → Examples`, `Help`, and `Workflow help`) with live `Target URL` substitution, `Copy`, and `Use in chat` (inserts into composer without auto-sending):

```sh
/workflow policy in_scope_auto
/workflow run pentest-recon-scope https://target.example --auto
/workflow run pentest-recon-fetch https://target.example --auto
/workflow run pentest-testing-loop https://target.example --auto
/workflow run pentest-discovery-expansion https://target.example --auto
/workflow run pentest-full-engagement https://target.example --auto
```

Each phased preset automatically calls `phase_guard.set_phase(...)`. Helper commands include `/workflow list`, `/workflow help`, `/compact`, `/clear`, and `/help`.
