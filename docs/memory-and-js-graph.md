# Target Memory, Web Memory & JavaScript Call Graph

Kibo separates **compact persistent knowledge** (global across projects) from **full raw HTTP/JavaScript captures** (scoped per project). This keeps AI context small and prevents duplicating multi-megabyte bundles inside knowledge graphs.

---

## 1. Global Target Memory (`.kmem.lz4`)

Modules: `src/agents/kibo/target_memory.rs`, `target_graph.rs`, `bug_matrix.rs`, `facts.rs`, `findings.rs`.

- **Location:** `~/.kibo/target_memory/<safe_host>.kmem.lz4` (shared globally across projects so agents recognize the same target from any workspace).
- **Compression:** LZ4 (`lz4_flex`) with hash-skip deduplication on writes.
- **Knowledge Graph:**
  - **Nodes:** `host`, `endpoint`, `parameter`, `tech`, `auth`, `finding`, `evidence`, `bug_class`, `tool`, `hypothesis`, `observation`.
  - **Edges:** `EXPOSES`, `HAS_PARAM`, `TESTS`, `REFUTED_BY`, `CONFIRMED_BY`, `EVIDENCED_BY`, `USES_TECH`.
  - **Mandatory Provenance (`KiboProvenance`):** Records `worker`, `tool`, `intent_id`, and `recorded_at`.
- **Coverage Matrix (`TargetTestMatrix`):**
  - Tracks `(method, path, bug_class)` cells across statuses: `not_tested`, `testing`, `vuln`, `refuted`, `skipped`.
  - `save_memory(action="record_test")` atomically updates **both** the matrix cell and its graph edges.
  - `read_memory(action="coverage")` is the source of truth for remaining `not_tested` cells and findings missing `evidence_ref`.
- **Pointer-only rule & secret guard:** Store compact `location` pointers (e.g. `https://example.com/assets/app.js:50:100` or `hist#42`) — never raw JS/HTML bodies. Sensitive strings/keys are rejected before writing.

---

## 2. Project-Scoped Web Memory (`src/agents/kibo/web_memory.rs`)

- **Location:** Scoped per `.osrust` project (`Home::web_memory_root`), or an isolated temp directory (`kibo-web-memory-temp-<pid>-<seq>`) for temporary projects.
- **Stores:** Full raw HTTP request/response exchanges, extracted inline/external JS bundles, optional source maps, and versioned asset history (`A -> B -> A` preserves three versions using two content-addressed blobs).
- **Actions (`save_web_memory`):**
  - `sync_history` — Incrementally captures Proxy history into Web Memory using `history_watermark` (never advances past quota/manifest limits; oversize blobs are recorded and skipped cleanly).
  - `capture_repeater` — Captures the latest exchange of a 1-based Repeater tab.
  - `extract_js` — Parses HTML/JS responses to register script and nested chunk references.
  - `sync_index` — Synchronizes the manifest into the SQLite metadata index (`web_index.rs`) asynchronously.

### Fetching Assets (`fetch_web_assets`)
- **Unauthenticated GET only:** Never forwards `Cookie` or `Authorization` headers.
- **SSRF & policy guards:** Validates DNS/IP resolution, scheme, and port **on every redirect hop**, checks JavaScript/source-map `Content-Type`, and rejects oversize or unsupported encodings.
- **CDN filtering:** Supports `include_cdn` or a specific `cdn_host` filter.
- **Explicit URLs (`urls: [...]`):** Designed for chunk maps and backend bootloader responses discovered by the agent. When `explicit_urls` is non-empty, `fetch_web_assets_blocking` fetches only those URLs (and newly discovered nested chunks when `follow_nested: true`) without re-queuing unrelated preexisting `pending`/`skipped_policy`/`failed` manifest refs.
- **Auto-refill convergence:** Re-queues newly discovered `pending` refs within the call until `remaining_pending == 0`, no progress is made, `max_assets` is reached, or the 300s fetch budget expires.

---

## 3. SQLite Metadata Index (`src/agents/kibo/web_index.rs`)

- Uses **FTS5 BM25** when available, falling back cleanly to parameterized `LIKE`.
- **Freshness tracking:** Compares the stored index digest against `manifest_metadata_digest(&manifest)` supplied by callers (`fresh`, `stale`, `missing`, `unknown`).
- **Document graph edges:** `EXPOSES`, `LOADS`, `CONTAINS_INLINE`, `NESTED_IN`, `MAPS_TO`, `REFERENCES`, `RESOLVED_TO`, `SUPERSEDES`.
- **Integrity guarantees:**
  - `search_index` uses `LIMIT + 1` so exact-limit results do not report false-positive `truncated: true`.
  - Row read errors are propagated explicitly (never silently dropped with `.flatten()`).
  - `complete_scan` is `true` only when `!truncated && !stale && freshness == "fresh"` (and for JS AST reports, `parsed_assets == expected_assets && unparsed_assets == 0`).
  - Failed statistics queries return `Err` instead of fabricating zero counts.

---

## 4. Static JavaScript AST Call Graph (`src/agents/kibo/js_call_graph.rs`)

Extends `web_index.rs` with static AST `CALLS` edges stored in SQLite for answering:
- *What functions does this function call?* (`callees`)
- *Who calls this function?* (`callers`)
- *What is the multi-hop call chain?* (`js_trace`, inbound/outbound/both)
- *What symbols exist in a file or target?* (`js_symbols`)

Each call edge reports:
- **Analysis kind:** `analysis_kind: "static_ast"` (explicitly distinguishing static AST analysis from runtime facts).
- **Resolution status:** `same_file`, `cross_file`, `ambiguous`, `unresolved`, or `dynamic`.
- **Location:** Exact line and column, separating symbol identity from call site.
- **Report metadata:** `freshness`, `stale`, `complete_scan`, `parse_coverage`, `truncated` (`LIMIT + 1`), and unique counts (`unique_symbols`, `unique_callers`, `unique_callees`).

---

## 5. Handling JavaScript Loaders (HTML, Chunk Maps & Bootloaders)

Kibo intentionally avoids hardcoding target-specific bootloader regexes in Rust because every site uses different endpoints, module naming, and JSON schemas:

| Loader Pattern | How Kibo Handles It |
|---|---|
| **Static HTML (`<script src>`, `modulepreload`)** | Automatic via `save_web_memory(extract_js)` → `fetch_web_assets` → `sync_index` |
| **Dynamic `import()` / Chunk Maps** | Agent reads chunk tables via `read_web_memory`, then passes explicit `urls: [...]` to `fetch_web_assets` |
| **Backend Bootloader / Manifest RPC** | Agent identifies the endpoint/module contract via `get_http_full` + `read_web_memory`, records a compact `tech` fact in `.kmem.lz4`, fetches new manifests via **Repeater**/**Intruder** (scope + approval enforced), captures via `save_web_memory`, and feeds returned `.js` URLs into `fetch_web_assets(urls: [...])` → `sync_index` |
