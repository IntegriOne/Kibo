# Kibo Agent Tools Reference

Dokumentasi ini disusun langsung dari definisi skema dan implementasi di kode sumber Kibo:
- Skema & Risk Tier: `src/agents/tools.rs` (`TOOL_SPECS`, `SUBAGENT_READONLY_SPECS`, `SUBAGENT_TEST_ENDPOINT_SPEC`)
- Dispatcher & Guardrails: `src/iced_ui/chat/agent_bridge.rs`, `src/agents/runtime.rs`, `src/agents/orchestrator.rs`

## Ringkasan Konstanta & Risk Tier (`src/agents/tools.rs`)

- **Batas Output Tool**: `MAX_TOOL_OUTPUT_BYTES = 24 * 1024` (24 KiB)
- **Batas Preview Body HTTP**: `MAX_HTTP_BODY_PREVIEW = 8192` bytes
- **Risk Tier**:
  - `ReadOnly` (`"Read-only"`): tidak memerlukan konfirmasi user.
  - `MutateWorkspace` (`"Workspace change"`): mengubah state workspace/UI/memory; memerlukan konfirmasi sesuai `AutonomyPolicy`.
  - `NetworkActive` (`"Active network action"`): mengirim request jaringan aktif ke target; tunduk pada `Project::scope` dan konfirmasi.
  - `DestructiveOrDisk` (`"Project / disk action"`): aksi proyek/disk yang membutuhkan konfirmasi.

---

## 1. Persistent Target Memory (`.kmem.lz4` & Knowledge Graph)

### `save_memory`
- **Risk Tier**: `MutateWorkspace`
- **Penjelasan**: Menyimpan fakta recon non-sensitif, *lessons*, verdicts matrix `endpoint × BugClass`, serta node/edge knowledge graph (dengan deduplikasi incremental SHA-256 `content_hash`) ke file `.kmem.lz4` milik target. Khusus referensi JS/halaman hanya boleh menyimpan `location` ringkas (`URL:line:column`), dilarang menyimpan body JS/HTML mentah.
- **Parameter**:
  - `target` *(required)*: host/URL target (menentukan `<safe_host>.kmem.lz4`).
  - `action` *(default: `"add_fact"`)*: `add_fact | set_matrix | seed_endpoint | seed_from_project | upsert_node | upsert_edge | record_test | ingest_batch`.
  - `kind`, `text`, `location`, `key`, `name`, `attrs`, `from`, `to`, `edge_type`, `props`, `method`, `path`, `query`, `content_type`, `bug_class`, `status` (`not_tested | testing | refuted | vuln | skipped`), `notes`, `evidence_ref`, `tool`, `intent_id`, `nodes`, `edges`.

### `read_memory`
- **Risk Tier**: `ReadOnly`
- **Penjelasan**: Membaca dan meng-query file `.kmem.lz4` target beserta knowledge graph di dalamnya.
- **Parameter**:
  - `target` *(required)*: host/URL target.
  - `action` *(default: `"inspect"`)*: `inspect` (ringkasan), `outline` (jumlah node/edge & hub), `neighbors` / `trace` (BFS terbatas depth 1–5), `coverage` (celah endpoint belum dites, temuan tanpa bukti), `search` (filter node/edge).
  - `query`, `key`, `depth` (`1..=5`, default `2`), `direction` (`in | out | both`), `edge_types`, `kind`, `edge_type`, `limit` (`1..=100`, default `25`).

### `find_memory`
- **Risk Tier**: `ReadOnly`
- **Penjelasan**: Pencarian metadata lintas **semua** file `.kmem.lz4` global (`kibo/target_memory/`) berdasarkan host, fakta, lokasi, endpoint, `bug_class`, status, catatan, atau node/edge graph. Jika `query`, `kind`, dan `edge_type` kosong, menampilkan daftar semua target.
- **Parameter**: `query`, `kind`, `edge_type`, `limit` (`1..=100`, default `25`).

---

## 2. Project Web Memory (Raw HTTP, JS Assets, & SQLite AST Index)

### `save_web_memory`
- **Risk Tier**: `MutateWorkspace`
- **Penjelasan**: Menangkap byte mentah HTTP request/response dan asset JS ke project web memory (`<project_stem>.web-memory/` atau temp OS untuk project sementara) dan memperbarui SQLite sidecar per target (`index/<target_key>.db`, dibuka-hanya-saat-dipakai). Mendukung `auto_sync: true` untuk memantau traffic Proxy baru secara otomatis di memori.
- **Parameter**:
  - `target` *(required)*: host/URL target (atau `"*"`/`"all"` untuk `unwatch`).
  - `action` *(default: `"sync_history"`)*: `sync_history | capture_repeater | extract_js | sync_index | unwatch`.
  - `ids`, `since_id`, `limit` (`1..=2000`, default `200`), `extract_js` (default `true`), `auto_sync`, `auto_fetch_js`, `include_cdn`, `cdn_host`, `index` (tab Repeater 1-based), `force`, `rebuild`.

### `fetch_web_assets`
- **Risk Tier**: `NetworkActive`
- **Penjelasan**: Mengambil asset JavaScript eksternal (same-host atau CDN) dan opsional source map tanpa autentikasi (tidak pernah mengirim header `Cookie` atau `Authorization`), dengan proteksi SSRF di setiap redirect hop.
- **Parameter**:
  - `target` *(required)*: host target pemilik manifest.
  - `action` *(default: `"collect_js"`)*: `collect_js`.
  - `include_cdn` (default `true`), `cdn_host`, `include_source_maps` (default `false`), `follow_nested` (default `true`), `max_depth` (`1..=4`, default `1`), `max_assets` (`0` = unlimited), `dry_run`, `urls`.

### `read_web_memory`
- **Risk Tier**: `ReadOnly`
- **Penjelasan**: Meng-query project web memory dan SQLite AST index per target (`index/<target_key>.db`) dalam slice terbatas.
- **Parameter**:
  - `target` *(required)*: host target.
  - `action` *(default: `"stats"`)*:
    - `stats`, `index`, `exchange` (HTTP mentah dengan redaksi header default on), `asset` (JS per byte/baris),
    - `search` (literal/regex di korpus dengan `hit_cap` dinamis saat `limit` tidak diisi, serta pelaporan `corpus_total_bytes` & `scope_complete_scan`),
    - `extract` (ekstrak route statis & source map dari JS), `coverage`, `outline`, `versions`, `trace` (BFS edge dokumen), `search_index` (pencarian metadata FTS5/LIKE cepat tanpa dekompresi blob),
    - `js_symbols` (daftar fungsi/method/class JS; mendukung `exported_only`, `hide_anon`, `min_name_len`, `regex`, dan ranking `sort_by`: `out_degree | in_degree | exported | location`),
    - `callers`, `callees`, `js_trace` (BFS call graph JS).
  - Parameter opsional lain: `kind`, `host`, `asset_kind`, `discovery`, `status`, `url_contains`, `id`, `asset_id`, `url`, `key`, `depth` (`1..=5`), `direction`, `edge_types`, `current_only`, `part`, `offset`, `limit` (`1..=16384`), `line_start`, `line_end`, `redact_secrets` (default `true`), `query`, `regex`, `exported_only`, `hide_anon`, `min_name_len`, `sort_by`, `in` (`js | request | response | all | assets`), `case_sensitive`, `context_chars` (`10..=200`).

### `find_web_memory`
- **Risk Tier**: `ReadOnly`
- **Penjelasan**: Pencarian metadata lintas semua target di web memory project aktif tanpa mendekompresi blob.
- **Parameter**: `query`, `asset_kind`, `discovery`, `status`, `limit` (`1..=100`, default `25`).

---

## 3. Proxy History (HTTP & WebSocket)

### `search_http_proxy`
- **Risk Tier**: `ReadOnly`
- **Penjelasan**: Mencari riwayat HTTP proxy (case-insensitive) di URL, request, dan response. Mengembalikan array ringkas `[{"id", "host"}]` atau objek paginasi (`items`, `total`, `has_more`) jika `offset`/`limit` diisi.
- **Parameter**: `query` *(required)*, `offset`, `limit` (`1..=500`).

### `search_websocket_proxy`
- **Risk Tier**: `ReadOnly`
- **Penjelasan**: Mencari frame WebSocket proxy history (case-insensitive) di URL, direction, opcode, dan payload.
- **Parameter**: `query` *(required)*, `offset`, `limit` (`1..=500`).

### `get_http_full`
- **Risk Tier**: `ReadOnly`
- **Penjelasan**: Mengambil request dan response HTTP lengkap berdasarkan 1-based HTTP proxy history `id`.
- **Parameter**: `id` *(required, >= 1)*.

### `get_websocket_full`
- **Risk Tier**: `ReadOnly`
- **Penjelasan**: Mengambil handshake upgrade WebSocket dan frame UTF-8 terdekode berdasarkan 1-based history `id`.
- **Parameter**: `id` *(required, >= 1)*, `offset` (default `0`), `limit` (`1..=100`, default `50`), `direction` (`all | client | server`), `query`.

---

## 4. Repeater & Single-Packet Group Attack

### `set_http_to_repeater`
- **Risk Tier**: `MutateWorkspace`
- **Penjelasan**: Mengirim entry HTTP proxy history (1-based `id`) ke tab Repeater dan membuka tampilan Repeater.
- **Parameter**: `id` *(required, >= 1)*.

### `set_websocket_to_repeater`
- **Risk Tier**: `MutateWorkspace`
- **Penjelasan**: Mengirim entry WebSocket proxy history (1-based `id`) ke tab Repeater.
- **Parameter**: `id` *(required, >= 1)*.

### `edit_repeater_request`
- **Risk Tier**: `MutateWorkspace`
- **Penjelasan**: Mengedit request pada tab HTTP Repeater secara bedah (*surgical*) dengan auto-update `Content-Length` dan menolak injeksi CRLF pada header.
- **Parameter**: `op` *(required)*: `set_header | remove_header | set_query | set_body_field | replace_text | set_raw`, `id` (tab 1-based, default tab aktif), `key`, `value`, `old`, `raw`.

### `send_repeater_http`
- **Risk Tier**: `NetworkActive`
- **Penjelasan**: Mengirim request pada tab HTTP Repeater berdasarkan nomor tab 1-based (`id`).
- **Parameter**: `id` *(required, >= 1)*, `redact_secrets` (default `true`).

### `send_repeater_websocket`
- **Risk Tier**: `NetworkActive`
- **Penjelasan**: Mengirim draft frame pada tab WebSocket Repeater yang terhubung berdasarkan nomor tab 1-based (`id`).
- **Parameter**: `id` *(required, >= 1)*.

### `create_repeater_group`
- **Risk Tier**: `MutateWorkspace`
- **Penjelasan**: Mengelompokkan beberapa tab HTTP Repeater (`tab_ids`) untuk pengiriman tersinkronisasi / single-packet dan mengembalikan `group_id` 1-based.
- **Parameter**: `tab_ids` *(required, array >= 1)*, `name`, `color` (`0..=8`).

### `send_group_single_packet`
- **Risk Tier**: `NetworkActive`
- **Penjelasan**: Mengirim seluruh tab HTTP Repeater dalam grup (`group_id`) secara serentak menggunakan single-packet attack (HTTP/2) atau parallel send tersinkronisasi (HTTP/1).
- **Parameter**: `group_id` *(required, >= 1)*, `rounds` (`1..=20`, default `1`), `redact_secrets` (default `true`).

---

## 5. Intruder (Fuzzing & Worker Sandbox)

### `set_http_to_intruder`
- **Risk Tier**: `MutateWorkspace`
- **Penjelasan**: Membuka tab Intruder baru dari `history_id` Proxy HTTP atau dari template `content` + `targetHostname`, dengan opsi penandaan otomatis `§...§` (`auto_mark`).
- **Parameter**: `history_id`, `content`, `targetHostname`, `targetPort` (default `443`), `usesHttps` (default `true`), `tabName`, `auto_mark` (default `true`), `append_mode` (default `false`).

### `list_intruder_tabs`
- **Risk Tier**: `ReadOnly`
- **Penjelasan**: Menampilkan daftar tab Intruder yang terbuka beserta `id` 1-based, `attack_type`, jumlah posisi, `estimated_requests`, status cap, dan `resource_pool`.
- **Parameter**: *(tanpa parameter)*.

### `configure_intruder`
- **Risk Tier**: `MutateWorkspace`
- **Penjelasan**: Mengonfigurasi tab Intruder berdasarkan `id` 1-based: request ber-marker, `attack_type` (`sniper | battering_ram | pitchfork | cluster_bomb`), `payloads` / `payload_sets` (`simple | runtime_file | numbers | dates | brute_forcer | custom_iterator` + processor), `grep` (`match | extract | payload_grep`), dan `options` (termasuk `baseline_request`, `redirects`, `resource_pool`, `retries`, `auto_pause`).
- **Parameter**: `id` *(required, >= 1)*, `target_url`, `marked_request`, `auto_mark`, `attack_type`, `payloads`, `payload_sets`, `options`, `grep`.

### `start_intruder`
- **Risk Tier**: `NetworkActive`
- **Penjelasan**: Menjalankan serangan Intruder untuk tab `id` 1-based di dalam worker sandbox terisolasi, dengan batas opsional `max_requests` dan opsi menunggu selesai.
- **Parameter**: `id` *(required, >= 1)*, `wait_until_done` (default `false`), `wait_timeout_secs` (`5..=600`, default `120`), `max_requests`.

### `list_intruder_attacks`
- **Risk Tier**: `ReadOnly`
- **Penjelasan**: Menampilkan daftar serangan Intruder yang sedang aktif maupun yang tersimpan beserta `attack_number`, progres, status pause/finish, dan PID sandbox.
- **Parameter**: *(tanpa parameter)*.

### `control_intruder`
- **Risk Tier**: `MutateWorkspace`
- **Penjelasan**: Mengontrol serangan Intruder yang sedang berjalan (`pause | resume | stop`) berdasarkan `attack_number`.
- **Parameter**: `attack_number` *(required, >= 1)*, `action` *(required: `pause | resume | stop`)*.

### `await_engine_task`
- **Risk Tier**: `ReadOnly`
- **Penjelasan**: Menunggu tugas engine (`kind: "intruder" | "scan"`, `id`) hingga selesai atau timeout, lalu mengembalikan `status_counts` dan contoh baris hasil.
- **Parameter**: `kind` *(required: `intruder | scan`)*, `id` *(required, >= 1)*, `timeout_secs` (`5..=600`, default `120`).

### `get_intruder_results`
- **Risk Tier**: `ReadOnly`
- **Penjelasan**: Membaca hasil Intruder secara paginasi beserta baseline `#0`, `status_counts`, kolom grep tambahan, delta panjang terhadap baseline, filter anomali, dan sorting.
- **Parameter**: `attack_number` *(required, >= 1)*, `offset` (default `0`), `limit` (`1..=100`, default `25`), `status_filter`, `exclude_status`, `only_anomalies`, `min_length`, `max_length`, `min_time_ms`, `has_error`, `grep_matched`, `payload_contains`, `sort_by` (`request | status | length | delta_length | first_byte_ms | total_time_ms`), `sort_asc`.

### `get_intruder_result_detail`
- **Risk Tier**: `ReadOnly`
- **Penjelasan**: Membaca request & response HTTP mentah lengkap serta nilai kolom grep untuk satu baris hasil Intruder (`request = 0` adalah baseline).
- **Parameter**: `attack_number` *(required, >= 1)*, `request` *(required, >= 0)*, `redact_secrets` (default `true`), `max_bytes` (`256..=65536`, default `16384`).

---

## 6. Workspace Skills

### `read_skill`
- **Risk Tier**: `ReadOnly`
- **Penjelasan**: Membaca prosedur lengkap dari workspace skill yang sudah disetujui user berdasarkan `name`.
- **Parameter**: `name` *(required, lowercase tanpa slash)*.

### `propose_skill`
- **Risk Tier**: `MutateWorkspace`
- **Penjelasan**: Mengajukan prosedur skill yang dapat dipakai ulang ke antrean *Memory & skills (Pending review)*. Dilarang menyimpan fakta spesifik target, secret, cookie, auth header, atau body HTTP/JS mentah. Harus disetujui user sebelum aktif.
- **Parameter**: `name` *(required)*, `procedure` *(required)*, `reason`, `temporary` (default `true`).

---

## 7. Subagent Orchestration & Subagent-Only Tools

### `delegate_pentest_task`
- **Risk Tier**: `ReadOnly`
- **Penjelasan**: Mendelegasikan satu atau banyak subtugas ke subagent Kibo yang terisolasi. Jika `tasks` berisi banyak item, maksimal **3 subagent** (`MAX_CONCURRENT_SUBAGENTS = 3` di `src/agents/runtime.rs`) berjalan bersamaan dan sisanya otomatis antre lalu dilepas satu per satu setelah ada yang selesai.
- **Mode Kapabilitas (`mode`)**:
  - `readonly` *(default)*: 14 tool read-only (`SUBAGENT_READONLY_SPECS`: `read_memory`, `find_memory`, `read_web_memory`, `find_web_memory`, `search_http_proxy`, `search_websocket_proxy`, `get_http_full`, `get_websocket_full`, `list_intruder_tabs`, `list_intruder_attacks`, `await_engine_task`, `get_intruder_results`, `get_intruder_result_detail`, `read_skill`).
  - `memory_write`: 14 tool read-only + `save_memory`.
  - `active_test` *(khusus phase Testing/Full)*: 14 tool read-only + `save_memory` + `test_endpoint`.
- **Parameter**: `mode`, `target_urls`, `goal`, `context`, `role`, `tasks` (array `{role?, goal, context?}`).

### `test_endpoint` *(khusus subagent `mode="active_test"`)*
- **Risk Tier**: `NetworkActive`
- **Penjelasan**: Mengirim request HTTP/1.1 atau HTTP/2 secara langsung ke endpoint in-scope (atau me-replay/memodifikasi `history_id` Proxy) dan mengembalikan status, timing, header, dan preview body ter-redact. Menegakkan `Project::scope` dan budget request aktif.
- **Parameter**: `url`, `history_id`, `method` (`GET | POST | PUT | PATCH | DELETE | HEAD | OPTIONS`), `headers`, `body`, `redact_secrets` (default `true`).
