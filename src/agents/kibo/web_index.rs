//! Layer 2 SQLite metadata index sidecar for project web memory: one
//! rebuildable db per target at `<web_memory_root>/index/<target_key>.db`.
//!
//! Inspired by `reference/codebase-memory-mcp`:
//! - **Rebuildable sidecar**: Raw `KWB1` LZ4 blobs and `KWM1` manifests remain the
//!   source of truth. Deleting a per-target `index/<target_key>.db` never loses
//!   captured data; the target's index rebuilds lazily from its manifest.
//! - **Incremental sync**: Compares canonical `manifest_digest` and per-document
//!   `content_hash`; unchanged manifests skip all SQLite writes.
//! - **Content identity + version history**: Separates logical `doc_key` (URL) from
//!   `content_hash` (SHA-256), assigning `version = 1, 2, ...` (`historical` vs `current`).
//! - **Explicit coverage**: Tracks `oversized`, `unstored`, `pending_ref`, `failed_ref`,
//!   `skipped_ssrf`, `skipped_policy`, and `skipped_content_type` in `index_coverage`.
//! - **Privacy scope**: Raw HTTP headers, cookies, auth tokens, and bodies are never
//!   copied into SQLite. URL host/path are stored for lookup, while sensitive query
//!   parameter values (`token`, `api_key`, `secret`, `password`, `session`, etc.) are
//!   masked with `[REDACTED]` before indexing.

use super::journal::sha256_hex;
use super::js_call_graph::{CallResolution, extract_js_call_graph};
use super::target_graph::TraceDirection;
use super::target_memory::{now_unix_secs, sanitize_target_key};
use super::web_memory::WebManifest;
use crate::core::private_files;
use crate::core::resource_pool;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};

pub const WEB_INDEX_SCHEMA_VERSION: u32 = 2;
pub const WEB_INDEX_FILENAME: &str = "index.db";
const MAX_TRACE_DEPTH: usize = 5;
const MAX_GAP_SAMPLES: usize = 50;

/// Summary returned after syncing a [`WebManifest`] into its per-target index db.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexSyncStats {
    pub target: String,
    pub status: String,
    pub generation: u64,
    pub manifest_digest: String,
    pub documents_total: usize,
    pub documents_upserted: usize,
    pub documents_skipped: usize,
    pub documents_removed: usize,
    pub edges_total: usize,
    pub coverage_gaps: usize,
    #[serde(default)]
    pub js_symbols_total: usize,
    #[serde(default)]
    pub js_calls_total: usize,
    #[serde(default)]
    pub js_dynamic_calls: usize,
}

const SENSITIVE_QUERY_KEYS: &[&str] = &[
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "api_key",
    "apikey",
    "key",
    "secret",
    "password",
    "passwd",
    "pwd",
    "auth",
    "authorization",
    "session",
    "sessionid",
    "sid",
    "sig",
    "signature",
    "code",
    "jwt",
    "bearer",
];

/// Redacts sensitive query parameter values before persisting URLs into SQLite metadata/FTS5.
pub fn redact_url_query(raw: &str) -> String {
    let Some((base, rest)) = raw.split_once('?') else {
        return raw.to_owned();
    };
    let (query, frag) = match rest.split_once('#') {
        Some((q, f)) => (q, Some(f)),
        None => (rest, None),
    };
    let mut out = String::with_capacity(raw.len());
    out.push_str(base);
    out.push('?');
    for (i, pair) in query.split('&').enumerate() {
        if i > 0 {
            out.push('&');
        }
        if let Some((k, _)) = pair.split_once('=') {
            let key_lc = k.trim().to_ascii_lowercase();
            if SENSITIVE_QUERY_KEYS.contains(&key_lc.as_str()) {
                out.push_str(k);
                out.push_str("=[REDACTED]");
                continue;
            }
        }
        out.push_str(pair);
    }
    if let Some(f) = frag {
        out.push('#');
        out.push_str(f);
    }
    out
}

fn index_dir(root: &Path) -> PathBuf {
    root.join("index")
}

fn index_db_path(root: &Path, target_key: &str) -> PathBuf {
    index_dir(root).join(format!("{target_key}.db"))
}

/// One-time retirement of the pre-split global `index.db`: manifests remain the
/// source of truth and each per-target sidecar rebuilds lazily, so the legacy
/// file is renamed aside on first per-target open.
fn retire_legacy_global_index(root: &Path) {
    let legacy = root.join(WEB_INDEX_FILENAME);
    if !legacy.exists() {
        return;
    }
    let retired = root.join("index.db.legacy");
    if std::fs::rename(&legacy, &retired).is_ok() {
        for suffix in ["-wal", "-shm"] {
            let _ = std::fs::remove_file(root.join(format!("{WEB_INDEX_FILENAME}{suffix}")));
        }
    }
}

fn restrict_sqlite_sidecars(path: &Path) {
    let _ = private_files::restrict_file(path);
    for suffix in ["-wal", "-shm"] {
        let mut os = path.as_os_str().to_os_string();
        os.push(suffix);
        let side = PathBuf::from(os);
        if side.exists() {
            let _ = private_files::restrict_file(&side);
        }
    }
}

fn ensure_fts_table(conn: &Connection) -> bool {
    let ok = conn
        .execute_batch(
            "CREATE VIRTUAL TABLE IF NOT EXISTS documents_fts USING fts5(
                 doc_ref UNINDEXED,
                 target_key UNINDEXED,
                 doc_kind UNINDEXED,
                 url,
                 content_type,
                 discovery,
                 content_hash
             );",
        )
        .is_ok();
    let _ = conn.execute(
        "INSERT OR REPLACE INTO index_meta(key, value) VALUES ('fts5_enabled', ?1)",
        params![if ok { "1" } else { "0" }],
    );
    ok
}

fn fts5_enabled(conn: &Connection) -> bool {
    conn.query_row(
        "SELECT value FROM index_meta WHERE key = 'fts5_enabled'",
        [],
        |r| r.get::<_, String>(0),
    )
    .ok()
    .is_some_and(|v| v == "1")
}

/// Opens the per-target index sidecar for exactly this operation. The caller
/// drops the connection when done, so Kibo never holds one connection per
/// target: each db is opened on demand and closed immediately after use.
fn open_index_db(root: &Path, target: &str) -> Result<Connection, String> {
    let key = sanitize_target_key(target)?;
    private_files::ensure_directory(root).map_err(|e| format!("create web memory root: {e}"))?;
    private_files::ensure_directory(&index_dir(root))
        .map_err(|e| format!("create web index dir: {e}"))?;
    retire_legacy_global_index(root);
    let path = index_db_path(root, &key);
    let conn = Connection::open(&path).map_err(|e| format!("open web index db: {e}"))?;
    let _ = conn.busy_timeout(std::time::Duration::from_secs(5));
    restrict_sqlite_sidecars(&path);
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA foreign_keys = ON;
         PRAGMA synchronous = NORMAL;
         CREATE TABLE IF NOT EXISTS index_meta (
             key TEXT PRIMARY KEY,
             value TEXT NOT NULL
         );",
    )
    .map_err(|e| format!("init web index meta: {e}"))?;
    let stored_version: Option<u32> = conn
        .query_row(
            "SELECT value FROM index_meta WHERE key = 'schema_version'",
            [],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .ok()
        .flatten()
        .and_then(|v| v.parse().ok());
    if let Some(ver) = stored_version
        && ver != WEB_INDEX_SCHEMA_VERSION
    {
        if ver > WEB_INDEX_SCHEMA_VERSION {
            return Err(format!(
                "web index schema version {ver} is newer than supported version {WEB_INDEX_SCHEMA_VERSION}"
            ));
        }
        // Rebuildable sidecar: drop & recreate tables cleanly on older schema versions.
        conn.execute_batch(
            "DROP TABLE IF EXISTS js_calls;
             DROP TABLE IF EXISTS js_symbols;
             DROP TABLE IF EXISTS js_parsed_assets;
             DROP TABLE IF EXISTS documents_fts;
             DROP TABLE IF EXISTS index_coverage;
             DROP TABLE IF EXISTS document_edges;
             DROP TABLE IF EXISTS documents;
             DROP TABLE IF EXISTS index_targets;",
        )
        .map_err(|e| format!("migrate web index schema: {e}"))?;
    }
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS index_targets (
             target_key TEXT PRIMARY KEY,
             manifest_digest TEXT NOT NULL,
             generation INTEGER NOT NULL DEFAULT 1,
             history_watermark INTEGER NOT NULL DEFAULT 0,
             last_indexed_at INTEGER NOT NULL,
             status TEXT NOT NULL
         );
         CREATE TABLE IF NOT EXISTS documents (
             doc_ref TEXT PRIMARY KEY,
             target_key TEXT NOT NULL REFERENCES index_targets(target_key) ON DELETE CASCADE,
             doc_kind TEXT NOT NULL,
             doc_key TEXT NOT NULL,
             item_id INTEGER NOT NULL,
             version INTEGER NOT NULL DEFAULT 1,
             is_current INTEGER NOT NULL DEFAULT 1,
             content_hash TEXT,
             url TEXT NOT NULL,
             method TEXT,
             http_status INTEGER,
             content_type TEXT,
             byte_len INTEGER NOT NULL DEFAULT 0,
             stored INTEGER NOT NULL DEFAULT 0,
             complete INTEGER NOT NULL DEFAULT 0,
             discovery TEXT,
             host_scope TEXT,
             page_url TEXT,
             parent_ref TEXT,
             index_status TEXT NOT NULL,
             captured_at INTEGER NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_documents_target_kind ON documents(target_key, doc_kind);
         CREATE INDEX IF NOT EXISTS idx_documents_target_key ON documents(target_key, doc_key);
         CREATE INDEX IF NOT EXISTS idx_documents_hash ON documents(content_hash);
         CREATE TABLE IF NOT EXISTS document_edges (
             target_key TEXT NOT NULL REFERENCES index_targets(target_key) ON DELETE CASCADE,
             from_ref TEXT NOT NULL,
             edge_type TEXT NOT NULL,
             to_ref TEXT NOT NULL,
             detail TEXT NOT NULL DEFAULT '',
             PRIMARY KEY (target_key, from_ref, edge_type, to_ref)
         );
         CREATE INDEX IF NOT EXISTS idx_edges_from ON document_edges(target_key, from_ref);
         CREATE INDEX IF NOT EXISTS idx_edges_to ON document_edges(target_key, to_ref);
         CREATE TABLE IF NOT EXISTS index_coverage (
             target_key TEXT NOT NULL REFERENCES index_targets(target_key) ON DELETE CASCADE,
             doc_ref TEXT NOT NULL,
             kind TEXT NOT NULL,
             detail TEXT NOT NULL DEFAULT '',
             PRIMARY KEY (target_key, doc_ref, kind)
         );
         CREATE INDEX IF NOT EXISTS idx_coverage_target_kind ON index_coverage(target_key, kind);
         CREATE TABLE IF NOT EXISTS js_parsed_assets (
             target_key TEXT NOT NULL REFERENCES index_targets(target_key) ON DELETE CASCADE,
             asset_ref TEXT NOT NULL,
             content_hash TEXT NOT NULL,
             asset_url TEXT NOT NULL,
             dynamic_calls INTEGER NOT NULL DEFAULT 0,
             truncated INTEGER NOT NULL DEFAULT 0,
             PRIMARY KEY (target_key, asset_ref)
         );
         CREATE TABLE IF NOT EXISTS js_symbols (
             target_key TEXT NOT NULL REFERENCES index_targets(target_key) ON DELETE CASCADE,
             asset_ref TEXT NOT NULL,
             symbol_id TEXT NOT NULL,
             name TEXT NOT NULL,
             qualified_name TEXT NOT NULL,
             kind TEXT NOT NULL,
             line INTEGER NOT NULL,
             col INTEGER NOT NULL,
             end_line INTEGER NOT NULL,
             is_exported INTEGER NOT NULL DEFAULT 0,
             PRIMARY KEY (target_key, asset_ref, symbol_id)
         );
         CREATE INDEX IF NOT EXISTS idx_js_symbols_name ON js_symbols(target_key, name);
         CREATE INDEX IF NOT EXISTS idx_js_symbols_asset ON js_symbols(target_key, asset_ref);
         CREATE TABLE IF NOT EXISTS js_calls (
             target_key TEXT NOT NULL REFERENCES index_targets(target_key) ON DELETE CASCADE,
             caller_asset_ref TEXT NOT NULL,
             caller_symbol_id TEXT NOT NULL,
             caller_name TEXT NOT NULL,
             callee_name TEXT NOT NULL,
             callee_short_name TEXT NOT NULL,
             callee_asset_ref TEXT,
             callee_symbol_id TEXT,
             line INTEGER NOT NULL,
             col INTEGER NOT NULL,
             resolution TEXT NOT NULL,
             is_dynamic INTEGER NOT NULL DEFAULT 0
         );
         CREATE INDEX IF NOT EXISTS idx_js_calls_caller ON js_calls(target_key, caller_name);
         CREATE INDEX IF NOT EXISTS idx_js_calls_callee ON js_calls(target_key, callee_short_name);
         CREATE INDEX IF NOT EXISTS idx_js_calls_asset ON js_calls(target_key, caller_asset_ref);",
    )
    .map_err(|e| format!("init web index schema: {e}"))?;
    conn.execute(
        "INSERT OR REPLACE INTO index_meta(key, value) VALUES ('schema_version', ?1)",
        params![WEB_INDEX_SCHEMA_VERSION.to_string()],
    )
    .map_err(|e| format!("write web index schema_version: {e}"))?;
    let _ = ensure_fts_table(&conn);
    restrict_sqlite_sidecars(&path);
    Ok(conn)
}

/// Updates the lifecycle status of a target index (`pending | indexing | ready | partial | stale | failed`).
pub fn set_target_status(root: &Path, target: &str, status: &str) -> Result<(), String> {
    let key = sanitize_target_key(target)?;
    let conn = open_index_db(root, &key)?;
    let now = now_unix_secs();
    let updated = conn
        .execute(
            "UPDATE index_targets SET status = ?2, last_indexed_at = ?3 WHERE target_key = ?1",
            params![key, status, now as i64],
        )
        .map_err(|e| format!("update index target status: {e}"))?;
    if updated == 0 {
        conn.execute(
            "INSERT INTO index_targets(target_key, manifest_digest, generation, history_watermark, last_indexed_at, status)
             VALUES (?1, '', 0, 0, ?2, ?3)",
            params![key, now as i64, status],
        )
        .map_err(|e| format!("insert index target status: {e}"))?;
    }
    Ok(())
}

/// Deterministic digest over all indexed manifest metadata so any metadata change
/// invalidates freshness and keeps incremental sync strictly equivalent to rebuild.
pub fn manifest_metadata_digest(manifest: &WebManifest) -> String {
    let mut buf = String::with_capacity(
        (manifest.exchanges.len() + manifest.assets.len() + manifest.refs.len()) * 96 + 64,
    );
    buf.push_str("webidx:v2\n");
    buf.push_str(&manifest.target_key);
    buf.push('|');
    buf.push_str(&manifest.history_watermark.to_string());
    buf.push('\n');
    for ex in &manifest.exchanges {
        buf.push_str("E:");
        buf.push_str(&ex.id.to_string());
        buf.push('|');
        buf.push_str(&ex.source);
        buf.push('|');
        buf.push_str(&ex.method);
        buf.push('|');
        buf.push_str(&ex.url);
        buf.push('|');
        buf.push_str(&ex.status.map(|s| s.to_string()).unwrap_or_default());
        buf.push('|');
        buf.push_str(ex.content_type.as_deref().unwrap_or(""));
        buf.push('|');
        buf.push_str(&ex.captured_at.to_string());
        buf.push('|');
        buf.push_str(ex.request.sha256.as_deref().unwrap_or("none"));
        buf.push('|');
        buf.push_str(&ex.request.len.to_string());
        buf.push('|');
        buf.push(if ex.request.stored { '1' } else { '0' });
        buf.push(if ex.request.complete { '1' } else { '0' });
        buf.push('|');
        buf.push_str(ex.request.reason.as_deref().unwrap_or(""));
        buf.push('|');
        if let Some(ref r) = ex.response {
            buf.push_str(r.sha256.as_deref().unwrap_or("none"));
            buf.push('|');
            buf.push_str(&r.len.to_string());
            buf.push('|');
            buf.push(if r.stored { '1' } else { '0' });
            buf.push(if r.complete { '1' } else { '0' });
            buf.push('|');
            buf.push_str(r.reason.as_deref().unwrap_or(""));
        }
        buf.push('\n');
    }
    for a in &manifest.assets {
        buf.push_str("A:");
        buf.push_str(&a.id.to_string());
        buf.push('|');
        buf.push_str(&a.kind);
        buf.push('|');
        buf.push_str(&a.url);
        buf.push('|');
        buf.push_str(&a.discovery);
        buf.push('|');
        buf.push_str(&a.host_scope);
        buf.push('|');
        buf.push(if a.inline { '1' } else { '0' });
        buf.push('|');
        buf.push_str(a.page_url.as_deref().unwrap_or(""));
        buf.push('|');
        buf.push_str(&a.parent_exchange_id.map(|v| v.to_string()).unwrap_or_default());
        buf.push('|');
        buf.push_str(&a.parent_asset_id.map(|v| v.to_string()).unwrap_or_default());
        buf.push('|');
        buf.push_str(&a.http_status.map(|v| v.to_string()).unwrap_or_default());
        buf.push('|');
        buf.push_str(a.content_type.as_deref().unwrap_or(""));
        buf.push('|');
        buf.push_str(&a.fetched_at.to_string());
        buf.push('|');
        buf.push_str(a.blob.sha256.as_deref().unwrap_or("none"));
        buf.push('|');
        buf.push_str(&a.blob.len.to_string());
        buf.push('|');
        buf.push(if a.blob.stored { '1' } else { '0' });
        buf.push(if a.blob.complete { '1' } else { '0' });
        buf.push('|');
        buf.push_str(a.blob.reason.as_deref().unwrap_or(""));
        buf.push('\n');
    }
    for r in &manifest.refs {
        buf.push_str("R:");
        buf.push_str(&r.id.to_string());
        buf.push('|');
        buf.push_str(&r.url);
        buf.push('|');
        buf.push_str(&r.host_scope);
        buf.push('|');
        buf.push_str(&r.discovery);
        buf.push('|');
        buf.push_str(r.page_url.as_deref().unwrap_or(""));
        buf.push('|');
        buf.push_str(&r.parent_exchange_id.map(|v| v.to_string()).unwrap_or_default());
        buf.push('|');
        buf.push_str(&r.parent_asset_id.map(|v| v.to_string()).unwrap_or_default());
        buf.push('|');
        buf.push_str(&r.status);
        buf.push('|');
        buf.push_str(&r.asset_id.map(|v| v.to_string()).unwrap_or_default());
        buf.push('|');
        buf.push_str(r.error.as_deref().unwrap_or(""));
        buf.push('|');
        buf.push_str(&r.first_seen_at.to_string());
        buf.push('|');
        buf.push_str(&r.last_attempt_at.map(|v| v.to_string()).unwrap_or_default());
        buf.push('\n');
    }
    sha256_hex(buf.as_bytes())
}

struct DocRow {
    doc_ref: String,
    doc_kind: String,
    doc_key: String,
    item_id: u64,
    version: u64,
    is_current: bool,
    content_hash: Option<String>,
    url: String,
    method: Option<String>,
    http_status: Option<u16>,
    content_type: Option<String>,
    byte_len: u64,
    stored: bool,
    complete: bool,
    discovery: Option<String>,
    host_scope: Option<String>,
    page_url: Option<String>,
    parent_ref: Option<String>,
    index_status: String,
    captured_at: u64,
}

/// Incrementally synchronizes one [`WebManifest`] into `<root>/index/<target_key>.db`.
/// Skips rewriting when `manifest_digest` is unchanged unless `rebuild` is `true`.
pub fn sync_manifest_to_index(
    root: &Path,
    manifest: &WebManifest,
    rebuild: bool,
) -> Result<IndexSyncStats, String> {
    let target = &manifest.target_key;
    let mut conn = open_index_db(root, target)?;
    let digest = manifest_metadata_digest(manifest);
    let existing: Option<(String, u64)> = conn
        .query_row(
            "SELECT manifest_digest, generation FROM index_targets WHERE target_key = ?1",
            params![target],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?.max(0) as u64)),
        )
        .optional()
        .map_err(|e| format!("query index_targets: {e}"))?;

    if !rebuild
        && let Some((prev_digest, prev_gen)) = existing.as_ref()
        && prev_digest == &digest
    {
        let docs_total: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM documents WHERE target_key = ?1",
                params![target],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let edges_total: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM document_edges WHERE target_key = ?1",
                params![target],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let gaps_total: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM index_coverage WHERE target_key = ?1",
                params![target],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let js_symbols_total: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM js_symbols WHERE target_key = ?1",
                params![target],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let js_calls_total: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM js_calls WHERE target_key = ?1",
                params![target],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let js_dynamic_calls: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM js_calls WHERE target_key = ?1 AND is_dynamic = 1",
                params![target],
                |r| r.get(0),
            )
            .unwrap_or(0);
        // Never leave index_targets.status stuck on "indexing" after an unchanged sync,
        // and keep history_watermark aligned with the live manifest.
        let restored_status = if gaps_total == 0 { "ready" } else { "partial" };
        let now = now_unix_secs();
        conn.execute(
            "UPDATE index_targets SET status = ?2, history_watermark = ?3, last_indexed_at = ?4 WHERE target_key = ?1",
            params![target, restored_status, manifest.history_watermark as i64, now as i64],
        )
        .map_err(|e| format!("restore index target status: {e}"))?;
        return Ok(IndexSyncStats {
            target: target.clone(),
            status: "unchanged".into(),
            generation: *prev_gen,
            manifest_digest: digest,
            documents_total: docs_total as usize,
            documents_upserted: 0,
            documents_skipped: docs_total as usize,
            documents_removed: 0,
            edges_total: edges_total as usize,
            coverage_gaps: gaps_total as usize,
            js_symbols_total: js_symbols_total as usize,
            js_calls_total: js_calls_total as usize,
            js_dynamic_calls: js_dynamic_calls as usize,
        });
    }

    let now = now_unix_secs();
    let next_gen = existing.map(|(_, g)| g.saturating_add(1)).unwrap_or(1);

    // Build deterministic document rows, version history, edges, and coverage gaps.
    let mut docs: Vec<DocRow> = Vec::with_capacity(
        manifest.exchanges.len() + manifest.assets.len() + manifest.refs.len(),
    );
    let mut edges: Vec<(String, String, String, String)> = Vec::new();
    let mut gaps: Vec<(String, String, String)> = Vec::new();
    let host_ref = format!("host:{target}");

    for ex in &manifest.exchanges {
        let doc_ref = manifest.exchange_ref(ex.id);
        let resp_sha = ex.response.as_ref().and_then(|r| r.sha256.clone());
        let resp_len = ex.response.as_ref().map(|r| r.len).unwrap_or(0);
        let stored = ex.request.stored && ex.response.as_ref().is_none_or(|r| r.stored);
        let complete = ex.request.complete && ex.response.as_ref().is_none_or(|r| r.complete);
        let index_status = if !complete {
            let reason = ex
                .request
                .reason
                .as_deref()
                .or_else(|| ex.response.as_ref().and_then(|r| r.reason.as_deref()))
                .unwrap_or("unstored");
            let gap_kind = if reason == "blob_too_large" {
                "oversized"
            } else {
                "unstored"
            };
            gaps.push((doc_ref.clone(), gap_kind.into(), reason.into()));
            gap_kind
        } else {
            "ready"
        };
        edges.push((host_ref.clone(), "EXPOSES".into(), doc_ref.clone(), ex.method.clone()));
        docs.push(DocRow {
            doc_ref,
            doc_kind: "exchange".into(),
            doc_key: format!("{} {}", ex.method, ex.url),
            item_id: ex.id,
            version: 1,
            is_current: true,
            content_hash: resp_sha.or_else(|| ex.request.sha256.clone()),
            url: ex.url.clone(),
            method: Some(ex.method.clone()),
            http_status: ex.status,
            content_type: ex.content_type.clone(),
            byte_len: ex.request.len.saturating_add(resp_len),
            stored,
            complete,
            discovery: Some(ex.source.clone()),
            host_scope: Some("same_host".into()),
            page_url: None,
            parent_ref: Some(host_ref.clone()),
            index_status: index_status.into(),
            captured_at: ex.captured_at,
        });
    }

    for a in &manifest.assets {
        let doc_ref = manifest.asset_ref(a.id, None);
        let parent_ref = if let Some(pid) = a.parent_asset_id {
            Some(manifest.asset_ref(pid, None))
        } else {
            a.parent_exchange_id.map(|eid| manifest.exchange_ref(eid))
        };
        if let Some(ref pref) = parent_ref {
            let et = if a.inline {
                "CONTAINS_INLINE"
            } else if a.kind == "source_map" {
                "MAPS_TO"
            } else if a.parent_asset_id.is_some() {
                "NESTED_IN"
            } else {
                "LOADS"
            };
            edges.push((pref.clone(), et.into(), doc_ref.clone(), a.discovery.clone()));
        } else {
            edges.push((host_ref.clone(), "LOADS".into(), doc_ref.clone(), a.discovery.clone()));
        }
        let status = if a.blob.complete {
            "ready"
        } else {
            let reason = a.blob.reason.as_deref().unwrap_or("unstored");
            let gk = if reason == "blob_too_large" { "oversized" } else { "unstored" };
            gaps.push((doc_ref.clone(), gk.into(), reason.into()));
            gk
        };
        docs.push(DocRow {
            doc_ref,
            doc_kind: if a.kind == "source_map" {
                "source_map".into()
            } else {
                "asset".into()
            },
            doc_key: a.url.clone(),
            item_id: a.id,
            version: 1,
            is_current: true,
            content_hash: a.blob.sha256.clone(),
            url: a.url.clone(),
            method: None,
            http_status: a.http_status,
            content_type: a.content_type.clone(),
            byte_len: a.blob.len,
            stored: a.blob.stored,
            complete: a.blob.complete,
            discovery: Some(a.discovery.clone()),
            host_scope: Some(a.host_scope.clone()),
            page_url: a.page_url.clone(),
            parent_ref,
            index_status: status.into(),
            captured_at: a.fetched_at,
        });
    }

    for r in &manifest.refs {
        let ref_node = format!("webref:{target}/{}", r.id);
        let parent_ref = if let Some(pid) = r.parent_asset_id {
            Some(manifest.asset_ref(pid, None))
        } else {
            r.parent_exchange_id.map(|eid| manifest.exchange_ref(eid))
        };
        if let Some(ref pref) = parent_ref {
            edges.push((pref.clone(), "REFERENCES".into(), ref_node.clone(), r.discovery.clone()));
        }
        if let Some(aid) = r.asset_id {
            let asset_node = manifest.asset_ref(aid, None);
            edges.push((ref_node.clone(), "RESOLVED_TO".into(), asset_node, r.status.clone()));
        }
        let gap_kind = match r.status.as_str() {
            "captured" => None,
            "pending" => Some("pending_ref"),
            "failed" => Some("failed_ref"),
            "oversize" => Some("oversized"),
            "skipped_ssrf" => Some("skipped_ssrf"),
            "skipped_policy" => Some("skipped_policy"),
            "skipped_content_type" => Some("skipped_content_type"),
            _ => Some("failed_ref"),
        };
        if let Some(gk) = gap_kind {
            gaps.push((ref_node.clone(), gk.into(), r.error.clone().unwrap_or_else(|| r.status.clone())));
        }
        docs.push(DocRow {
            doc_ref: ref_node,
            doc_kind: "ref".into(),
            doc_key: r.url.clone(),
            item_id: r.id,
            version: 1,
            is_current: r.status == "captured",
            content_hash: None,
            url: r.url.clone(),
            method: None,
            http_status: None,
            content_type: None,
            byte_len: 0,
            stored: r.asset_id.is_some(),
            complete: r.status == "captured",
            discovery: Some(r.discovery.clone()),
            host_scope: Some(r.host_scope.clone()),
            page_url: r.page_url.clone(),
            parent_ref,
            index_status: r.status.clone(),
            captured_at: r.last_attempt_at.unwrap_or(r.first_seen_at),
        });
    }

    // Assign deterministic version numbers per (doc_kind, doc_key) for exchanges & assets.
    let mut by_key: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();
    for (i, d) in docs.iter().enumerate() {
        if matches!(d.doc_kind.as_str(), "exchange" | "asset" | "source_map") {
            by_key
                .entry((d.doc_kind.clone(), d.doc_key.clone()))
                .or_default()
                .push(i);
        }
    }
    for idxs in by_key.values_mut() {
        idxs.sort_by_key(|&i| (docs[i].captured_at, docs[i].item_id));
        let last_pos = idxs.len() - 1;
        let mut prev_ref: Option<String> = None;
        for (pos, &i) in idxs.iter().enumerate() {
            docs[i].version = (pos + 1) as u64;
            docs[i].is_current = pos == last_pos;
            if let Some(prev) = prev_ref.take() {
                edges.push((
                    docs[i].doc_ref.clone(),
                    "SUPERSEDES".into(),
                    prev,
                    format!("v{}", pos + 1),
                ));
            }
            prev_ref = Some(docs[i].doc_ref.clone());
        }
    }

    let target_status = if gaps.is_empty() { "ready" } else { "partial" };
    let use_fts = fts5_enabled(&conn);
    let tx = conn
        .transaction()
        .map_err(|e| format!("begin web index transaction: {e}"))?;

    #[derive(PartialEq, Eq)]
    struct DocFingerprint {
        doc_kind: String,
        doc_key: String,
        item_id: i64,
        version: i64,
        is_current: i64,
        content_hash: Option<String>,
        url: String,
        method: Option<String>,
        http_status: Option<i64>,
        content_type: Option<String>,
        byte_len: i64,
        stored: i64,
        complete: i64,
        discovery: Option<String>,
        host_scope: Option<String>,
        page_url: Option<String>,
        parent_ref: Option<String>,
        index_status: String,
        captured_at: i64,
    }

    let prev_docs: BTreeMap<String, DocFingerprint> = if rebuild {
        BTreeMap::new()
    } else {
        let mut stmt = tx
            .prepare(
                "SELECT doc_ref, doc_kind, doc_key, item_id, version, is_current,
                        content_hash, url, method, http_status, content_type, byte_len,
                        stored, complete, discovery, host_scope, page_url, parent_ref,
                        index_status, captured_at
                 FROM documents WHERE target_key = ?1",
            )
            .map_err(|e| format!("prepare prev_docs: {e}"))?;
        let rows = stmt
            .query_map(params![target], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    DocFingerprint {
                        doc_kind: r.get(1)?,
                        doc_key: r.get(2)?,
                        item_id: r.get(3)?,
                        version: r.get(4)?,
                        is_current: r.get(5)?,
                        content_hash: r.get(6)?,
                        url: r.get(7)?,
                        method: r.get(8)?,
                        http_status: r.get(9)?,
                        content_type: r.get(10)?,
                        byte_len: r.get(11)?,
                        stored: r.get(12)?,
                        complete: r.get(13)?,
                        discovery: r.get(14)?,
                        host_scope: r.get(15)?,
                        page_url: r.get(16)?,
                        parent_ref: r.get(17)?,
                        index_status: r.get(18)?,
                        captured_at: r.get(19)?,
                    },
                ))
            })
            .map_err(|e| format!("query prev_docs: {e}"))?;
        let mut map = BTreeMap::new();
        for row in rows.flatten() {
            map.insert(row.0, row.1);
        }
        map
    };

    tx.execute(
        "INSERT INTO index_targets(target_key, manifest_digest, generation, history_watermark, last_indexed_at, status)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(target_key) DO UPDATE SET
             manifest_digest = excluded.manifest_digest,
             generation = excluded.generation,
             history_watermark = excluded.history_watermark,
             last_indexed_at = excluded.last_indexed_at,
             status = excluded.status",
        params![target, digest, next_gen as i64, manifest.history_watermark as i64, now as i64, target_status],
    )
    .map_err(|e| format!("upsert index_targets: {e}"))?;

    if rebuild {
        tx.execute("DELETE FROM documents WHERE target_key = ?1", params![target])
            .map_err(|e| format!("clear documents: {e}"))?;
        if use_fts {
            tx.execute("DELETE FROM documents_fts WHERE target_key = ?1", params![target])
                .map_err(|e| format!("clear documents_fts: {e}"))?;
        }
    }

    let live_refs: BTreeSet<&str> = docs.iter().map(|d| d.doc_ref.as_str()).collect();
    let mut removed = 0usize;
    if !rebuild {
        for old_ref in prev_docs.keys() {
            if !live_refs.contains(old_ref.as_str()) {
                tx.execute(
                    "DELETE FROM documents WHERE target_key = ?1 AND doc_ref = ?2",
                    params![target, old_ref],
                )
                .map_err(|e| format!("delete stale doc: {e}"))?;
                if use_fts {
                    tx.execute(
                        "DELETE FROM documents_fts WHERE target_key = ?1 AND doc_ref = ?2",
                        params![target, old_ref],
                    )
                    .map_err(|e| format!("delete stale fts doc: {e}"))?;
                }
                removed += 1;
            }
        }
    }

    let mut upserted = 0usize;
    let mut skipped = 0usize;
    {
        let mut doc_stmt = tx
            .prepare(
                "INSERT OR REPLACE INTO documents(
                    doc_ref, target_key, doc_kind, doc_key, item_id, version, is_current,
                    content_hash, url, method, http_status, content_type, byte_len,
                    stored, complete, discovery, host_scope, page_url, parent_ref,
                    index_status, captured_at
                 ) VALUES (
                    ?1, ?2, ?3, ?4, ?5, ?6, ?7,
                    ?8, ?9, ?10, ?11, ?12, ?13,
                    ?14, ?15, ?16, ?17, ?18, ?19,
                    ?20, ?21
                 )",
            )
            .map_err(|e| format!("prepare insert document: {e}"))?;
        let mut fts_del_stmt = if use_fts && !rebuild {
            Some(
                tx.prepare("DELETE FROM documents_fts WHERE target_key = ?1 AND doc_ref = ?2")
                    .map_err(|e| format!("prepare fts delete: {e}"))?,
            )
        } else {
            None
        };
        let mut fts_ins_stmt = if use_fts {
            Some(
                tx.prepare(
                    "INSERT INTO documents_fts(doc_ref, target_key, doc_kind, url, content_type, discovery, content_hash)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                )
                .map_err(|e| format!("prepare insert documents_fts: {e}"))?,
            )
        } else {
            None
        };

        for d in &docs {
            let safe_url = redact_url_query(&d.url);
            let safe_page_url = d.page_url.as_deref().map(redact_url_query);
            let fp = DocFingerprint {
                doc_kind: d.doc_kind.clone(),
                doc_key: d.doc_key.clone(),
                item_id: d.item_id as i64,
                version: d.version as i64,
                is_current: i64::from(d.is_current),
                content_hash: d.content_hash.clone(),
                url: safe_url.clone(),
                method: d.method.clone(),
                http_status: d.http_status.map(i64::from),
                content_type: d.content_type.clone(),
                byte_len: d.byte_len as i64,
                stored: i64::from(d.stored),
                complete: i64::from(d.complete),
                discovery: d.discovery.clone(),
                host_scope: d.host_scope.clone(),
                page_url: safe_page_url.clone(),
                parent_ref: d.parent_ref.clone(),
                index_status: d.index_status.clone(),
                captured_at: d.captured_at as i64,
            };
            if !rebuild && prev_docs.get(&d.doc_ref) == Some(&fp) {
                skipped += 1;
                continue;
            }
            let existed = prev_docs.contains_key(&d.doc_ref);
            doc_stmt
                .execute(params![
                    d.doc_ref,
                    target,
                    d.doc_kind,
                    d.doc_key,
                    fp.item_id,
                    fp.version,
                    fp.is_current,
                    d.content_hash,
                    safe_url,
                    d.method,
                    fp.http_status,
                    d.content_type,
                    fp.byte_len,
                    fp.stored,
                    fp.complete,
                    d.discovery,
                    d.host_scope,
                    safe_page_url,
                    d.parent_ref,
                    d.index_status,
                    fp.captured_at,
                ])
                .map_err(|e| format!("insert document: {e}"))?;
            // Avoid full FTS5 table scans for brand-new inserts.
            if existed && let Some(ref mut del) = fts_del_stmt {
                del.execute(params![target, d.doc_ref])
                    .map_err(|e| format!("delete changed fts doc: {e}"))?;
            }
            if let Some(ref mut ins) = fts_ins_stmt {
                ins.execute(params![
                    d.doc_ref,
                    target,
                    d.doc_kind,
                    safe_url,
                    d.content_type.as_deref().unwrap_or(""),
                    d.discovery.as_deref().unwrap_or(""),
                    d.content_hash.as_deref().unwrap_or(""),
                ])
                .map_err(|e| format!("insert documents_fts: {e}"))?;
            }
            upserted += 1;
        }
    }

    tx.execute("DELETE FROM document_edges WHERE target_key = ?1", params![target])
        .map_err(|e| format!("clear document_edges: {e}"))?;
    {
        let mut stmt = tx
            .prepare(
                "INSERT OR IGNORE INTO document_edges(target_key, from_ref, edge_type, to_ref, detail)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )
            .map_err(|e| format!("prepare insert edge: {e}"))?;
        for (f, et, t, detail) in &edges {
            stmt.execute(params![target, f, et, t, detail])
                .map_err(|e| format!("insert edge: {e}"))?;
        }
    }

    tx.execute("DELETE FROM index_coverage WHERE target_key = ?1", params![target])
        .map_err(|e| format!("clear index_coverage: {e}"))?;
    {
        let mut stmt = tx
            .prepare(
                "INSERT OR REPLACE INTO index_coverage(target_key, doc_ref, kind, detail)
                 VALUES (?1, ?2, ?3, ?4)",
            )
            .map_err(|e| format!("prepare insert coverage: {e}"))?;
        for (dr, kind, detail) in &gaps {
            stmt.execute(params![target, dr, kind, detail])
                .map_err(|e| format!("insert coverage: {e}"))?;
        }
    }

    // --- Incremental JavaScript AST Call Graph extraction ---
    let prev_js: BTreeMap<String, String> = if rebuild {
        tx.execute("DELETE FROM js_calls WHERE target_key = ?1", params![target])
            .map_err(|e| format!("clear js_calls: {e}"))?;
        tx.execute("DELETE FROM js_symbols WHERE target_key = ?1", params![target])
            .map_err(|e| format!("clear js_symbols: {e}"))?;
        tx.execute("DELETE FROM js_parsed_assets WHERE target_key = ?1", params![target])
            .map_err(|e| format!("clear js_parsed_assets: {e}"))?;
        BTreeMap::new()
    } else {
        let mut stmt = tx
            .prepare("SELECT asset_ref, content_hash FROM js_parsed_assets WHERE target_key = ?1")
            .map_err(|e| format!("prepare prev_js: {e}"))?;
        let mut map = BTreeMap::new();
        for row in stmt
            .query_map(params![target], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
            .map_err(|e| format!("query prev_js: {e}"))?
            .flatten()
        {
            map.insert(row.0, row.1);
        }
        map
    };

    let current_js_assets: Vec<(&str, &str, &str)> = docs
        .iter()
        .filter(|d| d.doc_kind == "asset" && d.is_current && d.stored)
        .filter_map(|d| {
            d.content_hash
                .as_deref()
                .map(|sha| (d.doc_ref.as_str(), sha, d.url.as_str()))
        })
        .collect();
    let live_js_refs: BTreeSet<&str> = current_js_assets.iter().map(|(r, _, _)| *r).collect();

    if !rebuild {
        for old_asset in prev_js.keys() {
            if !live_js_refs.contains(old_asset.as_str()) {
                tx.execute(
                    "DELETE FROM js_calls WHERE target_key = ?1 AND caller_asset_ref = ?2",
                    params![target, old_asset],
                )
                .map_err(|e| format!("delete stale js_calls: {e}"))?;
                tx.execute(
                    "DELETE FROM js_symbols WHERE target_key = ?1 AND asset_ref = ?2",
                    params![target, old_asset],
                )
                .map_err(|e| format!("delete stale js_symbols: {e}"))?;
                tx.execute(
                    "DELETE FROM js_parsed_assets WHERE target_key = ?1 AND asset_ref = ?2",
                    params![target, old_asset],
                )
                .map_err(|e| format!("delete stale js_parsed_assets: {e}"))?;
            }
        }
    }

    let to_parse: Vec<(&str, &str, &str)> = current_js_assets
        .iter()
        .copied()
        .filter(|(asset_ref, sha, _)| {
            rebuild || prev_js.get(*asset_ref).map(String::as_str) != Some(*sha)
        })
        .collect();

    struct ParsedJsAsset<'a> {
        asset_ref: &'a str,
        sha: &'a str,
        asset_url: &'a str,
        parsed: super::js_call_graph::JsCallGraph,
    }

    let parsed_js: Vec<ParsedJsAsset<'_>> = if to_parse.len() < 2 {
        to_parse
            .into_iter()
            .filter_map(|(asset_ref, sha, asset_url)| {
                let raw = super::web_memory::read_blob(root, sha).ok()?;
                let text = String::from_utf8_lossy(&raw);
                let parsed = extract_js_call_graph(&text);
                Some(ParsedJsAsset {
                    asset_ref,
                    sha,
                    asset_url,
                    parsed,
                })
            })
            .collect()
    } else {
        let workers = resource_pool::clamp_worker_threads(to_parse.len()).min(8);
        let total = to_parse.len();
        let next_idx = std::sync::atomic::AtomicUsize::new(0);
        let slots: Vec<std::sync::Mutex<Option<ParsedJsAsset<'_>>>> =
            (0..total).map(|_| std::sync::Mutex::new(None)).collect();
        let items_ref = &to_parse;
        let run_worker = || loop {
            let i = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if i >= total {
                break;
            }
            let (asset_ref, sha, asset_url) = items_ref[i];
            let Ok(raw) = super::web_memory::read_blob(root, sha) else {
                continue;
            };
            let text = String::from_utf8_lossy(&raw);
            let parsed = extract_js_call_graph(&text);
            *slots[i].lock().unwrap_or_else(|e| e.into_inner()) = Some(ParsedJsAsset {
                asset_ref,
                sha,
                asset_url,
                parsed,
            });
        };
        std::thread::scope(|s| {
            for wid in 0..workers.saturating_sub(1) {
                let _ = resource_pool::spawn_managed_scoped(
                    s,
                    resource_pool::ThreadClass::Cpu,
                    format!("kibo-web-index-{wid}"),
                    run_worker,
                );
            }
            run_worker();
        });
        slots
            .into_iter()
            .filter_map(|m| m.into_inner().unwrap_or_else(|e| e.into_inner()))
            .collect()
    };

    let mut js_changed = rebuild;
    {
        let mut sym_stmt = tx
            .prepare(
                "INSERT OR REPLACE INTO js_symbols(
                    target_key, asset_ref, symbol_id, name, qualified_name,
                    kind, line, col, end_line, is_exported
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            )
            .map_err(|e| format!("prepare insert js_symbol: {e}"))?;
        let mut call_stmt = tx
            .prepare(
                "INSERT INTO js_calls(
                    target_key, caller_asset_ref, caller_symbol_id, caller_name,
                    callee_name, callee_short_name, callee_asset_ref, callee_symbol_id,
                    line, col, resolution, is_dynamic
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            )
            .map_err(|e| format!("prepare insert js_call: {e}"))?;
        let mut meta_stmt = tx
            .prepare(
                "INSERT OR REPLACE INTO js_parsed_assets(
                    target_key, asset_ref, content_hash, asset_url, dynamic_calls, truncated
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )
            .map_err(|e| format!("prepare insert js_parsed_assets: {e}"))?;

        for item in &parsed_js {
            let asset_ref = item.asset_ref;
            let sha = item.sha;
            let asset_url = item.asset_url;
            let parsed = &item.parsed;
            js_changed = true;
            if !rebuild && prev_js.contains_key(asset_ref) {
                tx.execute(
                    "DELETE FROM js_calls WHERE target_key = ?1 AND caller_asset_ref = ?2",
                    params![target, asset_ref],
                )
                .map_err(|e| format!("clear changed js_calls: {e}"))?;
                tx.execute(
                    "DELETE FROM js_symbols WHERE target_key = ?1 AND asset_ref = ?2",
                    params![target, asset_ref],
                )
                .map_err(|e| format!("clear changed js_symbols: {e}"))?;
            }
            let safe_url = redact_url_query(asset_url);
            for s in &parsed.symbols {
                sym_stmt
                    .execute(params![
                        target,
                        asset_ref,
                        s.symbol_id,
                        s.name,
                        s.qualified_name,
                        s.kind,
                        s.line as i64,
                        s.col as i64,
                        s.end_line as i64,
                        i64::from(s.is_exported),
                    ])
                    .map_err(|e| format!("insert js_symbol: {e}"))?;
            }
            for c in &parsed.calls {
                let (callee_asset, callee_sym) = if c.resolved_symbol_id.is_some() {
                    (Some(asset_ref), c.resolved_symbol_id.as_deref())
                } else {
                    (None, None)
                };
                call_stmt
                    .execute(params![
                        target,
                        asset_ref,
                        c.caller_symbol_id,
                        c.caller_name,
                        c.callee_name,
                        c.callee_short_name,
                        callee_asset,
                        callee_sym,
                        c.line as i64,
                        c.col as i64,
                        c.resolution.as_str(),
                        i64::from(c.is_dynamic),
                    ])
                    .map_err(|e| format!("insert js_call: {e}"))?;
            }
            meta_stmt
                .execute(params![
                    target,
                    asset_ref,
                    sha,
                    safe_url,
                    parsed.dynamic_calls as i64,
                    i64::from(parsed.truncated),
                ])
                .map_err(|e| format!("insert js_parsed_assets: {e}"))?;
        }
    }

    // Cross-file symbol resolution whenever any JS asset was added/updated/removed.
    if js_changed || (!rebuild && prev_js.len() != current_js_assets.len()) {
        // Reset previous cross-file resolutions before re-resolving against current symbols.
        tx.execute(
            "UPDATE js_calls
             SET callee_asset_ref = NULL, callee_symbol_id = NULL, resolution = 'unresolved'
             WHERE target_key = ?1 AND resolution = 'cross_file'",
            params![target],
        )
        .map_err(|e| format!("reset cross_file js_calls: {e}"))?;

        let mut global_syms: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT name, asset_ref, symbol_id FROM js_symbols
                     WHERE target_key = ?1 AND kind != 'class'",
                )
                .map_err(|e| format!("prepare global js_symbols: {e}"))?;
            for row in stmt
                .query_map(params![target], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                })
                .map_err(|e| format!("query global js_symbols: {e}"))?
                .flatten()
            {
                global_syms.entry(row.0).or_default().push((row.1, row.2));
            }
        }

        let mut pending_cross: Vec<(String, i64, i64, String, String, String, String)> = Vec::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT caller_asset_ref, line, col, caller_symbol_id, callee_name, callee_short_name
                     FROM js_calls
                     WHERE target_key = ?1 AND is_dynamic = 0 AND resolution = 'unresolved'",
                )
                .map_err(|e| format!("prepare unresolved js_calls: {e}"))?;
            for row in stmt
                .query_map(params![target], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                    ))
                })
                .map_err(|e| format!("query unresolved js_calls: {e}"))?
                .flatten()
            {
                if let Some(matches) = global_syms.get(&row.5) {
                    if matches.len() == 1 {
                        let (ca, cs) = &matches[0];
                        pending_cross.push((
                            row.0,
                            row.1,
                            row.2,
                            row.3,
                            row.4,
                            ca.clone(),
                            cs.clone(),
                        ));
                    }
                }
            }
        }
        if !pending_cross.is_empty() {
            let mut upd = tx
                .prepare(
                    "UPDATE js_calls
                     SET callee_asset_ref = ?6, callee_symbol_id = ?7, resolution = ?8
                     WHERE target_key = ?1 AND caller_asset_ref = ?2 AND line = ?3 AND col = ?4
                       AND caller_symbol_id = ?5 AND callee_name = ?9",
                )
                .map_err(|e| format!("prepare update cross_file call: {e}"))?;
            for (ca_ref, line, col, cs_id, callee_name, target_asset, target_sym) in pending_cross
            {
                upd.execute(params![
                    target,
                    ca_ref,
                    line,
                    col,
                    cs_id,
                    target_asset,
                    target_sym,
                    CallResolution::CrossFile.as_str(),
                    callee_name,
                ])
                .map_err(|e| format!("update cross_file call: {e}"))?;
            }
        }
    }

    // Mirror resolved JS CALLS edges into `document_edges` so outline/trace report them.
    {
        let mut call_edges: Vec<(String, String, String)> = Vec::new();
        let mut stmt = tx
            .prepare(
                "SELECT caller_asset_ref, caller_symbol_id, callee_asset_ref, callee_symbol_id, resolution
                 FROM js_calls
                 WHERE target_key = ?1 AND callee_symbol_id IS NOT NULL AND callee_asset_ref IS NOT NULL",
            )
            .map_err(|e| format!("prepare mirror call edges: {e}"))?;
        for row in stmt
            .query_map(params![target], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                ))
            })
            .map_err(|e| format!("query mirror call edges: {e}"))?
            .flatten()
        {
            let from = format!("{}#{}", row.0, row.1);
            let to = format!("{}#{}", row.2, row.3);
            call_edges.push((from, to, row.4));
        }
        let mut edge_stmt = tx
            .prepare(
                "INSERT OR IGNORE INTO document_edges(target_key, from_ref, edge_type, to_ref, detail)
                 VALUES (?1, ?2, 'CALLS', ?3, ?4)",
            )
            .map_err(|e| format!("prepare insert CALLS edge: {e}"))?;
        for (from, to, res) in call_edges {
            edge_stmt
                .execute(params![target, from, to, res])
                .map_err(|e| format!("insert CALLS edge: {e}"))?;
        }
    }

    let js_symbols_total: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM js_symbols WHERE target_key = ?1",
            params![target],
            |r| r.get(0),
        )
        .unwrap_or(0);
    let js_calls_total: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM js_calls WHERE target_key = ?1",
            params![target],
            |r| r.get(0),
        )
        .unwrap_or(0);
    let js_dynamic_calls: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM js_calls WHERE target_key = ?1 AND is_dynamic = 1",
            params![target],
            |r| r.get(0),
        )
        .unwrap_or(0);
    let edges_total: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM document_edges WHERE target_key = ?1",
            params![target],
            |r| r.get(0),
        )
        .unwrap_or(edges.len() as i64);

    tx.commit()
        .map_err(|e| format!("commit web index transaction: {e}"))?;
    restrict_sqlite_sidecars(&index_db_path(root, target));

    Ok(IndexSyncStats {
        target: target.clone(),
        status: if rebuild { "rebuilt" } else { target_status }.into(),
        generation: next_gen,
        manifest_digest: digest,
        documents_total: docs.len(),
        documents_upserted: upserted,
        documents_skipped: skipped,
        documents_removed: removed,
        edges_total: edges_total as usize,
        coverage_gaps: gaps.len(),
        js_symbols_total: js_symbols_total as usize,
        js_calls_total: js_calls_total as usize,
        js_dynamic_calls: js_dynamic_calls as usize,
    })
}

/// Coverage and freshness report from a target's SQLite index db (analog `check_index_coverage`).
pub fn coverage_report(root: &Path, target: &str) -> Result<Value, String> {
    coverage_report_with_freshness(root, target, None)
}

/// Coverage report comparing stored `manifest_digest` against an optional live digest
/// to accurately expose `fresh`, `stale`, or `missing` index states.
pub fn coverage_report_with_freshness(
    root: &Path,
    target: &str,
    live_manifest_digest: Option<&str>,
) -> Result<Value, String> {
    let key = sanitize_target_key(target)?;
    let conn = open_index_db(root, &key)?;
    let meta: Option<(String, i64, i64, i64, String)> = conn
        .query_row(
            "SELECT manifest_digest, generation, history_watermark, last_indexed_at, status
             FROM index_targets WHERE target_key = ?1",
            params![key],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()
        .map_err(|e| format!("query coverage target: {e}"))?;

    let Some((digest, generation, watermark, last_indexed_at, raw_status)) = meta else {
        return Ok(json!({
            "target": key,
            "indexed": false,
            "status": "pending",
            "freshness": "missing",
            "stale": true,
            "coverage_pct": 0.0,
        }));
    };

    let stale = live_manifest_digest.is_some_and(|live| live != digest);
    let status = if stale { "stale" } else { raw_status.as_str() };
    let freshness = if stale { "stale" } else { "fresh" };

    let total: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM documents WHERE target_key = ?1",
            params![key],
            |r| r.get(0),
        )
        .map_err(|e| format!("query total documents: {e}"))?;
    let ready: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM documents WHERE target_key = ?1 AND (index_status = 'ready' OR index_status = 'captured')",
            params![key],
            |r| r.get(0),
        )
        .map_err(|e| format!("query ready documents: {e}"))?;

    let mut counts: BTreeMap<String, i64> = BTreeMap::new();
    {
        let mut stmt = conn
            .prepare("SELECT kind, COUNT(*) FROM index_coverage WHERE target_key = ?1 GROUP BY kind")
            .map_err(|e| format!("prepare coverage counts: {e}"))?;
        let rows = stmt
            .query_map(params![key], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
            .map_err(|e| format!("query coverage counts: {e}"))?;
        for row in rows.flatten() {
            counts.insert(row.0, row.1);
        }
    }

    let mut samples = Vec::new();
    {
        let mut stmt = conn
            .prepare("SELECT doc_ref, kind, detail FROM index_coverage WHERE target_key = ?1 LIMIT ?2")
            .map_err(|e| format!("prepare coverage samples: {e}"))?;
        let rows = stmt
            .query_map(params![key, MAX_GAP_SAMPLES as i64], |r| {
                Ok(json!({
                    "doc_ref": r.get::<_, String>(0)?,
                    "kind": r.get::<_, String>(1)?,
                    "detail": r.get::<_, String>(2)?,
                }))
            })
            .map_err(|e| format!("query coverage samples: {e}"))?;
        for row in rows.flatten() {
            samples.push(row);
        }
    }

    let coverage_pct = if total > 0 {
        json!(((ready as f64 / total as f64) * 1000.0).round() / 10.0)
    } else {
        Value::Null
    };

    Ok(json!({
        "target": key,
        "indexed": true,
        "status": status,
        "freshness": freshness,
        "stale": stale,
        "fts5_enabled": fts5_enabled(&conn),
        "generation": generation,
        "manifest_digest": digest,
        "history_watermark": watermark,
        "last_indexed_at": last_indexed_at,
        "total_documents": total,
        "ready_documents": ready,
        "coverage_pct": coverage_pct,
        "gaps_by_kind": counts,
        "gap_samples": samples,
    }))
}

fn sanitize_fts_query(raw: &str) -> String {
    let tokens: Vec<String> = raw
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
        .filter(|t| !t.is_empty())
        .map(|t| format!("\"{t}\"*"))
        .collect();
    tokens.join(" AND ")
}

/// Runs one FTS5/LIKE metadata search against a single per-target db connection.
/// Returns merged hits plus the engine label used.
fn search_one_target_db(
    conn: &Connection,
    target_key: Option<&str>,
    fts_expr: &str,
    use_fts: bool,
    kind_filter: Option<&str>,
    cur_flag: i64,
    cap: i64,
    q: &str,
) -> Result<(Vec<Value>, &'static str), String> {
    let cap_plus_one = cap.saturating_add(1);
    let mut hits: Vec<Value> = Vec::new();
    let mut engine = "like";

    if use_fts {
        let mut stmt = conn
            .prepare(
                "SELECT d.doc_ref, d.target_key, d.doc_kind, d.url, d.version, d.is_current,
                        d.content_hash, d.byte_len, d.content_type, d.discovery, d.index_status,
                        bm25(documents_fts) AS rank
                 FROM documents_fts f
                 JOIN documents d ON d.doc_ref = f.doc_ref
                 WHERE documents_fts MATCH ?1
                   AND (?2 IS NULL OR d.target_key = ?2)
                   AND (?3 IS NULL OR d.doc_kind = ?3)
                   AND (?4 = 0 OR d.is_current = 1)
                 ORDER BY rank ASC
                 LIMIT ?5",
            )
            .map_err(|e| format!("prepare fts search: {e}"))?;
        let rows = stmt
            .query_map(
                params![fts_expr, target_key, kind_filter, cur_flag, cap_plus_one],
                |r| {
                    let is_cur: i64 = r.get(5)?;
                    Ok(json!({
                        "ref": r.get::<_, String>(0)?,
                        "target": r.get::<_, String>(1)?,
                        "kind": r.get::<_, String>(2)?,
                        "url": r.get::<_, String>(3)?,
                        "version": r.get::<_, i64>(4)?,
                        "state": if is_cur != 0 { "current" } else { "historical" },
                        "content_hash": r.get::<_, Option<String>>(6)?,
                        "byte_len": r.get::<_, i64>(7)?,
                        "content_type": r.get::<_, Option<String>>(8)?,
                        "discovery": r.get::<_, Option<String>>(9)?,
                        "status": r.get::<_, String>(10)?,
                        "bm25": r.get::<_, f64>(11)?,
                    }))
                },
            )
            .map_err(|e| format!("query fts search: {e}"))?;
        for row in rows {
            hits.push(row.map_err(|e| format!("read fts search row: {e}"))?);
        }
        engine = "fts5";
    }

    if !use_fts || hits.is_empty() {
        let like_pat = format!("%{}%", q.to_ascii_lowercase());
        let mut stmt = conn
            .prepare(
                "SELECT doc_ref, target_key, doc_kind, url, version, is_current,
                        content_hash, byte_len, content_type, discovery, index_status
                 FROM documents
                 WHERE (LOWER(url) LIKE ?1
                        OR LOWER(doc_ref) LIKE ?1
                        OR LOWER(COALESCE(content_hash, '')) LIKE ?1
                        OR LOWER(COALESCE(content_type, '')) LIKE ?1
                        OR LOWER(COALESCE(discovery, '')) LIKE ?1)
                   AND (?2 IS NULL OR target_key = ?2)
                   AND (?3 IS NULL OR doc_kind = ?3)
                   AND (?4 = 0 OR is_current = 1)
                 ORDER BY is_current DESC, captured_at DESC
                 LIMIT ?5",
            )
            .map_err(|e| format!("prepare like search: {e}"))?;
        let rows = stmt
            .query_map(
                params![like_pat, target_key, kind_filter, cur_flag, cap_plus_one],
                |r| {
                    let is_cur: i64 = r.get(5)?;
                    Ok(json!({
                        "ref": r.get::<_, String>(0)?,
                        "target": r.get::<_, String>(1)?,
                        "kind": r.get::<_, String>(2)?,
                        "url": r.get::<_, String>(3)?,
                        "version": r.get::<_, i64>(4)?,
                        "state": if is_cur != 0 { "current" } else { "historical" },
                        "content_hash": r.get::<_, Option<String>>(6)?,
                        "byte_len": r.get::<_, i64>(7)?,
                        "content_type": r.get::<_, Option<String>>(8)?,
                        "discovery": r.get::<_, Option<String>>(9)?,
                        "status": r.get::<_, String>(10)?,
                    }))
                },
            )
            .map_err(|e| format!("query like search: {e}"))?;
        if !use_fts {
            for row in rows {
                hits.push(row.map_err(|e| format!("read like search row: {e}"))?);
            }
            engine = "like";
        } else {
            let mut seen: BTreeSet<String> = hits
                .iter()
                .filter_map(|h| h["ref"].as_str().map(str::to_owned))
                .collect();
            for row in rows {
                let row = row.map_err(|e| format!("read like fallback row: {e}"))?;
                if row["ref"].as_str().is_some_and(|r| seen.insert(r.to_owned())) {
                    hits.push(row);
                }
            }
            if !hits.is_empty() {
                engine = "like_fallback";
            }
        }
    }

    Ok((hits, engine))
}

/// Fast non-blob metadata search over the per-target index sidecars using FTS5
/// BM25 when available (falling back cleanly to parameterized `LIKE`). A target
/// filter opens only that target's db; no filter fans out over every per-target
/// db and merges results round-robin so no single target dominates the page.
/// Checks freshness against an optional `live_manifest_digest` so stale or
/// missing indexes never claim `complete_scan: true`.
pub fn search_index(
    root: &Path,
    target: Option<&str>,
    query: &str,
    doc_kind: Option<&str>,
    current_only: bool,
    limit: usize,
    live_manifest_digest: Option<&str>,
) -> Result<Value, String> {
    let q = query.trim();
    if q.is_empty() {
        return Err("Missing query for search_index".into());
    }
    let cap = limit.clamp(1, 100) as i64;
    let kind_filter = doc_kind
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let cur_flag = i64::from(current_only);
    let fts_expr = sanitize_fts_query(q);
    let target_key = match target.map(str::trim).filter(|s| !s.is_empty()) {
        Some(t) => Some(sanitize_target_key(t)?),
        None => None,
    };

    let (mut hits, engine, freshness, stale) = if let Some(ref tk) = target_key {
        let conn = open_index_db(root, tk)?;
        let stored: Option<String> = conn
            .query_row(
                "SELECT manifest_digest FROM index_targets WHERE target_key = ?1",
                params![tk],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("query index freshness: {e}"))?;
        let (freshness, stale) = match stored {
            None => ("missing", true),
            Some(ref d) if live_manifest_digest.is_some_and(|live| live != d) => ("stale", true),
            Some(_) => ("fresh", false),
        };
        let use_fts = fts5_enabled(&conn) && !fts_expr.is_empty();
        let (hits, engine) = search_one_target_db(
            &conn,
            Some(tk),
            fts_expr.as_str(),
            use_fts,
            kind_filter.as_deref(),
            cur_flag,
            cap,
            q,
        )?;
        (hits, engine, freshness, stale)
    } else {
        // Fan-out: one ephemeral connection per target db, merged round-robin.
        let mut db_targets: Vec<String> = std::fs::read_dir(index_dir(root))
            .map(|rd| {
                rd.flatten()
                    .filter_map(|e| {
                        e.file_name()
                            .to_string_lossy()
                            .strip_suffix(".db")
                            .map(str::to_owned)
                    })
                    .filter(|n| !n.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        db_targets.sort();
        let mut queues: Vec<Vec<Value>> = Vec::new();
        let mut engines: Vec<&'static str> = Vec::new();
        for t in &db_targets {
            let Ok(conn) = open_index_db(root, t) else {
                continue;
            };
            let use_fts = fts5_enabled(&conn) && !fts_expr.is_empty();
            if let Ok((db_hits, db_engine)) = search_one_target_db(
                &conn,
                Some(t),
                fts_expr.as_str(),
                use_fts,
                kind_filter.as_deref(),
                cur_flag,
                cap,
                q,
            ) {
                queues.push(db_hits);
                engines.push(db_engine);
            }
        }
        let mut cursors = vec![0usize; queues.len()];
        let mut merged: Vec<Value> = Vec::new();
        'merge: loop {
            let mut progressed = false;
            for (qi, queue) in queues.iter().enumerate() {
                if cursors[qi] < queue.len() {
                    merged.push(queue[cursors[qi]].clone());
                    cursors[qi] += 1;
                    progressed = true;
                    if merged.len() > cap as usize {
                        break 'merge;
                    }
                }
            }
            if !progressed {
                break;
            }
        }
        let engine = if engines.is_empty() {
            "like"
        } else if engines.iter().all(|&e| e == "fts5") {
            "fts5"
        } else if engines.contains(&"fts5") {
            "like_fallback"
        } else {
            "like"
        };
        (merged, engine, "unknown", false)
    };

    let truncated = hits.len() as i64 > cap;
    if truncated {
        hits.truncate(cap as usize);
    }
    let complete_scan = !truncated && !stale && freshness == "fresh";
    Ok(json!({
        "target": target_key,
        "query": q,
        "engine": engine,
        "freshness": freshness,
        "stale": stale,
        "current_only": current_only,
        "complete_scan": complete_scan,
        "truncated": truncated,
        "count": hits.len(),
        "hits": hits,
    }))
}

/// High-level graph/document outline from a target's index db without opening any blobs.
pub fn outline_report(root: &Path, target: &str, limit: usize) -> Result<Value, String> {
    let key = sanitize_target_key(target)?;
    let conn = open_index_db(root, &key)?;
    let cap = limit.clamp(1, 50) as i64;

    let mut by_kind: BTreeMap<String, i64> = BTreeMap::new();
    {
        let mut stmt = conn
            .prepare("SELECT doc_kind, COUNT(*) FROM documents WHERE target_key = ?1 GROUP BY doc_kind")
            .map_err(|e| format!("prepare outline kinds: {e}"))?;
        for row in stmt
            .query_map(params![key], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
            .map_err(|e| format!("query outline kinds: {e}"))?
            .flatten()
        {
            by_kind.insert(row.0, row.1);
        }
    }

    let mut by_edge: BTreeMap<String, i64> = BTreeMap::new();
    {
        let mut stmt = conn
            .prepare("SELECT edge_type, COUNT(*) FROM document_edges WHERE target_key = ?1 GROUP BY edge_type")
            .map_err(|e| format!("prepare outline edges: {e}"))?;
        for row in stmt
            .query_map(params![key], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
            .map_err(|e| format!("query outline edges: {e}"))?
            .flatten()
        {
            by_edge.insert(row.0, row.1);
        }
    }

    let versioned_urls: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM (SELECT doc_key FROM documents WHERE target_key = ?1 AND doc_kind IN ('asset','source_map') GROUP BY doc_key HAVING COUNT(*) > 1)",
            params![key],
            |r| r.get(0),
        )
        .unwrap_or(0);

    let mut top_docs = Vec::new();
    {
        let mut stmt = conn
            .prepare(
                "SELECT from_ref AS node_ref, COUNT(*) AS deg
                 FROM document_edges WHERE target_key = ?1
                 GROUP BY from_ref ORDER BY deg DESC LIMIT ?2",
            )
            .map_err(|e| format!("prepare outline hubs: {e}"))?;
        for row in stmt
            .query_map(params![key, cap], |r| {
                Ok(json!({
                    "ref": r.get::<_, String>(0)?,
                    "out_degree": r.get::<_, i64>(1)?,
                }))
            })
            .map_err(|e| format!("query outline hubs: {e}"))?
            .flatten()
        {
            top_docs.push(row);
        }
    }

    let js_symbols_total: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM js_symbols WHERE target_key = ?1",
            params![key],
            |r| r.get(0),
        )
        .unwrap_or(0);
    let js_calls_total: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM js_calls WHERE target_key = ?1",
            params![key],
            |r| r.get(0),
        )
        .unwrap_or(0);
    let js_dynamic_calls: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM js_calls WHERE target_key = ?1 AND is_dynamic = 1",
            params![key],
            |r| r.get(0),
        )
        .unwrap_or(0);

    Ok(json!({
        "target": key,
        "documents_by_kind": by_kind,
        "edges_by_type": by_edge,
        "versioned_asset_urls": versioned_urls,
        "js_call_graph": {
            "symbols": js_symbols_total,
            "calls": js_calls_total,
            "dynamic_calls": js_dynamic_calls,
        },
        "top_connected": top_docs,
    }))
}

/// Lists all versions (historical + current) recorded for a logical URL.
/// Matches either the original `doc_key` or the redacted `url` so queries with
/// sensitive query parameters still resolve cleanly.
pub fn versions_report(root: &Path, target: &str, url: &str) -> Result<Value, String> {
    let key = sanitize_target_key(target)?;
    let conn = open_index_db(root, &key)?;
    let mut stmt = conn
        .prepare(
            "SELECT doc_ref, doc_kind, version, is_current, content_hash, byte_len, captured_at, index_status
             FROM documents
             WHERE target_key = ?1 AND (doc_key = ?2 OR url = ?2) AND doc_kind IN ('asset','source_map','exchange')
             ORDER BY version ASC, item_id ASC",
        )
        .map_err(|e| format!("prepare versions: {e}"))?;
    let mut versions = Vec::new();
    for row in stmt
        .query_map(params![key, url.trim()], |r| {
            let is_cur: i64 = r.get(3)?;
            Ok(json!({
                "ref": r.get::<_, String>(0)?,
                "kind": r.get::<_, String>(1)?,
                "version": r.get::<_, i64>(2)?,
                "state": if is_cur != 0 { "current" } else { "historical" },
                "content_hash": r.get::<_, Option<String>>(4)?,
                "byte_len": r.get::<_, i64>(5)?,
                "captured_at": r.get::<_, i64>(6)?,
                "status": r.get::<_, String>(7)?,
            }))
        })
        .map_err(|e| format!("query versions: {e}"))?
        .flatten()
    {
        versions.push(row);
    }
    Ok(json!({
        "target": key,
        "url": url.trim(),
        "count": versions.len(),
        "versions": versions,
    }))
}

/// Bounded BFS traversal over `document_edges` in a target's index db.
pub fn trace_documents(
    root: &Path,
    target: &str,
    start_ref: &str,
    depth: usize,
    direction: TraceDirection,
    edge_types: &[String],
    limit: usize,
) -> Result<Value, String> {
    let key = sanitize_target_key(target)?;
    let conn = open_index_db(root, &key)?;
    let max_depth = depth.clamp(1, MAX_TRACE_DEPTH);
    let cap = limit.clamp(1, 200);
    let allowed: BTreeSet<String> = edge_types
        .iter()
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty())
        .collect();

    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut seen_edges: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut queue: VecDeque<(String, usize)> = VecDeque::new();
    let mut out_edges = Vec::new();
    let mut truncated = false;

    let start = start_ref.trim().to_owned();
    visited.insert(start.clone());
    queue.push_back((start.clone(), 0));

    while let Some((cur, d)) = queue.pop_front() {
        if d >= max_depth {
            continue;
        }
        let mut neighbors: Vec<(String, String, String, String)> = Vec::new();
        if matches!(direction, TraceDirection::Out | TraceDirection::Both) {
            let mut stmt = conn
                .prepare("SELECT from_ref, edge_type, to_ref, detail FROM document_edges WHERE target_key = ?1 AND from_ref = ?2")
                .map_err(|e| format!("prepare trace out: {e}"))?;
            for row in stmt
                .query_map(params![key, cur], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                })
                .map_err(|e| format!("query trace out: {e}"))?
                .flatten()
            {
                neighbors.push(row);
            }
        }
        if matches!(direction, TraceDirection::In | TraceDirection::Both) {
            let mut stmt = conn
                .prepare("SELECT from_ref, edge_type, to_ref, detail FROM document_edges WHERE target_key = ?1 AND to_ref = ?2")
                .map_err(|e| format!("prepare trace in: {e}"))?;
            for row in stmt
                .query_map(params![key, cur], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                })
                .map_err(|e| format!("query trace in: {e}"))?
                .flatten()
            {
                neighbors.push(row);
            }
        }
        for (f, et, t, detail) in neighbors {
            if !allowed.is_empty() && !allowed.contains(&et) {
                continue;
            }
            if seen_edges.insert((f.clone(), et.clone(), t.clone())) {
                if out_edges.len() >= cap {
                    truncated = true;
                    break;
                }
                out_edges.push(json!({
                    "depth": d + 1,
                    "from": f,
                    "edge_type": et,
                    "to": t,
                    "detail": detail,
                }));
            }
            let next = if f == cur { t } else { f };
            if visited.len() < cap && visited.insert(next.clone()) {
                queue.push_back((next, d + 1));
            }
        }
        if truncated {
            break;
        }
    }

    Ok(json!({
        "target": key,
        "start": start,
        "depth": max_depth,
        "direction": direction.label(),
        "visited_count": visited.len(),
        "edges": out_edges,
        "truncated": truncated,
    }))
}

struct JsIndexMeta {
    freshness: &'static str,
    stale: bool,
    parsed_assets: i64,
    expected_assets: i64,
    unparsed_assets: i64,
    truncated_assets: i64,
    dynamic_calls: i64,
}

impl JsIndexMeta {
    fn complete_scan(&self, truncated: bool) -> bool {
        !truncated
            && !self.stale
            && self.freshness == "fresh"
            && self.parsed_assets == self.expected_assets
            && self.unparsed_assets == 0
            && self.truncated_assets == 0
    }

    fn parse_coverage_json(&self) -> Value {
        json!({
            "parsed_assets": self.parsed_assets,
            "expected_assets": self.expected_assets,
            "unparsed_assets": self.unparsed_assets,
            "truncated_assets": self.truncated_assets,
            "dynamic_calls": self.dynamic_calls,
        })
    }
}

fn read_js_index_meta(
    conn: &Connection,
    target_key: &str,
    live_manifest_digest: Option<&str>,
) -> Result<JsIndexMeta, String> {
    let stored: Option<String> = conn
        .query_row(
            "SELECT manifest_digest FROM index_targets WHERE target_key = ?1",
            params![target_key],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| format!("query js index freshness: {e}"))?;
    let (freshness, stale) = match stored {
        None => ("missing", true),
        Some(ref d) if live_manifest_digest.is_some_and(|live| live != d) => ("stale", true),
        Some(_) if live_manifest_digest.is_some() => ("fresh", false),
        Some(_) => ("unknown", false),
    };
    let expected_assets: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM documents WHERE target_key = ?1 AND doc_kind = 'asset' AND is_current = 1 AND stored = 1",
            params![target_key],
            |r| r.get(0),
        )
        .map_err(|e| format!("query expected js assets: {e}"))?;
    let (parsed_assets, truncated_assets, dynamic_calls): (i64, i64, i64) = conn
        .query_row(
            "SELECT COUNT(*), COALESCE(SUM(truncated), 0), COALESCE(SUM(dynamic_calls), 0)
             FROM js_parsed_assets WHERE target_key = ?1",
            params![target_key],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(|e| format!("query parsed js assets stats: {e}"))?;
    let unparsed_assets = expected_assets.saturating_sub(parsed_assets).max(0);
    Ok(JsIndexMeta {
        freshness,
        stale,
        parsed_assets,
        expected_assets,
        unparsed_assets,
        truncated_assets,
        dynamic_calls,
    })
}

/// Filter and ranking options for [`js_symbols_report_filtered`].
#[derive(Clone, Debug, Default)]
pub struct JsSymbolsFilter<'a> {
    pub asset_id: Option<u64>,
    pub query: Option<&'a str>,
    pub use_regex: bool,
    pub exported_only: bool,
    pub hide_anon: bool,
    pub min_name_len: usize,
    pub sort_by: Option<&'a str>,
    pub limit: usize,
    pub live_manifest_digest: Option<&'a str>,
}

/// Lists extracted JavaScript symbols (functions, arrows, methods, classes) from a target's index db.
pub fn js_symbols_report(
    root: &Path,
    target: &str,
    asset_id: Option<u64>,
    query: Option<&str>,
    limit: usize,
    live_manifest_digest: Option<&str>,
) -> Result<Value, String> {
    js_symbols_report_filtered(
        root,
        target,
        JsSymbolsFilter {
            asset_id,
            query,
            limit,
            live_manifest_digest,
            ..Default::default()
        },
    )
}

/// Lists extracted JavaScript symbols with optional regex/export/length filters
/// and call-graph ranking (`out_degree`, `in_degree`, `exported`, `location`).
pub fn js_symbols_report_filtered(
    root: &Path,
    target: &str,
    filter: JsSymbolsFilter<'_>,
) -> Result<Value, String> {
    let key = sanitize_target_key(target)?;
    let conn = open_index_db(root, &key)?;
    let meta = read_js_index_meta(&conn, &key, filter.live_manifest_digest)?;
    let cap = filter.limit.clamp(1, 200);
    let asset_filter = filter.asset_id.map(|id| format!("web:{key}/asset/{id}"));
    let q_trimmed = filter.query.map(str::trim).filter(|s| !s.is_empty());
    let regex_re = if filter.use_regex {
        if let Some(q) = q_trimmed {
            Some(
                regex::RegexBuilder::new(q)
                    .case_insensitive(true)
                    .size_limit(1 << 20)
                    .build()
                    .map_err(|e| format!("Invalid regex: {e}"))?,
            )
        } else {
            None
        }
    } else {
        None
    };
    let q_like = (!filter.use_regex)
        .then_some(q_trimmed)
        .flatten()
        .map(|s| format!("%{}%", s.to_ascii_lowercase()));

    let sort_mode = filter
        .sort_by
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("location");

    let mut stmt = conn
        .prepare(
            "SELECT s.asset_ref, COALESCE(p.asset_url, ''), s.symbol_id, s.name, s.qualified_name,
                    s.kind, s.line, s.col, s.end_line, s.is_exported,
                    COALESCE(oc.out_deg, 0), COALESCE(ic.in_deg, 0)
             FROM js_symbols s
             LEFT JOIN js_parsed_assets p
               ON p.target_key = s.target_key AND p.asset_ref = s.asset_ref
             LEFT JOIN (
                 SELECT caller_asset_ref, caller_symbol_id, COUNT(*) AS out_deg
                 FROM js_calls
                 WHERE target_key = ?1
                 GROUP BY caller_asset_ref, caller_symbol_id
             ) oc
               ON oc.caller_asset_ref = s.asset_ref AND oc.caller_symbol_id = s.symbol_id
             LEFT JOIN (
                 SELECT callee_asset_ref, callee_symbol_id, COUNT(*) AS in_deg
                 FROM js_calls
                 WHERE target_key = ?1 AND callee_asset_ref IS NOT NULL AND callee_symbol_id IS NOT NULL
                 GROUP BY callee_asset_ref, callee_symbol_id
             ) ic
               ON ic.callee_asset_ref = s.asset_ref AND ic.callee_symbol_id = s.symbol_id
             WHERE s.target_key = ?1
               AND (?2 IS NULL OR s.asset_ref = ?2)
               AND (?3 IS NULL OR LOWER(s.name) LIKE ?3 OR LOWER(s.qualified_name) LIKE ?3)
               AND (?4 = 0 OR s.is_exported = 1)",
        )
        .map_err(|e| format!("prepare js_symbols_report: {e}"))?;

    struct SymRow {
        asset_ref: String,
        line: i64,
        col: i64,
        out_degree: i64,
        in_degree: i64,
        exported: bool,
        json: Value,
    }

    let mut collected = Vec::new();
    let exported_flag: i64 = if filter.exported_only { 1 } else { 0 };
    let rows = stmt
        .query_map(params![key, asset_filter, q_like, exported_flag], |r| {
            let asset_ref: String = r.get(0)?;
            let url: String = r.get(1)?;
            let symbol_id: String = r.get(2)?;
            let name: String = r.get(3)?;
            let qualified_name: String = r.get(4)?;
            let kind: String = r.get(5)?;
            let line: i64 = r.get(6)?;
            let col: i64 = r.get(7)?;
            let end_line: i64 = r.get(8)?;
            let exported = r.get::<_, i64>(9)? != 0;
            let out_degree: i64 = r.get(10)?;
            let in_degree: i64 = r.get(11)?;
            Ok((
                asset_ref,
                url,
                symbol_id,
                name,
                qualified_name,
                kind,
                line,
                col,
                end_line,
                exported,
                out_degree,
                in_degree,
            ))
        })
        .map_err(|e| format!("query js_symbols_report: {e}"))?;
    for row in rows {
        let (
            asset_ref,
            url,
            symbol_id,
            name,
            qualified_name,
            kind,
            line,
            col,
            end_line,
            exported,
            out_degree,
            in_degree,
        ) = row.map_err(|e| format!("read js_symbols_report row: {e}"))?;
        if filter.hide_anon && name.starts_with("<anon") {
            continue;
        }
        if filter.min_name_len > 0 && name.chars().count() < filter.min_name_len {
            continue;
        }
        if let Some(re) = &regex_re
            && !re.is_match(&name)
            && !re.is_match(&qualified_name)
        {
            continue;
        }
        let json = json!({
            "asset_ref": asset_ref,
            "url": url,
            "symbol_id": symbol_id,
            "name": name,
            "qualified_name": qualified_name,
            "kind": kind,
            "line": line,
            "col": col,
            "end_line": end_line,
            "exported": exported,
            "out_degree": out_degree,
            "in_degree": in_degree,
        });
        collected.push(SymRow {
            asset_ref,
            line,
            col,
            out_degree,
            in_degree,
            exported,
            json,
        });
    }

    match sort_mode {
        "out_degree" => collected.sort_by(|a, b| {
            b.out_degree
                .cmp(&a.out_degree)
                .then_with(|| b.exported.cmp(&a.exported))
                .then_with(|| a.asset_ref.cmp(&b.asset_ref))
                .then_with(|| a.line.cmp(&b.line))
                .then_with(|| a.col.cmp(&b.col))
        }),
        "in_degree" => collected.sort_by(|a, b| {
            b.in_degree
                .cmp(&a.in_degree)
                .then_with(|| b.out_degree.cmp(&a.out_degree))
                .then_with(|| a.asset_ref.cmp(&b.asset_ref))
                .then_with(|| a.line.cmp(&b.line))
                .then_with(|| a.col.cmp(&b.col))
        }),
        "exported" => collected.sort_by(|a, b| {
            b.exported
                .cmp(&a.exported)
                .then_with(|| b.out_degree.cmp(&a.out_degree))
                .then_with(|| a.asset_ref.cmp(&b.asset_ref))
                .then_with(|| a.line.cmp(&b.line))
                .then_with(|| a.col.cmp(&b.col))
        }),
        _ => collected.sort_by(|a, b| {
            a.asset_ref
                .cmp(&b.asset_ref)
                .then_with(|| a.line.cmp(&b.line))
                .then_with(|| a.col.cmp(&b.col))
        }),
    }

    let total_matched = collected.len();
    let truncated = total_matched > cap;
    let items: Vec<Value> = collected.into_iter().take(cap).map(|r| r.json).collect();
    let unique_symbols: BTreeSet<(&str, &str)> = items
        .iter()
        .filter_map(|item| Some((item["asset_ref"].as_str()?, item["symbol_id"].as_str()?)))
        .collect();

    Ok(json!({
        "target": key,
        "analysis_kind": "static_ast",
        "freshness": meta.freshness,
        "stale": meta.stale,
        "complete_scan": meta.complete_scan(truncated),
        "parse_coverage": meta.parse_coverage_json(),
        "sort_by": sort_mode,
        "total_matched": total_matched,
        "count": items.len(),
        "unique_symbols": unique_symbols.len(),
        "truncated": truncated,
        "symbols": items,
    }))
}

/// Returns all static callers invoking a JavaScript function (`caller -> name`).
pub fn js_callers_report(
    root: &Path,
    target: &str,
    name: &str,
    asset_id: Option<u64>,
    limit: usize,
    live_manifest_digest: Option<&str>,
) -> Result<Value, String> {
    let key = sanitize_target_key(target)?;
    let fn_name = name.trim();
    if fn_name.is_empty() {
        return Err("Missing function name for action=callers".into());
    }
    let conn = open_index_db(root, &key)?;
    let meta = read_js_index_meta(&conn, &key, live_manifest_digest)?;
    let cap = limit.clamp(1, 200);
    let fetch_cap = (cap + 1) as i64;
    let asset_filter = asset_id.map(|id| format!("web:{key}/asset/{id}"));

    let mut stmt = conn
        .prepare(
            "SELECT c.caller_asset_ref, COALESCE(p.asset_url, ''), c.caller_symbol_id, c.caller_name,
                    c.callee_name, c.callee_asset_ref, c.callee_symbol_id,
                    c.line, c.col, c.resolution, c.is_dynamic
             FROM js_calls c
             LEFT JOIN js_parsed_assets p
               ON p.target_key = c.target_key AND p.asset_ref = c.caller_asset_ref
             WHERE c.target_key = ?1
               AND (c.callee_short_name = ?2 OR c.callee_name = ?2)
               AND (?3 IS NULL OR c.callee_asset_ref = ?3 OR c.caller_asset_ref = ?3)
             ORDER BY c.caller_asset_ref ASC, c.line ASC, c.col ASC
             LIMIT ?4",
        )
        .map_err(|e| format!("prepare js_callers_report: {e}"))?;

    let mut callers = Vec::new();
    let rows = stmt
        .query_map(params![key, fn_name, asset_filter, fetch_cap], |r| {
            Ok(json!({
                "caller_asset_ref": r.get::<_, String>(0)?,
                "url": r.get::<_, String>(1)?,
                "caller_symbol_id": r.get::<_, String>(2)?,
                "caller": r.get::<_, String>(3)?,
                "callee": r.get::<_, String>(4)?,
                "callee_asset_ref": r.get::<_, Option<String>>(5)?,
                "callee_symbol_id": r.get::<_, Option<String>>(6)?,
                "line": r.get::<_, i64>(7)?,
                "col": r.get::<_, i64>(8)?,
                "resolution": r.get::<_, String>(9)?,
                "is_dynamic": r.get::<_, i64>(10)? != 0,
            }))
        })
        .map_err(|e| format!("query js_callers_report: {e}"))?;
    for row in rows {
        callers.push(row.map_err(|e| format!("read js_callers_report row: {e}"))?);
    }
    let truncated = callers.len() > cap;
    callers.truncate(cap);
    let unique_callers: BTreeSet<(&str, &str)> = callers
        .iter()
        .filter_map(|c| {
            Some((
                c["caller_asset_ref"].as_str()?,
                c["caller_symbol_id"].as_str()?,
            ))
        })
        .collect();

    Ok(json!({
        "target": key,
        "function": fn_name,
        "analysis_kind": "static_ast",
        "freshness": meta.freshness,
        "stale": meta.stale,
        "complete_scan": meta.complete_scan(truncated),
        "parse_coverage": meta.parse_coverage_json(),
        "count": callers.len(),
        "unique_callers": unique_callers.len(),
        "truncated": truncated,
        "callers": callers,
    }))
}

/// Returns all static callees invoked inside a JavaScript function (`name -> callee`).
pub fn js_callees_report(
    root: &Path,
    target: &str,
    name: &str,
    asset_id: Option<u64>,
    limit: usize,
    live_manifest_digest: Option<&str>,
) -> Result<Value, String> {
    let key = sanitize_target_key(target)?;
    let fn_name = name.trim();
    if fn_name.is_empty() {
        return Err("Missing function name for action=callees".into());
    }
    let conn = open_index_db(root, &key)?;
    let meta = read_js_index_meta(&conn, &key, live_manifest_digest)?;
    let cap = limit.clamp(1, 200);
    let fetch_cap = (cap + 1) as i64;
    let asset_filter = asset_id.map(|id| format!("web:{key}/asset/{id}"));

    let mut stmt = conn
        .prepare(
            "SELECT c.caller_asset_ref, COALESCE(p.asset_url, ''), c.caller_symbol_id, c.caller_name,
                    c.callee_name, c.callee_short_name, c.callee_asset_ref, c.callee_symbol_id,
                    c.line, c.col, c.resolution, c.is_dynamic
             FROM js_calls c
             LEFT JOIN js_parsed_assets p
               ON p.target_key = c.target_key AND p.asset_ref = c.caller_asset_ref
             WHERE c.target_key = ?1
               AND (c.caller_name = ?2 OR c.caller_symbol_id = ?2)
               AND (?3 IS NULL OR c.caller_asset_ref = ?3)
             ORDER BY c.line ASC, c.col ASC
             LIMIT ?4",
        )
        .map_err(|e| format!("prepare js_callees_report: {e}"))?;

    let mut callees = Vec::new();
    let rows = stmt
        .query_map(params![key, fn_name, asset_filter, fetch_cap], |r| {
            Ok(json!({
                "caller_asset_ref": r.get::<_, String>(0)?,
                "url": r.get::<_, String>(1)?,
                "caller_symbol_id": r.get::<_, String>(2)?,
                "caller": r.get::<_, String>(3)?,
                "callee": r.get::<_, String>(4)?,
                "callee_short_name": r.get::<_, String>(5)?,
                "callee_asset_ref": r.get::<_, Option<String>>(6)?,
                "callee_symbol_id": r.get::<_, Option<String>>(7)?,
                "line": r.get::<_, i64>(8)?,
                "col": r.get::<_, i64>(9)?,
                "resolution": r.get::<_, String>(10)?,
                "is_dynamic": r.get::<_, i64>(11)? != 0,
            }))
        })
        .map_err(|e| format!("query js_callees_report: {e}"))?;
    for row in rows {
        callees.push(row.map_err(|e| format!("read js_callees_report row: {e}"))?);
    }
    let truncated = callees.len() > cap;
    callees.truncate(cap);
    let unique_callees: BTreeSet<(&str, &str)> = callees
        .iter()
        .filter_map(|c| {
            let asset = c["callee_asset_ref"].as_str().unwrap_or("");
            let sym = c["callee_symbol_id"]
                .as_str()
                .or_else(|| c["callee"].as_str())?;
            Some((asset, sym))
        })
        .collect();

    Ok(json!({
        "target": key,
        "function": fn_name,
        "analysis_kind": "static_ast",
        "freshness": meta.freshness,
        "stale": meta.stale,
        "complete_scan": meta.complete_scan(truncated),
        "parse_coverage": meta.parse_coverage_json(),
        "count": callees.len(),
        "unique_callees": unique_callees.len(),
        "truncated": truncated,
        "callees": callees,
    }))
}

/// Bounded BFS over JavaScript `CALLS` edges (`in` = callers/impact, `out` = callees, `both`).
pub fn js_trace_report(
    root: &Path,
    target: &str,
    name: &str,
    direction: TraceDirection,
    depth: usize,
    limit: usize,
    live_manifest_digest: Option<&str>,
) -> Result<Value, String> {
    let key = sanitize_target_key(target)?;
    let start = name.trim().to_owned();
    if start.is_empty() {
        return Err("Missing function name for action=js_trace".into());
    }
    let conn = open_index_db(root, &key)?;
    let meta = read_js_index_meta(&conn, &key, live_manifest_digest)?;
    let max_depth = depth.clamp(1, MAX_TRACE_DEPTH);
    let cap = limit.clamp(1, 200);

    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut seen_edges: BTreeSet<(String, String, i64, i64)> = BTreeSet::new();
    let mut queue: VecDeque<(String, usize)> = VecDeque::new();
    let mut edges = Vec::new();
    let mut truncated = false;

    visited.insert(start.clone());
    queue.push_back((start.clone(), 0));

    while let Some((cur, d)) = queue.pop_front() {
        if d >= max_depth {
            continue;
        }
        let mut step_edges: Vec<(String, String, String, i64, i64, String, bool)> = Vec::new();
        if matches!(direction, TraceDirection::Out | TraceDirection::Both) {
            let mut stmt = conn
                .prepare(
                    "SELECT caller_name, callee_short_name, caller_asset_ref, line, col, resolution, is_dynamic
                     FROM js_calls
                     WHERE target_key = ?1 AND caller_name = ?2",
                )
                .map_err(|e| format!("prepare js_trace out: {e}"))?;
            let rows = stmt
                .query_map(params![key, cur], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, i64>(6)? != 0,
                    ))
                })
                .map_err(|e| format!("query js_trace out: {e}"))?;
            for row in rows {
                step_edges.push(row.map_err(|e| format!("read js_trace out row: {e}"))?);
            }
        }
        if matches!(direction, TraceDirection::In | TraceDirection::Both) {
            let mut stmt = conn
                .prepare(
                    "SELECT caller_name, callee_short_name, caller_asset_ref, line, col, resolution, is_dynamic
                     FROM js_calls
                     WHERE target_key = ?1 AND (callee_short_name = ?2 OR callee_name = ?2)",
                )
                .map_err(|e| format!("prepare js_trace in: {e}"))?;
            let rows = stmt
                .query_map(params![key, cur], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, i64>(6)? != 0,
                    ))
                })
                .map_err(|e| format!("query js_trace in: {e}"))?;
            for row in rows {
                step_edges.push(row.map_err(|e| format!("read js_trace in row: {e}"))?);
            }
        }
        for (caller, callee, asset_ref, line, col, resolution, is_dynamic) in step_edges {
            if !seen_edges.insert((caller.clone(), callee.clone(), line, col)) {
                continue;
            }
            if edges.len() >= cap {
                truncated = true;
                break;
            }
            edges.push(json!({
                "depth": d + 1,
                "from": caller,
                "edge_type": "CALLS",
                "to": callee,
                "asset_ref": asset_ref,
                "line": line,
                "col": col,
                "resolution": resolution,
                "is_dynamic": is_dynamic,
            }));
            let next = if caller == cur { callee } else { caller };
            if next != "<module>" && next != "<computed>" && visited.len() < cap && visited.insert(next.clone()) {
                queue.push_back((next, d + 1));
            }
        }
        if truncated {
            break;
        }
    }

    Ok(json!({
        "target": key,
        "start": start,
        "direction": direction.label(),
        "depth": max_depth,
        "analysis_kind": "static_ast",
        "freshness": meta.freshness,
        "stale": meta.stale,
        "complete_scan": meta.complete_scan(truncated),
        "parse_coverage": meta.parse_coverage_json(),
        "visited_count": visited.len(),
        "count": edges.len(),
        "truncated": truncated,
        "edges": edges,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::kibo::web_memory::{
        extract_js_from_exchange, record_exchange, save_manifest,
    };

    #[test]
    fn incremental_sync_version_history_coverage_and_trace_work() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let mut m = WebManifest::new("idx.test", 100).unwrap();
        let req = b"GET /app HTTP/1.1\r\nHost: idx.test\r\n\r\n";
        let resp1 = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><head><script src=\"/a.js\"></script></head><body><script>const v = 1;</script></body></html>";
        let (eid, _, _) = record_exchange(root, &mut m, "proxy_history", "history:1", "GET", "https://idx.test/app", Some(200), req, Some(resp1), 100).unwrap();
        extract_js_from_exchange(root, &mut m, eid.unwrap(), false, 100).unwrap();
        save_manifest(root, &mut m).unwrap();

        let s1 = sync_manifest_to_index(root, &m, false).unwrap();
        assert_eq!(s1.status, "unchanged", "save_manifest already synced index.db");
        assert_eq!(s1.generation, 1);
        assert_eq!(s1.coverage_gaps, 1); // pending /a.js ref

        // Force rebuild => rebuilt (generation 2).
        let s2 = sync_manifest_to_index(root, &m, true).unwrap();
        assert_eq!(s2.status, "rebuilt");
        assert_eq!(s2.generation, 2);

        // Re-capture the same inline script URL with changed content => strict replace in place.
        let resp2 = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><body><script>const v = 2;</script></body></html>";
        let (eid2, _, _) = record_exchange(root, &mut m, "proxy_history", "history:2", "GET", "https://idx.test/app", Some(200), req, Some(resp2), 200).unwrap();
        extract_js_from_exchange(root, &mut m, eid2.unwrap(), false, 200).unwrap();
        save_manifest(root, &mut m).unwrap();

        let s3 = sync_manifest_to_index(root, &m, false).unwrap();
        assert_eq!(s3.status, "unchanged", "save_manifest already synced v2");
        assert_eq!(s3.generation, 3);

        let vers = versions_report(root, "idx.test", "https://idx.test/app#kibo-inline-script-1").unwrap();
        assert_eq!(vers["count"], 1, "strict replace keeps a single current version per URL");
        assert_eq!(vers["versions"][0]["state"], "current");

        let cov = coverage_report(root, "idx.test").unwrap();
        assert_eq!(cov["indexed"], true);
        assert_eq!(cov["gaps_by_kind"]["pending_ref"], 1);

        let outline = outline_report(root, "idx.test", 10).unwrap();
        assert_eq!(outline["versioned_asset_urls"], 0, "no URL keeps more than one version under strict replace");

        // The inline asset's parent flipped to ex/2 on strict replace, so trace from the host.
        let tr = trace_documents(root, "idx.test", "host:idx.test", 2, TraceDirection::Out, &[], 20).unwrap();
        assert!(tr["edges"].as_array().unwrap().len() >= 3, "host must expose exchanges and reach the current asset");

        // Freshness check: matching digest => fresh, mismatched digest => stale.
        let live_digest = manifest_metadata_digest(&m);
        let fresh = coverage_report_with_freshness(root, "idx.test", Some(&live_digest)).unwrap();
        assert_eq!(fresh["freshness"], "fresh");
        assert_eq!(fresh["stale"], false);
        assert_eq!(fresh["status"], "partial"); // 1 pending_ref gap

        let stale = coverage_report_with_freshness(root, "idx.test", Some("deadbeef")).unwrap();
        assert_eq!(stale["freshness"], "stale");
        assert_eq!(stale["stale"], true);
        assert_eq!(stale["status"], "stale");

        // Fast metadata search (FTS5 BM25 or LIKE fallback) respects current_only and freshness.
        let all_hits = search_index(root, Some("idx.test"), "inline-script", Some("asset"), false, 10, Some(&live_digest)).unwrap();
        assert_eq!(all_hits["count"], 1, "replaced asset must not leave a historical row behind");
        assert_eq!(all_hits["complete_scan"], true);
        let cur_hits = search_index(root, Some("idx.test"), "inline-script", Some("asset"), true, 10, Some(&live_digest)).unwrap();
        assert_eq!(cur_hits["count"], 1);
        assert_eq!(cur_hits["hits"][0]["state"], "current");

        // Stale digest => complete_scan must be false!
        let stale_search = search_index(root, Some("idx.test"), "inline-script", Some("asset"), false, 10, Some("deadbeef")).unwrap();
        assert_eq!(stale_search["stale"], true);
        assert_eq!(stale_search["complete_scan"], false);

        // Status "indexing" MUST be restored to "partial"/"ready" on unchanged sync (never stuck).
        set_target_status(root, "idx.test", "indexing").unwrap();
        let indexing = coverage_report_with_freshness(root, "idx.test", Some(&live_digest)).unwrap();
        assert_eq!(indexing["status"], "indexing");
        let after_noop = sync_manifest_to_index(root, &m, false).unwrap();
        assert_eq!(after_noop.status, "unchanged");
        let restored = coverage_report_with_freshness(root, "idx.test", Some(&live_digest)).unwrap();
        assert_eq!(restored["status"], "partial");

        // True document-level incremental sync: adding 1 exchange writes only the new doc + skipped existing.
        let resp3 = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nhello";
        record_exchange(root, &mut m, "proxy_history", "history:3", "GET", "https://idx.test/ping?token=secret123&page=2", Some(200), req, Some(resp3), 300).unwrap();
        let inc = sync_manifest_to_index(root, &m, false).unwrap();
        assert_eq!(inc.documents_upserted, 1, "only the new document should be written");
        assert!(inc.documents_skipped >= 4, "existing documents must be skipped: {inc:?}");

        // Sensitive query param value must be redacted in SQLite.
        let ping_hits = search_index(root, Some("idx.test"), "ping", Some("exchange"), false, 10, None).unwrap();
        assert_eq!(ping_hits["count"], 1);
        let stored_url = ping_hits["hits"][0]["url"].as_str().unwrap();
        assert!(stored_url.contains("token=[REDACTED]"), "{stored_url}");
        assert!(stored_url.contains("page=2"), "{stored_url}");
        assert!(!stored_url.contains("secret123"), "{stored_url}");

        // Rebuild vs incremental equivalence.
        let reb = sync_manifest_to_index(root, &m, true).unwrap();
        assert_eq!(reb.documents_total, inc.documents_total);
        assert_eq!(reb.edges_total, inc.edges_total);
        assert_eq!(reb.coverage_gaps, inc.coverage_gaps);
    }

    #[test]
    fn schema_version_mismatch_migrates_cleanly_and_missing_index_reports_incomplete() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        private_files::ensure_directory(root).unwrap();
        // Missing index => freshness=missing, complete_scan=false.
        let miss = search_index(root, Some("ghost.test"), "app", None, false, 10, None).unwrap();
        assert_eq!(miss["freshness"], "missing");
        assert_eq!(miss["stale"], true);
        assert_eq!(miss["complete_scan"], false);

        // Newer unsupported schema version => refuse without dropping existing tables.
        let conn = open_index_db(root, "ghost.test").unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO index_meta(key, value) VALUES ('schema_version', '999')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO index_meta(key, value) VALUES ('sentinel', 'keep')",
            [],
        )
        .unwrap();
        drop(conn);
        let newer_err = open_index_db(root, "ghost.test").unwrap_err();
        assert!(newer_err.contains("newer"), "{newer_err}");

        // Older incompatible schema version => cleanly migrated.
        let conn_raw = Connection::open(index_db_path(root, "ghost.test")).unwrap();
        conn_raw
            .execute(
                "INSERT OR REPLACE INTO index_meta(key, value) VALUES ('schema_version', '1')",
                [],
            )
            .unwrap();
        drop(conn_raw);
        let conn2 = open_index_db(root, "ghost.test").unwrap();
        let ver: String = conn2
            .query_row("SELECT value FROM index_meta WHERE key = 'schema_version'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ver, WEB_INDEX_SCHEMA_VERSION.to_string());
    }

    #[test]
    fn per_target_index_dbs_isolate_targets_and_global_search_fans_out() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        let mut a = WebManifest::new("alpha.test", 100).unwrap();
        let req_a = b"GET /app HTTP/1.1\r\nHost: alpha.test\r\n\r\n";
        let resp_a = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><body>alpha landing page</body></html>";
        record_exchange(root, &mut a, "proxy_history", "history:1", "GET", "https://alpha.test/app", Some(200), req_a, Some(resp_a), 100).unwrap();
        save_manifest(root, &mut a).unwrap();

        let mut b = WebManifest::new("beta.test", 100).unwrap();
        let req_b = b"GET /app HTTP/1.1\r\nHost: beta.test\r\n\r\n";
        let resp_b = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><body>beta landing page</body></html>";
        record_exchange(root, &mut b, "proxy_history", "history:1", "GET", "https://beta.test/app", Some(200), req_b, Some(resp_b), 100).unwrap();
        save_manifest(root, &mut b).unwrap();

        // Each target owns its own rebuildable sidecar db; no shared index.db.
        assert!(index_db_path(root, "alpha.test").exists());
        assert!(index_db_path(root, "beta.test").exists());
        assert!(!root.join(WEB_INDEX_FILENAME).exists());

        // Per-target search stays scoped to that target's db. Bodies are never
        // indexed, so match on metadata (the URL) instead of body words.
        let only_a = search_index(root, Some("alpha.test"), "app", None, false, 10, None).unwrap();
        assert_eq!(only_a["count"], 1);
        assert_eq!(only_a["hits"][0]["target"], "alpha.test");

        // Global search fans out over every per-target db.
        let all = search_index(root, None, "app", None, false, 10, None).unwrap();
        assert_eq!(all["count"], 2);
        let targets: Vec<&str> = all["hits"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|h| h["target"].as_str())
            .collect();
        assert!(targets.contains(&"alpha.test"), "{targets:?}");
        assert!(targets.contains(&"beta.test"), "{targets:?}");

        // Deleting one sidecar rebuilds only that target; the other is untouched.
        std::fs::remove_file(index_db_path(root, "alpha.test")).unwrap();
        let resync = sync_manifest_to_index(root, &a, false).unwrap();
        assert_eq!(
            resync.documents_upserted, resync.documents_total,
            "missing sidecar must fully rewrite from the manifest: {resync:?}"
        );
        let only_a2 = search_index(root, Some("alpha.test"), "app", None, false, 10, None).unwrap();
        assert_eq!(only_a2["count"], 1);
        let still_b = search_index(root, Some("beta.test"), "app", None, false, 10, None).unwrap();
        assert_eq!(still_b["count"], 1);
    }

    #[test]
    fn legacy_global_index_db_is_retired_on_first_per_target_open() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        private_files::ensure_directory(root).unwrap();
        {
            let conn = Connection::open(root.join(WEB_INDEX_FILENAME)).unwrap();
            conn.execute_batch(
                "CREATE TABLE documents(doc_ref TEXT);
                 INSERT INTO documents VALUES ('legacy');",
            )
            .unwrap();
        }
        assert!(root.join(WEB_INDEX_FILENAME).exists());

        let conn = open_index_db(root, "alpha.test").unwrap();
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM documents", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0, "per-target db starts empty; the manifest is the source of truth");
        assert!(!root.join(WEB_INDEX_FILENAME).exists(), "legacy file must be renamed aside");
        assert!(root.join("index.db.legacy").exists());
    }

    #[test]
    fn metadata_only_update_invalidates_freshness_and_matches_rebuild() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let mut m = WebManifest::new("meta.test", 100).unwrap();
        let req = b"GET /items HTTP/1.1\r\nHost: meta.test\r\n\r\n";
        let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nok";
        record_exchange(
            root,
            &mut m,
            "proxy_history",
            "history:1",
            "GET",
            "https://meta.test/items",
            Some(200),
            req,
            Some(resp),
            100,
        )
        .unwrap();
        save_manifest(root, &mut m).unwrap();

        let d1 = manifest_metadata_digest(&m);
        // Metadata-only change (same status, same sha256, different content_type & method).
        m.exchanges[0].method = "POST".into();
        m.exchanges[0].content_type = Some("application/json".into());
        let d2 = manifest_metadata_digest(&m);
        assert_ne!(d1, d2, "metadata change must alter manifest_metadata_digest");

        let stale = coverage_report_with_freshness(root, "meta.test", Some(&d2)).unwrap();
        assert_eq!(stale["freshness"], "stale");
        assert_eq!(stale["stale"], true);

        let inc = sync_manifest_to_index(root, &m, false).unwrap();
        assert_eq!(inc.documents_upserted, 1, "metadata-only update must re-upsert document");

        let conn = open_index_db(root, "meta.test").unwrap();
        let (inc_method, inc_ct): (Option<String>, Option<String>) = conn
            .query_row(
                "SELECT method, content_type FROM documents WHERE target_key = 'meta.test' AND doc_ref = 'web:meta.test/ex/1'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(inc_method.as_deref(), Some("POST"));
        assert_eq!(inc_ct.as_deref(), Some("application/json"));

        let reb = sync_manifest_to_index(root, &m, true).unwrap();
        assert_eq!(reb.documents_total, inc.documents_total);
        assert_eq!(reb.edges_total, inc.edges_total);
        assert_eq!(reb.coverage_gaps, inc.coverage_gaps);
    }

    #[test]
    fn js_call_graph_persists_same_file_cross_file_callers_callees_and_trace() {
        use crate::agents::kibo::web_memory::record_asset;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let mut m = WebManifest::new("cg.test", 100).unwrap();

        let app_js = br#"
            function calculate() {
                return total();
            }
            function total() {
                return sharedTax(100);
            }
            function render() {
                calculate();
            }
        "#;
        let util_js = br#"
            export function sharedTax(n) {
                return n + 10;
            }
        "#;

        record_asset(
            root,
            &mut m,
            "https://cg.test/assets/app.js",
            "https://cg.test/assets/app.js",
            "js",
            "script_src",
            "same_host",
            "fetch",
            false,
            None,
            None,
            None,
            None,
            Some(200),
            Some("application/javascript".into()),
            app_js,
            100,
        )
        .unwrap();
        save_manifest(root, &mut m).unwrap();

        // Initially sharedTax is unresolved.
        let live_d1 = manifest_metadata_digest(&m);
        let before = js_callees_report(root, "cg.test", "total", None, 20, Some(&live_d1)).unwrap();
        assert_eq!(before["analysis_kind"], "static_ast");
        assert_eq!(before["freshness"], "fresh");
        assert_eq!(before["stale"], false);
        assert_eq!(before["complete_scan"], true);
        assert_eq!(before["parse_coverage"]["parsed_assets"], 1);
        assert_eq!(before["count"], 1);
        assert_eq!(before["unique_callees"], 1);
        assert_eq!(before["truncated"], false);
        assert_eq!(before["callees"][0]["callee"], "sharedTax");
        assert_eq!(before["callees"][0]["resolution"], "unresolved");

        // Exact limit match (count == limit == 1) must NOT set truncated=true.
        let exact = js_callees_report(root, "cg.test", "total", None, 1, Some(&live_d1)).unwrap();
        assert_eq!(exact["count"], 1);
        assert_eq!(exact["truncated"], false);

        // Unknown freshness (no live digest supplied) must NOT claim complete_scan=true.
        let unk = js_callees_report(root, "cg.test", "total", None, 20, None).unwrap();
        assert_eq!(unk["freshness"], "unknown");
        assert_eq!(unk["complete_scan"], false);

        // Add util.js => cross_file resolution connects total() -> sharedTax().
        record_asset(
            root,
            &mut m,
            "https://cg.test/assets/util.js",
            "https://cg.test/assets/util.js",
            "js",
            "script_src",
            "same_host",
            "fetch",
            false,
            None,
            None,
            None,
            None,
            Some(200),
            Some("application/javascript".into()),
            util_js,
            101,
        )
        .unwrap();
        // Before saving, live digest differs => stale & complete_scan=false.
        let stale_d = manifest_metadata_digest(&m);
        let stale_rep = js_callers_report(root, "cg.test", "calculate", None, 20, Some(&stale_d)).unwrap();
        assert_eq!(stale_rep["freshness"], "stale");
        assert_eq!(stale_rep["stale"], true);
        assert_eq!(stale_rep["complete_scan"], false);

        save_manifest(root, &mut m).unwrap();
        let live_d2 = manifest_metadata_digest(&m);

        let syms = js_symbols_report(root, "cg.test", None, None, 50, Some(&live_d2)).unwrap();
        assert!(syms["symbols"].as_array().unwrap().iter().all(|s| s["out_degree"].is_number()));
        let ranked = js_symbols_report_filtered(
            root,
            "cg.test",
            JsSymbolsFilter {
                sort_by: Some("out_degree"),
                limit: 50,
                live_manifest_digest: Some(&live_d2),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(ranked["sort_by"], "out_degree");
        assert_eq!(syms["count"], 4);
        assert_eq!(syms["unique_symbols"], 4);
        assert_eq!(syms["complete_scan"], true);

        let callers = js_callers_report(root, "cg.test", "calculate", None, 20, Some(&live_d2)).unwrap();
        assert_eq!(callers["count"], 1);
        assert_eq!(callers["unique_callers"], 1);
        assert_eq!(callers["callers"][0]["caller"], "render");
        assert_eq!(callers["callers"][0]["resolution"], "same_file");

        let cross = js_callers_report(root, "cg.test", "sharedTax", None, 20, Some(&live_d2)).unwrap();
        assert_eq!(cross["count"], 1);
        assert_eq!(cross["callers"][0]["caller"], "total");
        assert_eq!(cross["callers"][0]["resolution"], "cross_file");

        let trace_out = js_trace_report(root, "cg.test", "render", TraceDirection::Out, 3, 20, Some(&live_d2)).unwrap();
        assert_eq!(trace_out["count"], 3, "{trace_out}");
        assert_eq!(trace_out["freshness"], "fresh");
        assert_eq!(trace_out["complete_scan"], true);
        assert_eq!(trace_out["edges"][0]["from"], "render");
        assert_eq!(trace_out["edges"][0]["to"], "calculate");
        assert_eq!(trace_out["edges"][1]["from"], "calculate");
        assert_eq!(trace_out["edges"][1]["to"], "total");
        assert_eq!(trace_out["edges"][2]["from"], "total");
        assert_eq!(trace_out["edges"][2]["to"], "sharedTax");

        let trace_in = js_trace_report(root, "cg.test", "sharedTax", TraceDirection::In, 3, 20, Some(&live_d2)).unwrap();
        assert_eq!(trace_in["count"], 3, "{trace_in}");

        // Inconsistent counts (expected=1, parsed=2) must NOT report complete_scan=true.
        let inconsistent = JsIndexMeta {
            freshness: "fresh",
            stale: false,
            parsed_assets: 2,
            expected_assets: 1,
            unparsed_assets: 0,
            truncated_assets: 0,
            dynamic_calls: 0,
        };
        assert!(!inconsistent.complete_scan(false));

        // Failed metadata query must return Err instead of faking 0/complete_scan=true.
        let conn = open_index_db(root, "cg.test").unwrap();
        conn.execute("DROP TABLE js_parsed_assets", []).unwrap();
        assert!(read_js_index_meta(&conn, "cg.test", Some(&live_d2)).is_err());

        let outline = outline_report(root, "cg.test", 10).unwrap();
        assert_eq!(outline["edges_by_type"]["CALLS"], 3);
        assert_eq!(outline["js_call_graph"]["symbols"], 4);
        assert_eq!(outline["js_call_graph"]["calls"], 3);
    }
}
