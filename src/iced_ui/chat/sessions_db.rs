//! SQLite chat session store (`sessions.db`) supporting both plain text chats
//! and redacted agent/tool sessions for click-to-resume without UUIDs or CLI flags.

use super::home::Home;
pub(super) mod legacy;
use kibo::core::private_files;
use regex::Regex;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::LazyLock,
};

const MAX_TOOL_SUMMARY_BYTES: usize = 2048;
const TRUNCATED_SUFFIX: &str = "...(truncated)";

static JSON_SECRET_FIELD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)("(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key|api_key|x-auth-token)"\s*:\s*)"(?:[^"\\]|\\.)*""#,
    )
    .expect("valid json secret field redaction regex")
});
static SECRET_HEADER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\b(authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key|x-auth-token)\s*:\s*[^"\r\n]+"#,
    )
    .expect("valid header redaction regex")
});
static AUTH_SCHEME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._\-+/=]{8,}")
        .expect("valid bearer/basic redaction regex")
});
static SK_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bsk-[A-Za-z0-9_\-]{12,}").expect("valid api key redaction regex")
});
static EVIDENCE_PTR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:hist#\d+|attack#\d+/req#\d+|https?://[^\s"'<>]+:\d+:\d+)"#)
        .expect("valid evidence pointer regex")
});

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SessionFilter {
    All,
    Agent,
    Text,
    Archived,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SessionSummaryRow {
    pub id: i64,
    pub legacy_key: Option<String>,
    pub title: String,
    pub kind: String,
    pub target_host: Option<String>,
    pub provider: String,
    pub model: Option<String>,
    pub tools_enabled: bool,
    pub status: String,
    pub archived: bool,
    pub turn_count: i64,
    pub tool_call_count: i64,
    pub updated_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct StoredMessage {
    pub seq: i64,
    pub role: String,
    pub content: String,
    pub created_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct StoredToolEvent {
    pub seq: i64,
    pub call_id: String,
    pub tool_name: String,
    pub args_redacted: String,
    pub ok: bool,
    pub result_summary: String,
    pub created_at: i64,
}

#[derive(Clone, Debug)]
pub(super) struct LoadedSession {
    pub id: i64,
    pub title: String,
    pub target_host: Option<String>,
    pub provider: String,
    pub profile_key: Option<String>,
    pub model: Option<String>,
    pub tools_enabled: bool,
    pub summary: String,
    pub cleared: usize,
    pub offset: usize,
    pub plan_json: Option<String>,
    pub goal_meter_json: Option<String>,
    pub status: String,
    pub archived: bool,
    pub messages: Vec<StoredMessage>,
    pub tool_events: Vec<StoredToolEvent>,
    /// Per-assistant-seq extras: (thinking, tools JSON) persisted separately so
    /// message content stays searchable plain text.
    pub extras: BTreeMap<i64, (String, String)>,
}

pub(super) struct UpsertSession<'a> {
    pub id: Option<i64>,
    pub legacy_key: Option<&'a str>,
    pub title: &'a str,
    pub target_host: Option<&'a str>,
    pub provider: &'a str,
    pub profile_key: Option<&'a str>,
    pub model: Option<&'a str>,
    pub tools_enabled: bool,
    pub summary: &'a str,
    pub cleared: usize,
    pub offset: usize,
    pub plan_json: Option<&'a str>,
    pub goal_meter_json: Option<&'a str>,
    pub status: &'a str,
    pub archived: bool,
    pub messages: &'a [(String, String)],
    /// (message seq, thinking, tools JSON) — seq of the assistant message row.
    pub extras: &'a [(i64, String, String)],
    pub tool_events: &'a [(String, String, String, bool, String)],
    /// Additional literal secret values (e.g. active provider API key) to redact
    /// even if they do not match `sk-...` or header patterns.
    pub extra_secrets: &'a [&'a str],
}

fn sessions_dir(home: &Home) -> PathBuf {
    home.agents.join("sessions")
}

pub(super) fn db_path(home: &Home) -> PathBuf {
    sessions_dir(home).join("sessions.db")
}

pub(super) fn redact_text(input: &str) -> String {
    redact_text_with_secrets(input, &[])
}

pub(super) fn redact_text_with_secrets(input: &str, extra_secrets: &[&str]) -> String {
    let step0 = JSON_SECRET_FIELD_RE.replace_all(input, r#"$1"[REDACTED]""#);
    let step1 = SECRET_HEADER_RE.replace_all(&step0, "$1: [REDACTED]");
    let step2 = AUTH_SCHEME_RE.replace_all(&step1, "$1 [REDACTED]");
    let mut out = SK_KEY_RE.replace_all(&step2, "[REDACTED]").into_owned();
    for secret in extra_secrets {
        let trimmed = secret.trim();
        if trimmed.len() >= 6 && out.contains(trimmed) {
            out = out.replace(trimmed, "[REDACTED]");
        }
    }
    out
}

/// Scrub the complete first line before deriving a readable sidebar/header title.
pub(super) fn automatic_title(input: &str, secrets: &[&str]) -> String {
    let mut line = input
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or_default();
    if let Some(rest) = line.strip_prefix("/workflow run ") {
        line = rest.trim();
    } else if let Some(rest) = line.strip_prefix("/goal start ") {
        line = rest.trim();
    } else if let Some(rest) = line.strip_prefix("/goal ") {
        line = rest.trim();
    }
    if let Some(stripped) = line.strip_suffix("--auto") {
        line = stripped.trim();
    }
    if line.is_empty() {
        return "New chat".into();
    }
    let cleaned = redact_text_with_secrets(line, secrets)
        .split_whitespace()
        .take(10)
        .collect::<Vec<_>>()
        .join(" ");
    cleaned.chars().take(26).collect()
}

fn bound_summary(input: &str, extra_secrets: &[&str]) -> String {
    let redacted = redact_text_with_secrets(input, extra_secrets);
    if redacted.len() <= MAX_TOOL_SUMMARY_BYTES {
        return redacted;
    }
    let max_prefix = MAX_TOOL_SUMMARY_BYTES.saturating_sub(TRUNCATED_SUFFIX.len());
    let mut end = max_prefix.min(redacted.len());
    while end > 0 && !redacted.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{TRUNCATED_SUFFIX}", &redacted[..end])
}

fn escape_like(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

pub(super) fn format_relative_time(updated_at: i64, now: i64) -> String {
    if updated_at <= 0 {
        return String::new();
    }
    let delta = now.saturating_sub(updated_at);
    if delta < 60 {
        "now".into()
    } else if delta < 3600 {
        format!("{}m", delta / 60)
    } else if delta < 86_400 {
        format!("{}h", delta / 3600)
    } else if delta < 172_800 {
        "1d".into()
    } else {
        format!("{}d", delta / 86_400)
    }
}

pub(super) fn format_message_time(created_at: i64) -> String {
    if created_at <= 0 {
        return String::new();
    }
    chrono::DateTime::<chrono::Utc>::from_timestamp(created_at, 0)
        .map(|dt| dt.with_timezone(&chrono::Local).format("%H:%M").to_string())
        .unwrap_or_default()
}

pub(super) fn open(home: &Home) -> Result<Connection, String> {
    let path = db_path(home);
    if let Some(parent) = path.parent() {
        // Use create_dir_all so legacy `chats.json` DACLs created by `journal.rs`
        // stay readable on Windows; restrict `sessions.db` and its sidecars directly.
        std::fs::create_dir_all(parent).map_err(|e| format!("create sessions dir: {e}"))?;
    }
    let conn = open_at(&path)?;
    migrate_legacy_chats_once(&conn, home)?;
    Ok(conn)
}

fn open_at(path: &Path) -> Result<Connection, String> {
    let conn = Connection::open(path).map_err(|e| format!("open sessions.db: {e}"))?;
    private_files::restrict_file(path).map_err(|e| format!("protect sessions.db: {e}"))?;
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         CREATE TABLE IF NOT EXISTS history_imports (source TEXT PRIMARY KEY);
         PRAGMA foreign_keys=ON;
         CREATE TABLE IF NOT EXISTS sessions (
             id              INTEGER PRIMARY KEY AUTOINCREMENT,
             title           TEXT NOT NULL,
             kind            TEXT NOT NULL,
             target_host     TEXT,
             provider        TEXT NOT NULL,
             profile_key     TEXT,
             model           TEXT,
             tools_enabled   INTEGER NOT NULL DEFAULT 0,
             summary         TEXT NOT NULL DEFAULT '',
             cleared         INTEGER NOT NULL DEFAULT 0,
             offset_idx      INTEGER NOT NULL DEFAULT 0,
             legacy_key      TEXT,
             plan_json       TEXT,
             goal_meter_json TEXT,
             status          TEXT NOT NULL DEFAULT 'idle',
             archived        INTEGER NOT NULL DEFAULT 0,
             turn_count      INTEGER NOT NULL DEFAULT 0,
             tool_call_count INTEGER NOT NULL DEFAULT 0,
             created_at      INTEGER NOT NULL,
             updated_at      INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS deleted_legacy (
             legacy_key TEXT PRIMARY KEY
         );
         CREATE TABLE IF NOT EXISTS messages (
             id         INTEGER PRIMARY KEY AUTOINCREMENT,
             session_id INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
             seq        INTEGER NOT NULL,
             role       TEXT NOT NULL,
             content    TEXT NOT NULL,
             created_at INTEGER NOT NULL,
             UNIQUE(session_id, seq)
         );
         CREATE TABLE IF NOT EXISTS tool_events (
             id             INTEGER PRIMARY KEY AUTOINCREMENT,
             session_id     INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
             seq            INTEGER NOT NULL,
             call_id        TEXT NOT NULL,
             tool_name      TEXT NOT NULL,
             args_redacted  TEXT NOT NULL,
             ok             INTEGER NOT NULL,
             result_summary TEXT NOT NULL,
             created_at     INTEGER NOT NULL,
             UNIQUE(session_id, seq)
         );
         CREATE TABLE IF NOT EXISTS turn_extras (
             session_id INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
             seq        INTEGER NOT NULL,
             thinking   TEXT NOT NULL DEFAULT '',
             tools_json TEXT NOT NULL DEFAULT '[]',
             created_at INTEGER NOT NULL,
             UNIQUE(session_id, seq)
         );
         CREATE INDEX IF NOT EXISTS idx_sessions_updated ON sessions(archived, updated_at DESC);
         CREATE INDEX IF NOT EXISTS idx_sessions_target  ON sessions(target_host);
         CREATE INDEX IF NOT EXISTS idx_messages_session ON messages(session_id, seq);
         CREATE INDEX IF NOT EXISTS idx_tools_session    ON tool_events(session_id, seq);",
    )
    .map_err(|e| format!("init sessions.db schema: {e}"))?;
    // Only run the migrations needed by this database. Keep old sessions readable.
    for (column, definition) in [
        ("cleared", "INTEGER NOT NULL DEFAULT 0"),
        ("offset_idx", "INTEGER NOT NULL DEFAULT 0"),
        ("legacy_key", "TEXT"),
        ("profile_key", "TEXT"),
    ] {
        let exists: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_table_info('sessions') WHERE name=?1)",
                [column],
                |row| row.get(0),
            )
            .map_err(|e| e.to_string())?;
        if !exists {
            conn.execute(
                &format!("ALTER TABLE sessions ADD COLUMN {column} {definition}"),
                [],
            )
            .map_err(|e| format!("upgrade sessions.db: {e}"))?;
        }
    }
    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_sessions_legacy_key ON sessions(legacy_key) WHERE legacy_key IS NOT NULL", [])
        .map_err(|e| format!("index migrated sessions: {e}"))?;
    Ok(conn)
}

/// Normalizes legacy `chats.json` titles identically between migration and reload.
pub(super) fn normalize_legacy_title(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        "Imported chat"
    } else {
        trimmed
    }
}

/// Deterministic content key for a row originating from legacy `chats.json`,
/// preventing duplicate-title ID swaps, JSON key-order drift, and resurrection
/// after deletion.
pub(super) fn legacy_key_for_row(
    row_index: usize,
    provider: &str,
    title: &str,
    archived: bool,
    turns: &[(&str, &str)],
) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    let update_str = |hasher: &mut Sha256, s: &str| {
        hasher.update((s.len() as u64).to_le_bytes());
        hasher.update(s.as_bytes());
    };
    h.update((row_index as u64).to_le_bytes());
    update_str(&mut h, provider);
    update_str(&mut h, normalize_legacy_title(title));
    h.update([u8::from(archived)]);
    h.update((turns.len() as u64).to_le_bytes());
    for (input, output) in turns {
        update_str(&mut h, input);
        update_str(&mut h, output);
    }
    hex::encode(h.finalize())
}

pub(super) fn legacy_id(conn: &Connection, key: &str) -> Option<i64> {
    conn.query_row("SELECT id FROM sessions WHERE legacy_key=?1", [key], |r| {
        r.get(0)
    })
    .optional()
    .ok()
    .flatten()
}

pub(super) fn deleted_legacy_keys(conn: &Connection) -> std::collections::BTreeSet<String> {
    let Ok(mut stmt) = conn.prepare("SELECT legacy_key FROM deleted_legacy") else {
        return std::collections::BTreeSet::new();
    };
    let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) else {
        return std::collections::BTreeSet::new();
    };
    rows.flatten().collect()
}

fn now_unix() -> i64 {
    chrono::Local::now().timestamp()
}

pub(super) fn upsert_session(
    conn: &mut Connection,
    data: &UpsertSession<'_>,
) -> Result<i64, String> {
    let now = now_unix();
    let kind = if data.tools_enabled { "agent" } else { "text" };
    let clean_summary = redact_text_with_secrets(data.summary, data.extra_secrets);
    let tx = conn.transaction().map_err(|e| e.to_string())?;
    let session_id = if let Some(id) = data.id {
        let updated = tx
            .execute(
                "UPDATE sessions
                 SET title=?1, kind=?2, target_host=?3, provider=?4, model=?5,
                     tools_enabled=?6, summary=?7, cleared=?8, offset_idx=?9,
                     plan_json=?10, goal_meter_json=?11,
                     status=?12, archived=?13, turn_count=?14, tool_call_count=?15,
                     updated_at=?16, profile_key=?18
                 WHERE id=?17",
                params![
                    redact_text_with_secrets(data.title, data.extra_secrets),
                    kind,
                    data.target_host,
                    data.provider,
                    data.model,
                    i64::from(data.tools_enabled),
                    clean_summary,
                    data.cleared as i64,
                    data.offset as i64,
                    data.plan_json,
                    data.goal_meter_json,
                    data.status,
                    i64::from(data.archived),
                    data.messages.len() as i64,
                    data.tool_events.len() as i64,
                    now,
                    id,
                    data.profile_key,
                ],
            )
            .map_err(|e| e.to_string())?;
        if updated == 0 {
            return Err("This chat no longer exists.".into());
        }
        id
    } else {
        insert_session_row(&tx, data, kind, &clean_summary, now)?
    };

    tx.execute(
        "DELETE FROM messages WHERE session_id=?1",
        params![session_id],
    )
    .map_err(|e| e.to_string())?;
    for (seq, (role, content)) in data.messages.iter().enumerate() {
        tx.execute(
            "INSERT INTO messages (session_id, seq, role, content, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                session_id,
                seq as i64,
                role,
                redact_text_with_secrets(content, data.extra_secrets),
                now,
            ],
        )
        .map_err(|e| e.to_string())?;
    }

    tx.execute(
        "DELETE FROM tool_events WHERE session_id=?1",
        params![session_id],
    )
    .map_err(|e| e.to_string())?;
    for (seq, (call_id, tool_name, args_raw, ok, summary)) in data.tool_events.iter().enumerate() {
        tx.execute(
            "INSERT INTO tool_events (session_id, seq, call_id, tool_name, args_redacted, ok, result_summary, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                session_id,
                seq as i64,
                call_id,
                tool_name,
                bound_summary(args_raw, data.extra_secrets),
                i64::from(*ok),
                bound_summary(summary, data.extra_secrets),
                now,
            ],
        )
        .map_err(|e| e.to_string())?;
    }

    tx.execute(
        "DELETE FROM turn_extras WHERE session_id=?1",
        params![session_id],
    )
    .map_err(|e| e.to_string())?;
    for (seq, thinking, tools_json) in data.extras {
        tx.execute(
            "INSERT INTO turn_extras (session_id, seq, thinking, tools_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                session_id,
                seq,
                redact_text_with_secrets(thinking, data.extra_secrets),
                redact_text_with_secrets(tools_json, data.extra_secrets),
                now,
            ],
        )
        .map_err(|e| e.to_string())?;
    }

    tx.commit().map_err(|e| e.to_string())?;
    Ok(session_id)
}

fn insert_session_row(
    tx: &rusqlite::Transaction<'_>,
    data: &UpsertSession<'_>,
    kind: &str,
    clean_summary: &str,
    now: i64,
) -> Result<i64, String> {
    tx.execute(
        "INSERT INTO sessions
         (legacy_key, title, kind, target_host, provider, model, tools_enabled,
          summary, cleared, offset_idx, plan_json, goal_meter_json, status, archived,
          turn_count, tool_call_count, created_at, updated_at, profile_key)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
        params![
            data.legacy_key,
            redact_text_with_secrets(data.title, data.extra_secrets),
            kind,
            data.target_host,
            data.provider,
            data.model,
            i64::from(data.tools_enabled),
            clean_summary,
            data.cleared as i64,
            data.offset as i64,
            data.plan_json,
            data.goal_meter_json,
            data.status,
            i64::from(data.archived),
            data.messages.len() as i64,
            data.tool_events.len() as i64,
            now,
            now,
            data.profile_key,
        ],
    )
    .map_err(|e| e.to_string())?;
    Ok(tx.last_insert_rowid())
}

pub(super) fn list_sessions(
    conn: &Connection,
    filter: SessionFilter,
    query: &str,
    limit: usize,
) -> Result<Vec<SessionSummaryRow>, String> {
    list_session_page(conn, filter, query, limit, None)
}

pub(super) fn list_session_page(
    conn: &Connection,
    filter: SessionFilter,
    query: &str,
    limit: usize,
    before: Option<(i64, i64)>,
) -> Result<Vec<SessionSummaryRow>, String> {
    let trimmed = query.trim().to_lowercase();
    let q = if trimmed.is_empty() {
        String::new()
    } else {
        format!("%{}%", escape_like(&trimmed))
    };
    let (archived_flag, kind_opt) = match filter {
        SessionFilter::All => (0i64, None),
        SessionFilter::Agent => (0i64, Some("agent")),
        SessionFilter::Text => (0i64, Some("text")),
        SessionFilter::Archived => (1i64, None),
    };
    let mut stmt = conn
        .prepare(
            "SELECT id, legacy_key, title, kind, target_host, provider, model, tools_enabled,
                    status, archived, turn_count, tool_call_count, updated_at
             FROM sessions
             WHERE archived = ?1
               AND (?5 IS NULL OR (updated_at, id) < (?5, ?6))
               AND (?2 IS NULL OR kind = ?2)
               AND (?3 = '' OR lower(title) LIKE ?3 ESCAPE '\\'
                    OR lower(coalesce(target_host, '')) LIKE ?3 ESCAPE '\\'
                    OR EXISTS (SELECT 1 FROM messages m WHERE m.session_id = sessions.id
                               AND lower(m.content) LIKE ?3 ESCAPE '\\'))
             ORDER BY updated_at DESC, id DESC
             LIMIT ?4",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(
            params![
                archived_flag,
                kind_opt,
                q,
                limit.max(1) as i64,
                before.map(|b| b.0),
                before.map(|b| b.1)
            ],
            |r| {
                Ok(SessionSummaryRow {
                    id: r.get(0)?,
                    legacy_key: r.get(1)?,
                    title: r.get(2)?,
                    kind: r.get(3)?,
                    target_host: r.get(4)?,
                    provider: r.get(5)?,
                    model: r.get(6)?,
                    tools_enabled: r.get::<_, i64>(7)? != 0,
                    status: r.get(8)?,
                    archived: r.get::<_, i64>(9)? != 0,
                    turn_count: r.get(10)?,
                    tool_call_count: r.get(11)?,
                    updated_at: r.get(12)?,
                })
            },
        )
        .map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())
}

pub(super) fn load_session(conn: &Connection, id: i64) -> Result<Option<LoadedSession>, String> {
    let header = conn
        .query_row(
            "SELECT id, title, target_host, provider, model, tools_enabled,
                    summary, cleared, offset_idx, plan_json, goal_meter_json, status, archived, profile_key
             FROM sessions WHERE id=?1",
            params![id],
            |r| {
                Ok(LoadedSession {
                    id: r.get(0)?,
                    title: r.get(1)?,
                    target_host: r.get(2)?,
                    provider: r.get(3)?,
                    model: r.get(4)?,
                    tools_enabled: r.get::<_, i64>(5)? != 0,
                    summary: r.get(6)?,
                    cleared: r.get::<_, i64>(7)?.max(0) as usize,
                    offset: r.get::<_, i64>(8)?.max(0) as usize,
                    plan_json: r.get(9)?,
                    goal_meter_json: r.get(10)?,
                    status: r.get(11)?,
                    archived: r.get::<_, i64>(12)? != 0,
                    profile_key: r.get(13)?,
                    messages: Vec::new(),
                    tool_events: Vec::new(),
                    extras: BTreeMap::new(),
                })
            },
        )
        .optional()
        .map_err(|e| e.to_string())?;
    let Some(mut sess) = header else {
        return Ok(None);
    };

    let mut msg_stmt = conn
        .prepare(
            "SELECT seq, role, content, created_at
             FROM messages WHERE session_id=?1 ORDER BY seq ASC",
        )
        .map_err(|e| e.to_string())?;
    sess.messages = msg_stmt
        .query_map(params![id], |r| {
            Ok(StoredMessage {
                seq: r.get(0)?,
                role: r.get(1)?,
                content: r.get(2)?,
                created_at: r.get(3)?,
            })
        })
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;

    let mut tool_stmt = conn
        .prepare(
            "SELECT seq, call_id, tool_name, args_redacted, ok, result_summary, created_at
             FROM tool_events WHERE session_id=?1 ORDER BY seq ASC",
        )
        .map_err(|e| e.to_string())?;
    sess.tool_events = tool_stmt
        .query_map(params![id], |r| {
            Ok(StoredToolEvent {
                seq: r.get(0)?,
                call_id: r.get(1)?,
                tool_name: r.get(2)?,
                args_redacted: r.get(3)?,
                ok: r.get::<_, i64>(4)? != 0,
                result_summary: r.get(5)?,
                created_at: r.get(6)?,
            })
        })
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;

    let mut extras_stmt = conn
        .prepare(
            "SELECT seq, thinking, tools_json
             FROM turn_extras WHERE session_id=?1 ORDER BY seq ASC",
        )
        .map_err(|e| e.to_string())?;
    sess.extras = extras_stmt
        .query_map(params![id], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                (r.get::<_, String>(1)?, r.get::<_, String>(2)?),
            ))
        })
        .map_err(|e| e.to_string())?
        .collect::<Result<BTreeMap<i64, (String, String)>, _>>()
        .map_err(|e| e.to_string())?;

    Ok(Some(sess))
}

pub(super) fn rename_session(conn: &Connection, id: i64, title: &str) -> Result<(), String> {
    let changed = conn
        .execute(
            "UPDATE sessions SET title=?1, updated_at=?2 WHERE id=?3",
            params![redact_text(title.trim()), now_unix(), id],
        )
        .map_err(|e| e.to_string())?;
    ensure_updated(changed)
}

pub(super) fn set_archived(conn: &Connection, id: i64, archived: bool) -> Result<(), String> {
    let changed = conn
        .execute(
            "UPDATE sessions SET archived=?1, updated_at=?2 WHERE id=?3",
            params![i64::from(archived), now_unix(), id],
        )
        .map_err(|e| e.to_string())?;
    ensure_updated(changed)
}

fn ensure_updated(changed: usize) -> Result<(), String> {
    if changed == 1 {
        Ok(())
    } else {
        Err("This chat no longer exists.".into())
    }
}

pub(super) fn delete_session(conn: &Connection, id: i64) -> Result<(), String> {
    let tx = conn.unchecked_transaction().map_err(|e| e.to_string())?;
    tx.execute(
        "INSERT OR IGNORE INTO deleted_legacy (legacy_key)
         SELECT legacy_key FROM sessions WHERE id=?1 AND legacy_key IS NOT NULL",
        params![id],
    )
    .map_err(|e| e.to_string())?;
    let changed = tx
        .execute("DELETE FROM sessions WHERE id=?1", params![id])
        .map_err(|e| e.to_string())?;
    ensure_updated(changed)?;
    tx.commit().map_err(|e| e.to_string())
}

/// Builds a compact 1-block `[Resumed Session]` header so the agent resumes
/// with full context without needing to re-read full target memory from scratch.
pub(super) fn build_resume_header(
    target_host: Option<&str>,
    status: &str,
    summary: &str,
    recent_tools: &[StoredToolEvent],
    target_memory_dir: Option<&Path>,
) -> String {
    let mut lines = vec!["[Resumed Session]".to_owned()];
    let clean_target = target_host.map(str::trim).filter(|s| !s.is_empty());
    let target = clean_target.unwrap_or("(none)");
    lines.push(format!("Target: {target} | Last status: {status}"));
    if matches!(status, "interrupted" | "paused") {
        lines.push(
            "Note: Previous run stopped/interrupted; in-flight network/Intruder requests were NOT auto-replayed."
                .to_owned(),
        );
    }
    if let (Some(host), Some(mem_dir)) = (clean_target, target_memory_dir)
        && let Ok(path) = kibo::agents::kibo::target_memory::target_memory_path(mem_dir, host)
        && path.exists()
        && let Ok(mem) = kibo::agents::kibo::target_memory::load_or_create_target(mem_dir, host)
    {
        let s = mem.matrix.summary();
        if s.total > 0 {
            lines.push(format!(
                "Progress: {} vuln, {} refuted, {} skipped, {} not_tested",
                s.vuln, s.refuted, s.skipped, s.not_tested
            ));
        }
    }
    if !summary.trim().is_empty() {
        lines.push(format!("Summary: {}", summary.trim()));
    }
    if !recent_tools.is_empty() {
        let mut refs = Vec::new();
        let mut evidence_ptrs = Vec::new();
        for ev in recent_tools.iter().rev().take(8).rev() {
            let mark = if ev.ok { "ok" } else { "err" };
            refs.push(format!("{}({})", ev.tool_name, mark));
            for hay in [&ev.args_redacted, &ev.result_summary] {
                for m in EVIDENCE_PTR_RE.find_iter(hay) {
                    let token = m.as_str().trim_end_matches([',', '.', ';', ')', ']']);
                    if !evidence_ptrs.iter().any(|p| p == token) && evidence_ptrs.len() < 8 {
                        evidence_ptrs.push(token.to_owned());
                    }
                }
            }
        }
        lines.push(format!("Recent tools: {}", refs.join(", ")));
        if !evidence_ptrs.is_empty() {
            lines.push(format!("Evidence pointers: {}", evidence_ptrs.join(", ")));
        }
    }
    lines.join("\n")
}

/// One-time idempotent migration from legacy `sessions/chats.json` into `sessions.db`.
/// Never deletes `chats.json`.
fn migrate_legacy_chats_once(conn: &Connection, home: &Home) -> Result<(), String> {
    let marker = sessions_dir(home).join("sqlite-migrated");
    if marker.exists() || !home.sessions.exists() {
        return Ok(());
    }
    let raw = std::fs::read(&home.sessions).map_err(|e| format!("read legacy chats.json: {e}"))?;
    let rows: Vec<serde_json::Value> = match serde_json::from_slice(&raw) {
        Ok(v) => v,
        Err(_) => return Ok(()),
    };
    let tx = conn.unchecked_transaction().map_err(|e| e.to_string())?;
    import_json_rows(&tx, rows, "")?;
    tx.commit().map_err(|e| e.to_string())?;
    private_files::write_bytes(&marker, b"1").map_err(|e| e.to_string())
}

fn import_json_rows(
    mconn_tx: &rusqlite::Transaction<'_>,
    rows: Vec<serde_json::Value>,
    namespace: &str,
) -> Result<(), String> {
    let now = now_unix();
    for (row_index, row) in rows.into_iter().enumerate() {
        if row.get("sqlite_id").is_some() {
            continue;
        }
        let provider = row
            .get("provider")
            .and_then(|v| v.as_str())
            .unwrap_or("OpenAI");
        let rec = row.get("record");
        let title = normalize_legacy_title(
            rec.and_then(|r| r.get("title"))
                .and_then(|v| v.as_str())
                .unwrap_or(""),
        );
        let summary = rec
            .and_then(|r| r.get("summary"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let cleared = rec
            .and_then(|r| r.get("cleared"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as usize;
        let offset = rec
            .and_then(|r| r.get("offset"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as usize;
        let archived = rec
            .and_then(|r| r.get("archived"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let plan_json = rec
            .and_then(|r| r.get("plan"))
            .and_then(|v| serde_json::to_string(v).ok());
        let turns_arr = row.get("turns").and_then(|v| v.as_array());
        let turn_pairs: Vec<(&str, &str)> = turns_arr
            .map(|arr| {
                arr.iter()
                    .map(|t| {
                        (
                            t.get("input").and_then(|v| v.as_str()).unwrap_or(""),
                            t.get("output").and_then(|v| v.as_str()).unwrap_or(""),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        let key = legacy_key_for_row(row_index, provider, title, archived, &turn_pairs);
        let lkey = format!("{namespace}{key}");
        let already_present: bool = mconn_tx
            .query_row(
                "SELECT 1 FROM deleted_legacy WHERE legacy_key=?1
                 UNION ALL
                 SELECT 1 FROM sessions WHERE legacy_key=?1
                 LIMIT 1",
                params![lkey],
                |_| Ok(true),
            )
            .optional()
            .map_err(|e| e.to_string())?
            .unwrap_or(false);
        if already_present {
            continue;
        }
        let mut messages = Vec::new();
        for (u, a) in turn_pairs {
            if !u.is_empty() {
                messages.push(("user".to_owned(), u.to_owned()));
            }
            if !a.is_empty() {
                messages.push(("assistant".to_owned(), a.to_owned()));
            }
        }
        let clean_sum = redact_text(summary);
        let generated;
        let title = if rec
            .and_then(|r| r.get("title"))
            .and_then(|v| v.as_str())
            .is_none_or(|title| title.trim().is_empty())
            && let Some((_, first)) = messages.first()
        {
            generated = automatic_title(first, &[]);
            generated.as_str()
        } else {
            title
        };
        let goal_meter_json = rec
            .and_then(|record| record.get("goal_meter"))
            .filter(|meter| !meter.is_null())
            .map(serde_json::Value::to_string);
        let upsert = UpsertSession {
            id: None,
            legacy_key: Some(&lkey),
            title,
            target_host: None,
            provider,
            profile_key: None,
            model: None,
            tools_enabled: false,
            summary: &clean_sum,
            cleared,
            offset,
            plan_json: plan_json.as_deref(),
            goal_meter_json: goal_meter_json.as_deref(),
            status: "idle",
            archived,
            messages: &messages,
            extras: &[],
            tool_events: &[],
            extra_secrets: &[],
        };
        let sid = insert_session_row(mconn_tx, &upsert, "text", &clean_sum, now)?;
        for (seq, (role, content)) in messages.iter().enumerate() {
            mconn_tx
                .execute(
                    "INSERT INTO messages (session_id, seq, role, content, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![sid, seq as i64, role, redact_text(content), now],
                )
                .map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_sessions_store_agent_and_text_redact_secrets_and_migrate_once() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::new(
            dir.path().to_path_buf(),
            Some(Path::new("/tmp/demo.osrust")),
        );
        home.prepare().unwrap();
        // Seed legacy chats.json
        let legacy = serde_json::json!([{
            "provider": "OpenAI",
            "record": {"title": "Old note", "summary": "Earlier summary", "archived": false},
            "turns": [{"time": "t", "input": "Authorization: Bearer secret123456\nhi", "output": "hello sk-abcdefghijklmnop"}]
        }]);
        std::fs::write(&home.sessions, serde_json::to_vec(&legacy).unwrap()).unwrap();

        let mut conn = open(&home).unwrap();
        let migrated = list_sessions(&conn, SessionFilter::All, "", 20).unwrap();
        assert_eq!(migrated.len(), 1);
        assert_eq!(migrated[0].title, "Old note");
        let loaded_old = load_session(&conn, migrated[0].id).unwrap().unwrap();
        assert!(!loaded_old.messages[0].content.contains("secret123456"));
        assert!(
            !loaded_old.messages[1]
                .content
                .contains("sk-abcdefghijklmnop")
        );

        // Re-opening must NOT duplicate migration.
        let _ = open(&home).unwrap();
        assert_eq!(
            list_sessions(&conn, SessionFilter::All, "", 20)
                .unwrap()
                .len(),
            1
        );
        assert!(home.sessions.exists());

        // Save an agent/tool session with JSON-key secrets, Basic auth, and custom non-sk API key.
        let msgs = vec![
            (
                "user".to_owned(),
                "Recon example.com with key glm_custom_secret_987654".to_owned(),
            ),
            (
                "assistant".to_owned(),
                "Found endpoint /api/orders".to_owned(),
            ),
        ];
        let tools = vec![(
            "c1".to_owned(),
            "get_http_full".to_owned(),
            r#"{"id":42,"Cookie":"sid=topsecret","X-Api-Key":"non-sk-header-secret"}"#.to_owned(),
            true,
            "200 OK hist#42\nAuthorization: Basic dXNlcjpwYXNz1234\nhttps://example.com/app.js:118:24"
                .to_owned(),
        )];
        let sid = upsert_session(
            &mut conn,
            &UpsertSession {
                id: None,
                legacy_key: None,
                title: "Order 100% IDOR_check",
                target_host: Some("example.com"),
                provider: "OpenAI",
                profile_key: None,
                model: Some("gpt-test"),
                tools_enabled: true,
                summary: "2 vuln, 1 refuted",
                cleared: 0,
                offset: 0,
                plan_json: None,
                goal_meter_json: None,
                status: "paused",
                archived: false,
                messages: &msgs,
                extras: &[],
                tool_events: &tools,
                extra_secrets: &["glm_custom_secret_987654"],
            },
        )
        .unwrap();

        let agents = list_sessions(&conn, SessionFilter::Agent, "order", 10).unwrap();
        assert_eq!(agents.len(), 1);
        assert_eq!(agents[0].id, sid);
        assert!(agents[0].tools_enabled);
        // SQL LIKE wildcards (%) and (_) must match literally.
        assert_eq!(
            list_sessions(&conn, SessionFilter::Agent, "100%", 10)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            list_sessions(&conn, SessionFilter::Agent, "100x", 10)
                .unwrap()
                .len(),
            0
        );

        let loaded = load_session(&conn, sid).unwrap().unwrap();
        assert!(
            !loaded.messages[0]
                .content
                .contains("glm_custom_secret_987654")
        );
        assert!(!loaded.tool_events[0].args_redacted.contains("topsecret"));
        assert!(
            !loaded.tool_events[0]
                .args_redacted
                .contains("non-sk-header-secret")
        );
        assert!(
            !loaded.tool_events[0]
                .result_summary
                .contains("dXNlcjpwYXNz1234")
        );
        let hdr = build_resume_header(
            loaded.target_host.as_deref(),
            &loaded.status,
            &loaded.summary,
            &loaded.tool_events,
            None,
        );
        assert!(hdr.contains("[Resumed Session]"));
        assert!(hdr.contains("example.com"));
        assert!(hdr.contains("get_http_full(ok)"));
        assert!(hdr.contains("hist#42"));
        assert!(hdr.contains("https://example.com/app.js:118:24"));
        assert!(hdr.contains("NOT auto-replayed"));

        // Archive / rename / delete
        rename_session(&conn, sid, "Renamed").unwrap();
        set_archived(&conn, sid, true).unwrap();
        assert!(
            list_sessions(&conn, SessionFilter::Agent, "", 10)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            list_sessions(&conn, SessionFilter::Archived, "", 10).unwrap()[0].title,
            "Renamed"
        );
        delete_session(&conn, sid).unwrap();
        assert!(load_session(&conn, sid).unwrap().is_none());
    }

    #[test]
    fn all_projects_share_one_db_and_bound_summary_caps_at_2048_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let temp_home = Home::new(dir.path().to_path_buf(), None);
        let p = db_path(&temp_home);
        assert!(
            p.starts_with(temp_home.agents.join("sessions")),
            "expected temporary db under agents/sessions, got {}",
            p.display()
        );
        assert_eq!(p.file_name().and_then(|n| n.to_str()), Some("sessions.db"));
        assert_eq!(
            p,
            db_path(&Home::new(
                temp_home.root.clone(),
                Some(Path::new("other.osp"))
            ))
        );

        let long_utf8 = "é".repeat(2000); // 4000 bytes
        let bounded = bound_summary(&long_utf8, &[]);
        assert!(
            bounded.len() <= MAX_TOOL_SUMMARY_BYTES,
            "bounded summary exceeded cap: {} > {}",
            bounded.len(),
            MAX_TOOL_SUMMARY_BYTES
        );
        assert!(bounded.ends_with(TRUNCATED_SUFFIX));
    }

    #[test]
    fn duplicate_titles_get_distinct_legacy_keys_and_tombstone_blocks_resurrection() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::new(dir.path().to_path_buf(), Some(Path::new("/tmp/dup.osrust")));
        home.prepare().unwrap();
        let legacy = serde_json::json!([
            {
                "provider": "OpenAI",
                "record": {"title": "Same title", "summary": "", "archived": false, "cleared": 1, "offset": 1},
                "turns": [{"time": "t1", "input": "first chat", "output": "reply one"}]
            },
            {
                "provider": "OpenAI",
                "record": {"title": "Same title", "summary": "", "archived": false, "cleared": 0, "offset": 0},
                "turns": [{"time": "t2", "input": "second chat", "output": "reply two"}]
            }
        ]);
        std::fs::write(&home.sessions, serde_json::to_vec(&legacy).unwrap()).unwrap();

        let conn = open(&home).unwrap();
        let rows = list_sessions(&conn, SessionFilter::All, "", 10).unwrap();
        assert_eq!(rows.len(), 2);
        let k0 = legacy_key_for_row(
            0,
            "OpenAI",
            "Same title",
            false,
            &[("first chat", "reply one")],
        );
        let k1 = legacy_key_for_row(
            1,
            "OpenAI",
            "Same title",
            false,
            &[("second chat", "reply two")],
        );
        assert_ne!(k0, k1);

        let r0 = rows
            .iter()
            .find(|r| r.legacy_key.as_deref() == Some(k0.as_str()))
            .unwrap();
        let r1 = rows
            .iter()
            .find(|r| r.legacy_key.as_deref() == Some(k1.as_str()))
            .unwrap();
        assert_ne!(r0.id, r1.id);

        let loaded0 = load_session(&conn, r0.id).unwrap().unwrap();
        assert_eq!(loaded0.cleared, 1);
        assert_eq!(loaded0.offset, 1);

        // Deleting row 0 records a tombstone so re-running migration never resurrects it.
        delete_session(&conn, r0.id).unwrap();
        assert!(deleted_legacy_keys(&conn).contains(&k0));
        let marker = sessions_dir(&home).join("sqlite-migrated");
        let _ = std::fs::remove_file(&marker);
        let conn2 = open(&home).unwrap();
        let remaining = list_sessions(&conn2, SessionFilter::All, "", 10).unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].id, r1.id);
    }

    #[test]
    fn empty_legacy_title_normalizes_identically() {
        let k_empty = legacy_key_for_row(0, "OpenAI", "", false, &[("hi", "yo")]);
        let k_spaces = legacy_key_for_row(0, "OpenAI", "   ", false, &[("hi", "yo")]);
        let k_default = legacy_key_for_row(0, "OpenAI", "Imported chat", false, &[("hi", "yo")]);
        assert_eq!(k_empty, k_spaces);
        assert_eq!(k_empty, k_default);
    }

    #[test]
    fn turn_extras_roundtrip_with_secret_redaction() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::new(dir.path().to_path_buf(), None);
        let mut conn = open(&home).unwrap();
        let msgs = vec![
            ("user".to_owned(), "Scan it".to_owned()),
            ("assistant".to_owned(), "Report follows".to_owned()),
        ];
        let tools_json = r#"[{"name":"get_scope","args":"{}","ok":true}]"#;
        let sid = upsert_session(
            &mut conn,
            &UpsertSession {
                id: None,
                legacy_key: None,
                title: "Thinking chat",
                target_host: None,
                provider: "GLM / Z.ai",
                profile_key: None,
                model: Some("glm-5"),
                tools_enabled: true,
                summary: "",
                cleared: 0,
                offset: 0,
                plan_json: None,
                goal_meter_json: None,
                status: "idle",
                archived: false,
                messages: &msgs,
                extras: &[(1, "analyzed with key agent_secret_12345".to_owned(), tools_json.to_owned())],
                tool_events: &[],
                extra_secrets: &["agent_secret_12345"],
            },
        )
        .unwrap();
        let loaded = load_session(&conn, sid).unwrap().unwrap();
        let (thinking, tools) = loaded.extras.get(&1).cloned().unwrap_or_default();
        assert!(!thinking.contains("agent_secret_12345"));
        assert!(thinking.contains("analyzed"));
        assert_eq!(tools, tools_json);
        // A second save with no extras clears stale rows instead of duplicating.
        upsert_session(
            &mut conn,
            &UpsertSession {
                id: Some(sid),
                legacy_key: None,
                title: "Thinking chat",
                target_host: None,
                provider: "GLM / Z.ai",
                profile_key: None,
                model: Some("glm-5"),
                tools_enabled: true,
                summary: "",
                cleared: 0,
                offset: 0,
                plan_json: None,
                goal_meter_json: None,
                status: "idle",
                archived: false,
                messages: &msgs,
                extras: &[],
                tool_events: &[],
                extra_secrets: &["agent_secret_12345"],
            },
        )
        .unwrap();
        assert!(load_session(&conn, sid).unwrap().unwrap().extras.is_empty());
    }
}
