//! Streaming SQLite project store for large captures (> 64 MiB).
//!
//! Legacy `.osrust` JSON files remain readable via `core::read_local`; this
//! store lets long-running sessions append and paginate HTTP entries without
//! materializing the entire project in a single JSON buffer.

use super::Entry;
use rusqlite::{Connection, params};
use std::path::Path;

const SCHEMA_VERSION: i32 = 2;

pub struct StreamingProjectStore {
    conn: Connection,
}

impl StreamingProjectStore {
    /// Open or create a WAL-mode SQLite project database at `path`.
    pub fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let conn = Connection::open(path).map_err(|e| e.to_string())?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             CREATE TABLE IF NOT EXISTS entries (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 host TEXT NOT NULL,
                 method TEXT NOT NULL,
                 status INTEGER NOT NULL,
                 timestamp TEXT NOT NULL,
                 payload_json TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_entries_host_status_ts
                 ON entries (host, status, timestamp);",
        )
        .map_err(|e| e.to_string())?;
        let current_version: i32 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .map_err(|e| e.to_string())?;
        if current_version == 0 {
            conn.execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION};"))
                .map_err(|e| e.to_string())?;
        } else if current_version != SCHEMA_VERSION {
            return Err(format!(
                "STREAMING_STORE: unsupported schema version {current_version} (expected {SCHEMA_VERSION})"
            ));
        }
        Ok(Self { conn })
    }

    /// Append one captured HTTP/WebSocket entry and return its monotonic row ID.
    pub fn append_entry(&mut self, entry: &Entry) -> Result<i64, String> {
        let host = entry.url.host_str().unwrap_or_default();
        let payload = serde_json::to_string(entry).map_err(|e| e.to_string())?;
        self.conn
            .execute(
                "INSERT INTO entries (host, method, status, timestamp, payload_json)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![host, entry.method, i64::from(entry.status), entry.time, payload],
            )
            .map_err(|e| e.to_string())?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Total number of persisted entries.
    pub fn count(&self) -> Result<usize, String> {
        let total: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM entries", [], |row| row.get(0))
            .map_err(|e| e.to_string())?;
        usize::try_from(total).map_err(|_| "STREAMING_STORE: entry count overflow".into())
    }

    /// Read a bounded page of entries ordered by insertion ID.
    pub fn page_entries(&self, offset: usize, limit: usize) -> Result<Vec<Entry>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT payload_json FROM entries ORDER BY id ASC LIMIT ?1 OFFSET ?2",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(
                params![limit as i64, offset as i64],
                |row| row.get::<_, String>(0),
            )
            .map_err(|e| e.to_string())?;
        let mut entries = Vec::with_capacity(limit.min(256));
        for row in rows {
            let json = row.map_err(|e| e.to_string())?;
            let entry: Entry = serde_json::from_str(&json).map_err(|e| e.to_string())?;
            entries.push(entry);
        }
        Ok(entries)
    }

    /// Append a batch of entries inside a single SQLite transaction.
    pub fn append_batch(&mut self, entries: &[Entry]) -> Result<usize, String> {
        let tx = self.conn.transaction().map_err(|e| e.to_string())?;
        let mut inserted = 0usize;
        {
            let mut stmt = tx
                .prepare(
                    "INSERT INTO entries (host, method, status, timestamp, payload_json)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                )
                .map_err(|e| e.to_string())?;
            for entry in entries {
                let host = entry.url.host_str().unwrap_or_default();
                let payload = serde_json::to_string(entry).map_err(|e| e.to_string())?;
                stmt.execute(params![
                    host,
                    entry.method,
                    i64::from(entry.status),
                    entry.time,
                    payload
                ])
                .map_err(|e| e.to_string())?;
                inserted += 1;
            }
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok(inserted)
    }
}
