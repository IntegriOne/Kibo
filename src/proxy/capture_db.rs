//! Temporary SQLite archive for inspecting live capture test results.
//! Active session history lives in memory; `.sqlite3` files are not
//! permanent project storage. Preserve octets even for non-UTF-8 messages.
use crate::{Entry, core::private_files};
use rusqlite::{Connection, OpenFlags, params};
use std::{
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

pub struct CaptureDb(Connection);

/// Ephemeral SQLite capture file for temporary live-test inspection.
/// Automatically deletes the database and SQLite sidecar files when dropped.
pub struct TempCaptureDb {
    path: PathBuf,
    db: Option<CaptureDb>,
}

impl TempCaptureDb {
    /// Create a fresh temporary `.sqlite3` capture archive inside the OS temp directory.
    pub fn open() -> Result<Self> {
        let dir = std::fs::canonicalize(std::env::temp_dir())
            .unwrap_or_else(|_| std::env::temp_dir());
        let pid = std::process::id();
        for _ in 0..32 {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let candidate = dir.join(format!("kibo-live-test-{pid}-{seq}.sqlite3"));
            if !candidate.try_exists()? {
                let db = CaptureDb::open(&candidate)?;
                return Ok(Self {
                    path: candidate,
                    db: Some(db),
                });
            }
        }
        Err("Could not allocate a unique temporary capture database.".into())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn append(&mut self, entries: &[Entry], ca_sha256: &str) -> Result<()> {
        let Some(db) = self.db.as_mut() else {
            return Err("Temporary capture database is closed.".into());
        };
        db.append(entries, ca_sha256)
    }

    pub fn recent(&self) -> Result<Vec<CaptureSummary>> {
        CaptureDb::recent(&self.path)
    }
}

impl Drop for TempCaptureDb {
    fn drop(&mut self) {
        self.db.take();
        for suffix in ["", "-wal", "-shm"] {
            let mut sidecar = self.path.as_os_str().to_os_string();
            sidecar.push(suffix);
            let _ = std::fs::remove_file(PathBuf::from(sidecar));
        }
    }
}

/// A bounded, read-only view of a completed exchange. The viewer never
/// needs the archived request headers, cookies or private signing material.
#[derive(Debug)]
pub struct CaptureSummary {
    pub id: i64,
    pub protocol: &'static str,
    pub listener_port: Option<u16>,
    pub captured_at: String,
    pub ca_sha256: String,
    pub status: u16,
    pub duration_ms: Option<f64>,
    pub edited: bool,
    pub original: Option<String>,
    pub request: String,
    pub original_response: Option<String>,
    pub response: String,
}

fn preview(bytes: &[u8], limit: usize) -> String {
    let shown = &bytes[..bytes.len().min(limit)];
    let mut text = String::from_utf8_lossy(shown).into_owned();
    if bytes.len() > limit {
        text.push('…');
    }
    text
}

fn request_line(message: &[u8]) -> String {
    let end = message
        .iter()
        .position(|c| matches!(c, b'\r' | b'\n'))
        .unwrap_or(message.len());
    preview(&message[..end], 512)
}

fn response_body(message: &[u8]) -> String {
    let Some(body) = message
        .windows(4)
        .position(|s| s == b"\r\n\r\n")
        .map(|at| &message[at + 4..])
        .or_else(|| {
            message
                .windows(2)
                .position(|s| s == b"\n\n")
                .map(|at| &message[at + 2..])
        })
    else {
        return "No body in the saved preview".into();
    };
    if body.is_empty() {
        return "Empty body".into();
    }
    if body.contains(&0) {
        return "Binary body".into();
    }
    preview(body, 512)
}

fn resolve_parent_dir(path: &Path) -> PathBuf {
    let Some(file_name) = path.file_name() else {
        return path.to_path_buf();
    };
    let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return path.to_path_buf();
    };
    match std::fs::canonicalize(parent) {
        Ok(dir) => dir.join(file_name),
        Err(_) => path.to_path_buf(),
    }
}

impl CaptureDb {
    /// Read the newest results without creating a database or changing its
    /// permissions. Limit each BLOB in SQLite before moving it into Rust.
    pub fn recent(path: &Path) -> Result<Vec<CaptureSummary>> {
        let resolved = resolve_parent_dir(path);
        let db = Connection::open_with_flags(
            resolved,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        db.busy_timeout(std::time::Duration::from_millis(500))?;
        db.execute_batch("PRAGMA trusted_schema = OFF; PRAGMA query_only = ON;")?;
        let mut query = db.prepare(
            "SELECT id, substr(captured_at,1,64), substr(ca_sha256,1,65), status,
                    duration_ms, edited, substr(original_request,1,514),
                    substr(request,1,514), substr(response,1,8192), lower(substr(url,1,8)),
                    listener_port, substr(original_response,1,8192)
             FROM http_captures ORDER BY id DESC LIMIT 50",
        )?;
        let rows = query.query_map([], |row| {
            let original: Option<Vec<u8>> = row.get(6)?;
            let original_response: Option<Vec<u8>> = row.get(11)?;
            Ok(CaptureSummary {
                id: row.get(0)?,
                listener_port: row.get(10)?,
                protocol: match row.get::<_, String>(9)?.as_str() {
                    "https://" => "HTTPS",
                    url if url.starts_with("http://") => "HTTP",
                    _ => "Unknown protocol",
                },
                captured_at: row.get(1)?,
                ca_sha256: row.get(2)?,
                status: row.get(3)?,
                duration_ms: row.get(4)?,
                edited: row.get(5)?,
                original: original.as_deref().map(request_line),
                request: request_line(&row.get::<_, Vec<u8>>(7)?),
                original_response: original_response.as_deref().map(response_body),
                response: response_body(&row.get::<_, Vec<u8>>(8)?),
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn open(path: &Path) -> Result<Self> {
        let resolved = resolve_parent_dir(path);
        if !resolved.try_exists()? {
            std::fs::File::create_new(&resolved)?;
        }
        private_files::restrict_file(&resolved)?;
        let db = Connection::open_with_flags(
            &resolved,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        db.execute_batch(
            "PRAGMA trusted_schema = OFF;
             PRAGMA busy_timeout = 1000;
             CREATE TABLE IF NOT EXISTS http_captures (
                id INTEGER PRIMARY KEY,
                captured_at TEXT NOT NULL,
                listener_port INTEGER,
                ca_sha256 TEXT NOT NULL,
                method TEXT NOT NULL,
                url TEXT NOT NULL,
                status INTEGER NOT NULL,
                duration_ms REAL,
                edited INTEGER NOT NULL,
                request BLOB NOT NULL,
                response BLOB NOT NULL,
                original_request BLOB,
                original_response BLOB
             );",
        )?;
        Ok(Self(db))
    }

    pub fn append(&mut self, entries: &[Entry], ca_sha256: &str) -> Result<()> {
        let tx = self.0.transaction()?;
        {
            let mut insert = tx.prepare(
                "INSERT INTO http_captures
                 (captured_at, listener_port, ca_sha256, method, url, status, duration_ms,
                  edited, request, response, original_request, original_response)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            )?;
            for entry in entries {
                let original = |side| {
                    entry
                        .original_http(side)
                        .map(|(s, encoding)| encoding.bytes(s))
                };
                insert.execute(params![
                    entry.time,
                    entry.listener_port,
                    ca_sha256,
                    entry.method,
                    entry.url.as_str(),
                    entry.status,
                    entry.duration_ms,
                    entry.edited.unwrap_or(false),
                    entry.recorded_http_bytes(false).as_ref(),
                    entry.recorded_http_bytes(true).as_ref(),
                    original(false).as_deref(),
                    original(true).as_deref(),
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::bytes::PayloadEncoding;

    #[test]
    fn temp_capture_db_inspects_live_entries_and_removes_file_on_drop() {
        // Arrange
        let entry = Entry {
            transaction_id: None,
            tool: Some("Proxy".into()),
            http_encoding: [PayloadEncoding::Utf8, PayloadEncoding::Utf8],
            original_http_encoding: None,
            response_bytes: Some(40),
            server_ip: None,
            listener_port: Some(8080),
            edited: Some(false),
            time: "2026-12-15T00:00:00Z".into(),
            duration_ms: Some(3.5),
            method: "GET".into(),
            url: url::Url::parse("https://example.com/probe").unwrap(),
            status: 200,
            request: "GET /probe HTTP/1.1\r\nHost: example.com\r\n\r\n".into(),
            response: "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ntemp".into(),
            original_request: None,
            original_response: None,
            annotation: None,
            highlight: None,
            frames: Vec::new(),
        };

        let path;
        {
            // Act
            let mut temp = TempCaptureDb::open().unwrap();
            path = temp.path().to_path_buf();
            assert!(path.exists());
            temp.append(&[entry], "ca-temp-fp").unwrap();

            // Assert
            let rows = temp.recent().unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].response, "temp");
            assert_eq!(rows[0].protocol, "HTTPS");
        }

        // Assert cleanup on drop (temporary only, never permanent storage)
        assert!(!path.exists());
    }
}
