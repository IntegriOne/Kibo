//! Saved Intruder attack binary reader/writer (from `intruder.AttackFile`).

use crate::core::{http_message::HttpMessage, http_service::HttpService};
use serde::{Deserialize, Serialize};
use std::io::{self, BufReader, BufWriter, ErrorKind, Read, Write};

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Cell {
    Empty,
    Number(i64),
    Flag(bool),
    Text(String),
}

impl Cell {
    pub fn display(&self) -> std::borrow::Cow<'_, str> {
        match self {
            Self::Number(value) => value.to_string().into(),
            Self::Flag(true) => "✓".into(),
            Self::Text(text) => text.as_str().into(),
            _ => "".into(),
        }
    }

    pub fn export_csv(&self) -> String {
        match self {
            Self::Number(value) => value.to_string(),
            Self::Flag(value) => value.to_string(),
            _ => crate::report::export::csv(self.display().as_ref()),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SavedResult {
    pub number: i32,
    pub payload: Option<String>,
    pub service: Option<HttpService>,
    pub request: Option<HttpMessage>,
    pub response: Option<HttpMessage>,
    pub status: i32,
    pub length: i64,
    pub millis: i64,
    pub sent_at: i64,
    pub first_byte: i64,
    pub error: String,
    pub extra: Vec<Cell>,
    pub comment: String,
}

pub const EXTENSION: &str = "otattack";
const MAGIC: &str = "OTATTACK1";
const COMMENTS_MAGIC: &[u8; 4] = b"CMT1";
const MAX_COLUMNS: usize = 512;
const MAX_ROWS: usize = 5_000_000;
const MAX_BLOB: usize = 256 * 1024 * 1024;
const MAX_TEXT: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ColumnType {
    String,
    Integer,
    Long,
    Boolean,
}

impl ColumnType {
    fn tag(self) -> u8 {
        match self {
            Self::Integer => b'I',
            Self::Long => b'L',
            Self::Boolean => b'B',
            Self::String => b'S',
        }
    }

    fn from_tag(tag: u8) -> Self {
        match tag {
            b'I' => Self::Integer,
            b'L' => Self::Long,
            b'B' => Self::Boolean,
            _ => Self::String,
        }
    }
}

/// Deserialized `.otattack` archive.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SavedAttack {
    pub title: String,
    pub extra_columns: Vec<String>,
    pub extra_types: Vec<ColumnType>,
    pub results: Vec<SavedResult>,
}

pub fn write<W: Write>(
    writer: W,
    title: &str,
    extra_columns: &[String],
    extra_types: &[ColumnType],
    results: &[SavedResult],
) -> io::Result<()> {
    let mut out = BufWriter::new(writer);
    write_text(&mut out, Some(MAGIC))?;
    write_text(&mut out, Some(title))?;

    write_i32(&mut out, checked_i32(extra_columns.len(), "columns")?)?;
    for (i, col) in extra_columns.iter().enumerate() {
        write_text(&mut out, Some(col))?;
        let tag = extra_types
            .get(i)
            .copied()
            .unwrap_or(ColumnType::String)
            .tag();
        out.write_all(&[tag])?;
    }

    write_i32(&mut out, checked_i32(results.len(), "results")?)?;
    for r in results {
        write_i32(&mut out, r.number)?;
        write_text(&mut out, r.payload.as_deref())?;
        match &r.service {
            Some(svc) => {
                out.write_all(&[1])?;
                write_text(&mut out, Some(svc.host()))?;
                write_i32(&mut out, i32::from(svc.port()))?;
                out.write_all(&[u8::from(svc.is_secure())])?;
            }
            None => out.write_all(&[0])?,
        }
        write_blob(&mut out, r.request.as_ref().map(|m| m.raw()))?;
        write_blob(&mut out, r.response.as_ref().map(|m| m.raw()))?;
        write_i32(&mut out, r.status)?;
        write_i32(&mut out, checked_i32_i64(r.length, "response length")?)?;
        out.write_all(&r.millis.to_be_bytes())?;
        write_text(
            &mut out,
            if r.error.is_empty() {
                None
            } else {
                Some(r.error.as_str())
            },
        )?;
        write_i32(&mut out, checked_i32(r.extra.len(), "extra values")?)?;
        for cell in &r.extra {
            write_cell(&mut out, cell)?;
        }
    }
    if results.iter().any(|r| !r.comment.is_empty()) {
        out.write_all(COMMENTS_MAGIC)?;
        write_i32(&mut out, checked_i32(results.len(), "comments")?)?;
        for r in results {
            write_text(
                &mut out,
                (!r.comment.is_empty()).then_some(r.comment.as_str()),
            )?;
        }
    }
    out.flush()
}

pub fn read<R: Read>(reader: R) -> io::Result<SavedAttack> {
    let mut input = BufReader::new(reader);
    if read_text(&mut input)?.as_deref() != Some(MAGIC) {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "not a saved attack file",
        ));
    }
    let title = read_text(&mut input)?.unwrap_or_default();
    let cols = read_count(&mut input, MAX_COLUMNS, "columns")?;
    let mut extra_columns = Vec::with_capacity(cols);
    let mut extra_types = Vec::with_capacity(cols);
    for _ in 0..cols {
        extra_columns.push(read_text(&mut input)?.unwrap_or_default());
        extra_types.push(ColumnType::from_tag(read_u8(&mut input)?));
    }

    let rows = read_count(&mut input, MAX_ROWS, "results")?;
    let mut results = Vec::with_capacity(rows.min(10_000));
    for _ in 0..rows {
        let number = read_i32(&mut input)?;
        let payload = read_text(&mut input)?;
        let has_svc = read_u8(&mut input)? != 0;
        let service = if has_svc {
            let host = read_text(&mut input)?.unwrap_or_default();
            let port = read_i32(&mut input)?.clamp(0, i32::from(u16::MAX)) as u16;
            let secure = read_u8(&mut input)? != 0;
            Some(HttpService::new(host, port, secure))
        } else {
            None
        };
        let request = read_blob(&mut input, MAX_BLOB)?.map(HttpMessage::new);
        let response = read_blob(&mut input, MAX_BLOB)?.map(HttpMessage::new);
        let status = read_i32(&mut input)?;
        let length = i64::from(read_i32(&mut input)?);
        let millis = read_i64(&mut input)?;
        let error = read_text(&mut input)?.unwrap_or_default();

        let extra_len = read_count(&mut input, MAX_COLUMNS, "values")?;
        let mut extra = Vec::with_capacity(extra_len);
        for e in 0..extra_len {
            let cell = read_cell(&mut input)?;
            let expected = extra_types.get(e).copied().unwrap_or(ColumnType::String);
            extra.push(fit_cell(cell, expected));
        }

        results.push(SavedResult {
            number,
            payload,
            service,
            request,
            response,
            status,
            length,
            millis,
            sent_at: 0,
            first_byte: -1,
            error,
            extra,
            comment: String::new(),
        });
    }

    read_comments_trailer(&mut input, &mut results)?;

    Ok(SavedAttack {
        title,
        extra_columns,
        extra_types,
        results,
    })
}

fn read_comments_trailer<R: Read>(input: &mut R, results: &mut [SavedResult]) -> io::Result<()> {
    let mut tag = [0u8; 4];
    match input.read_exact(&mut tag) {
        Ok(()) => {}
        Err(err) if err.kind() == ErrorKind::UnexpectedEof => return Ok(()),
        Err(err) => return Err(err),
    }
    if &tag != COMMENTS_MAGIC {
        return Ok(());
    }
    let count = read_count(input, MAX_ROWS, "comments")?;
    for i in 0..count {
        let comment = read_text(input)?.unwrap_or_default();
        if let Some(row) = results.get_mut(i) {
            row.comment = comment;
        }
    }
    Ok(())
}

fn fit_cell(cell: Cell, expected: ColumnType) -> Cell {
    match (&cell, expected) {
        (Cell::Empty, _) => Cell::Empty,
        (Cell::Number(_), ColumnType::Integer | ColumnType::Long) => cell,
        (Cell::Flag(_), ColumnType::Boolean) => cell,
        (_, ColumnType::String) => match cell {
            Cell::Text(_) => cell,
            Cell::Number(n) => Cell::Text(n.to_string()),
            Cell::Flag(b) => Cell::Text(b.to_string()),
            Cell::Empty => Cell::Empty,
        },
        _ => Cell::Empty,
    }
}

fn write_cell<W: Write>(out: &mut W, cell: &Cell) -> io::Result<()> {
    match cell {
        Cell::Empty => out.write_all(&[b'N']),
        Cell::Number(n) => {
            out.write_all(&[b'L'])?;
            out.write_all(&n.to_be_bytes())
        }
        Cell::Flag(b) => out.write_all(&[b'B', u8::from(*b)]),
        Cell::Text(s) => {
            out.write_all(&[b'S'])?;
            write_text(out, Some(s))
        }
    }
}

fn read_cell<R: Read>(input: &mut R) -> io::Result<Cell> {
    match read_u8(input)? {
        b'N' => Ok(Cell::Empty),
        b'I' => Ok(Cell::Number(i64::from(read_i32(input)?))),
        b'L' => Ok(Cell::Number(read_i64(input)?)),
        b'B' => Ok(Cell::Flag(read_u8(input)? != 0)),
        b'S' => Ok(read_text(input)?.map_or(Cell::Empty, Cell::Text)),
        _ => Err(io::Error::new(
            ErrorKind::InvalidData,
            "corrupt attack file: unknown value type",
        )),
    }
}

fn write_i32<W: Write>(out: &mut W, v: i32) -> io::Result<()> {
    out.write_all(&v.to_be_bytes())
}

fn read_i32<R: Read>(input: &mut R) -> io::Result<i32> {
    let mut buf = [0u8; 4];
    input.read_exact(&mut buf)?;
    Ok(i32::from_be_bytes(buf))
}

fn read_i64<R: Read>(input: &mut R) -> io::Result<i64> {
    let mut buf = [0u8; 8];
    input.read_exact(&mut buf)?;
    Ok(i64::from_be_bytes(buf))
}

fn read_u8<R: Read>(input: &mut R) -> io::Result<u8> {
    let mut buf = [0u8; 1];
    input.read_exact(&mut buf)?;
    Ok(buf[0])
}

fn checked_i32(value: usize, what: &str) -> io::Result<i32> {
    i32::try_from(value).map_err(|_| {
        io::Error::new(
            ErrorKind::InvalidData,
            format!("attack file {what} exceeds 32-bit format limit"),
        )
    })
}

fn checked_i32_i64(value: i64, what: &str) -> io::Result<i32> {
    i32::try_from(value).map_err(|_| {
        io::Error::new(
            ErrorKind::InvalidData,
            format!("attack file {what} exceeds 32-bit format limit"),
        )
    })
}

fn read_count<R: Read>(input: &mut R, max: usize, what: &str) -> io::Result<usize> {
    let n = read_i32(input)?;
    let Ok(count) = usize::try_from(n) else {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("corrupt attack file: invalid number of {what}"),
        ));
    };
    if count > max {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("corrupt attack file: invalid number of {what}"),
        ));
    }
    Ok(count)
}

fn write_text<W: Write>(out: &mut W, s: Option<&str>) -> io::Result<()> {
    write_blob(out, s.map(str::as_bytes))
}

fn read_text<R: Read>(input: &mut R) -> io::Result<Option<String>> {
    let Some(bytes) = read_blob(input, MAX_TEXT)? else {
        return Ok(None);
    };
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|err| io::Error::new(ErrorKind::InvalidData, err))
}

fn write_blob<W: Write>(out: &mut W, bytes: Option<&[u8]>) -> io::Result<()> {
    match bytes {
        None => write_i32(out, -1),
        Some(b) => {
            write_i32(out, checked_i32(b.len(), "blob")?)?;
            out.write_all(b)
        }
    }
}

fn read_blob<R: Read>(input: &mut R, max: usize) -> io::Result<Option<Vec<u8>>> {
    let n = read_i32(input)?;
    if n == -1 {
        return Ok(None);
    }
    let Ok(len) = usize::try_from(n) else {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "corrupt attack file: invalid length",
        ));
    };
    if len > max {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "corrupt attack file: invalid length",
        ));
    }
    let mut buf = vec![0u8; len];
    input.read_exact(&mut buf)?;
    Ok(Some(buf))
}

/// Write a saved attack to a file, as Save attack does.
pub fn write_file(
    path: &std::path::Path,
    title: &str,
    extra_columns: &[String],
    extra_types: &[ColumnType],
    results: &[SavedResult],
) -> io::Result<()> {
    write(
        std::fs::File::create(path)?,
        title,
        extra_columns,
        extra_types,
        results,
    )
}

/// Stream a saved attack from a file without loading the entire archive into RAM first.
pub fn read_file(path: &std::path::Path) -> io::Result<SavedAttack> {
    read(std::fs::File::open(path)?)
}

/// Disk-backed SQLite paging store for large Intruder attacks (up to 50,000+ rows).
///
/// Keeps only the requested display window in memory instead of holding every
/// captured request/response body in a single `Vec<SavedResult>`.
pub struct PagedAttackResults {
    _file: tempfile::NamedTempFile,
    conn: rusqlite::Connection,
}

impl PagedAttackResults {
    pub fn create() -> Result<Self, String> {
        let file = tempfile::NamedTempFile::new().map_err(|e| e.to_string())?;
        let conn = rusqlite::Connection::open(file.path()).map_err(|e| e.to_string())?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             CREATE TABLE results (
                 idx INTEGER PRIMARY KEY AUTOINCREMENT,
                 number INTEGER NOT NULL,
                 status INTEGER NOT NULL,
                 length INTEGER NOT NULL,
                 payload_json TEXT NOT NULL
             );",
        )
        .map_err(|e| e.to_string())?;
        Ok(Self { _file: file, conn })
    }

    pub fn push(&mut self, result: &SavedResult) -> Result<(), String> {
        let json = serde_json::to_string(result).map_err(|e| e.to_string())?;
        self.conn
            .execute(
                "INSERT INTO results (number, status, length, payload_json)
                 VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![result.number, result.status, result.length, json],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn push_batch(&mut self, results: &[SavedResult]) -> Result<(), String> {
        let tx = self.conn.transaction().map_err(|e| e.to_string())?;
        {
            let mut stmt = tx
                .prepare(
                    "INSERT INTO results (number, status, length, payload_json)
                     VALUES (?1, ?2, ?3, ?4)",
                )
                .map_err(|e| e.to_string())?;
            for result in results {
                let json = serde_json::to_string(result).map_err(|e| e.to_string())?;
                stmt.execute(rusqlite::params![
                    result.number,
                    result.status,
                    result.length,
                    json
                ])
                .map_err(|e| e.to_string())?;
            }
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn len(&self) -> Result<usize, String> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM results", [], |row| row.get(0))
            .map_err(|e| e.to_string())?;
        usize::try_from(count).map_err(|_| "paged attack count overflow".into())
    }

    pub fn is_empty(&self) -> Result<bool, String> {
        Ok(self.len()? == 0)
    }

    pub fn window(&self, offset: usize, limit: usize) -> Result<Vec<SavedResult>, String> {
        let mut stmt = self
            .conn
            .prepare("SELECT payload_json FROM results ORDER BY idx ASC LIMIT ?1 OFFSET ?2")
            .map_err(|e| e.to_string())?;
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let offset_i64 = i64::try_from(offset).unwrap_or(i64::MAX);
        let rows = stmt
            .query_map(rusqlite::params![limit_i64, offset_i64], |row| {
                row.get::<_, String>(0)
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::with_capacity(limit.min(256));
        for row in rows {
            let json = row.map_err(|e| e.to_string())?;
            let item: SavedResult = serde_json::from_str(&json).map_err(|e| e.to_string())?;
            out.push(item);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod paged_tests {
    use super::*;

    #[test]
    fn paged_attack_results_handles_50k_rows_and_returns_exact_tail_window() {
        let mut store = PagedAttackResults::create().expect("create paged store");
        let mut batch = Vec::with_capacity(1000);
        for chunk in 0..50 {
            batch.clear();
            for i in 0..1000 {
                let n = chunk * 1000 + i;
                batch.push(SavedResult {
                    number: n,
                    payload: Some(format!("p{n}")),
                    service: None,
                    request: None,
                    response: None,
                    status: 200,
                    length: 64,
                    millis: 5,
                    sent_at: 0,
                    first_byte: 2,
                    error: String::new(),
                    extra: Vec::new(),
                    comment: String::new(),
                });
            }
            store.push_batch(&batch).expect("push batch");
        }
        assert_eq!(store.len().expect("len"), 50_000);
        let tail = store.window(49_900, 100).expect("window");
        assert_eq!(tail.len(), 100);
        assert_eq!(tail[0].number, 49_900);
        assert_eq!(tail[99].number, 49_999);
        assert_eq!(tail[99].payload.as_deref(), Some("p49999"));
    }
}
