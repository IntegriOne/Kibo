//! Import managed, local chat files once. Source databases are opened read-only.
//! Original integer IDs are private to each database, so children get remapped.
use super::*;
use crate::chat::home::{self, LegacySource};
use sha2::{Digest, Sha256};

pub(in crate::chat) fn import(home: &Home, sources: &[LegacySource]) -> Result<(), String> {
    let mut error = None;
    for source in sources {
        if let Err(problem) = import_source(home, source) {
            // One damaged project must not hide unrelated histories. A fresh connection
            // also discards the failed attachment before processing the next source.
            error = Some(problem);
        }
    }
    error.map_or(Ok(()), Err)
}

fn import_source(home: &Home, source: &LegacySource) -> Result<(), String> {
    let linked = source.database.try_exists().map_err(|e| e.to_string())?;
    let journal = if source.sessions.try_exists().map_err(|e| e.to_string())? {
        &source.sessions
    } else {
        &source.legacy
    };
    if !linked && !journal.try_exists().map_err(|e| e.to_string())? {
        return Ok(());
    }
    let mut conn = open(home)?;
    let key = hex::encode(Sha256::digest(
        source.project.as_os_str().as_encoded_bytes(),
    ));
    let done: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM history_imports WHERE source=?1)",
            [&key],
            |row| row.get(0),
        )
        .map_err(|e| e.to_string())?;
    if done {
        return Ok(());
    }
    if linked {
        let meta = source
            .database
            .symlink_metadata()
            .map_err(|e| e.to_string())?;
        if !home::regular(&meta) || !meta.is_file() {
            return Err("Invalid legacy chat database".into());
        }
        let mut uri =
            url::Url::from_file_path(&source.database).map_err(|_| "Invalid legacy chat path")?;
        uri.set_query(Some("mode=ro"));
        conn.execute("ATTACH DATABASE ?1 AS original", [uri.as_str()])
            .map_err(|e| e.to_string())?;
    }
    let tx = conn.transaction().map_err(|e| e.to_string())?;
    if linked {
        copy_database(&tx)?;
    }
    // Already imported journals are backups. Replaying them would revive deleted rows.
    let imported = linked && source.sessions.with_file_name("sqlite-migrated").exists();
    let retired =
        !source.sessions.exists() && source.project.join("sessions/legacy-imported").exists();
    if journal.exists() && !imported && !retired {
        let raw = home::read_text(journal, 16 * 1024 * 1024).map_err(|e| e.to_string())?;
        let rows = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        import_json_rows(&tx, rows, &key)?;
    }
    tx.execute("INSERT INTO history_imports(source) VALUES (?1)", [&key])
        .map_err(|e| e.to_string())?;
    tx.commit().map_err(|e| e.to_string())?;
    Ok(())
}

fn copy_database(tx: &rusqlite::Transaction<'_>) -> Result<(), String> {
    let mut columns = tx
        .prepare("PRAGMA original.table_info(sessions)")
        .map_err(|e| e.to_string())?;
    let names = columns
        .query_map([], |r| r.get::<_, String>(1))
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    let optional = |column: &str, fallback: &str| {
        if names.iter().any(|name| name == column) {
            column.to_owned()
        } else {
            fallback.to_owned()
        }
    };
    // Interpolated column names are constants from this module.
    let sql = format!(
        "INSERT INTO main.sessions
         (title, kind, target_host, provider, model, tools_enabled, summary,
          plan_json, goal_meter_json, status, archived, turn_count, tool_call_count,
          created_at, updated_at, cleared, offset_idx, profile_key)
         SELECT title, kind, target_host, provider, model, tools_enabled, summary,
          plan_json, goal_meter_json, status, archived, turn_count, tool_call_count,
          created_at, updated_at, {}, {}, {} FROM original.sessions WHERE id=?1",
        optional("cleared", "0"),
        optional("offset_idx", "0"),
        optional("profile_key", "NULL")
    );
    let mut ids = tx
        .prepare("SELECT id FROM original.sessions ORDER BY id")
        .map_err(|e| e.to_string())?;
    let rows = ids
        .query_map([], |r| r.get::<_, i64>(0))
        .map_err(|e| e.to_string())?;
    for old in rows {
        let old = old.map_err(|e| e.to_string())?;
        ensure_updated(tx.execute(&sql, [old]).map_err(|e| e.to_string())?)?;
        let new = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO main.messages(session_id,seq,role,content,created_at)
             SELECT ?1,seq,role,content,created_at FROM original.messages WHERE session_id=?2",
            [new, old],
        )
        .map_err(|e| e.to_string())?;
        tx.execute(
            "INSERT INTO main.tool_events(session_id,seq,call_id,tool_name,args_redacted,ok,result_summary,created_at)
             SELECT ?1,seq,call_id,tool_name,args_redacted,ok,result_summary,created_at
             FROM original.tool_events WHERE session_id=?2",
            [new,old],
        ).map_err(|e| e.to_string())?;
    }
    Ok(())
}
