#![allow(unused_imports)]
use crate::*;
use clap::{Args, Parser, Subcommand, ValueEnum};
use ocrun_egress::gateway::Gateway;
use ocrun_egress::ledger::{CANDIDATE_MAX_COOLDOWN_MS, Ledger, bucket_key, candidate_key, now_ms};
use ocrun_egress::pool::ProxyPool;
use ocrun_egress::proxy::ProxySpec;
use rusqlite::{Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
#[cfg(unix)]
use std::sync::atomic::AtomicI32;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
pub(crate) fn ledger_command(base: &Path, action: Option<LedgerAction>) -> Result<(), String> {
    let path = base.join("egress-ledger.json");
    if matches!(action, Some(LedgerAction::Clear)) {
        fs::write(&path, "{\"version\":1,\"buckets\":{},\"candidates\":{}}\n")
            .map_err(|e| e.to_string())?;
        println!("ledger cleared");
        return Ok(());
    }
    let text = fs::read_to_string(&path)
        .unwrap_or_else(|_| "{\"version\":1,\"buckets\":{},\"candidates\":{}}".into());
    println!("{text}");
    Ok(())
}
pub(crate) fn init_command(base: &Path) -> Result<(), String> {
    let path = engine_dir(base, "config").join("opencode/commands/rotate.md");
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::write(&path, "---\ndescription: Rotate and verify the OpenCode egress route\n---\nRun `ocrun rotate` in a terminal, then check the result with `ocrun status`.\n").map_err(|e| format!("could not install command file: {e}"))?;
    println!("installed {}", path.display());
    Ok(())
}

pub(crate) fn purge_free_identity(base: &Path, include_global: bool) -> Result<bool, String> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    purge_free_identity_at(base, include_global, home.as_deref())
}
pub(crate) fn purge_free_identity_at(
    base: &Path,
    include_global: bool,
    home: Option<&Path>,
) -> Result<bool, String> {
    let mut dirs = vec![engine_dir(base, "data").join("opencode")];
    if include_global && let Some(home) = home {
        dirs.push(home.join(".local/share/opencode"));
    }
    let mut removed = false;
    let mut errors = Vec::new();
    for (index, dir) in dirs.into_iter().enumerate() {
        let auth = dir.join("auth.json");
        if auth.is_file() {
            match purge_auth_file(base, &auth, index) {
                Ok(r) => removed |= r,
                Err(e) => errors.push(e),
            }
        }
        let db = dir.join("opencode.db");
        if db.is_file() {
            match purge_db(base, &db, index) {
                Ok(r) => removed |= r,
                Err(e) => errors.push(e),
            }
        }
    }
    if removed {
        Ok(true)
    } else if let Some(e) = errors.into_iter().next() {
        Err(e)
    } else {
        Ok(false)
    }
}
pub(crate) fn backup_path(base: &Path, prefix: &str, index: usize) -> Result<PathBuf, String> {
    fs::create_dir_all(base.join("backups"))
        .map_err(|e| format!("could not create backups: {e}"))?;
    set_private_dir(&base.join("backups"));
    let stamp = now_ms();
    let suffix = if index == 0 {
        String::new()
    } else {
        format!("-{index}")
    };
    Ok(base
        .join("backups")
        .join(format!("{prefix}-{stamp}{suffix}.json")))
}
pub(crate) fn purge_auth_file(base: &Path, path: &Path, index: usize) -> Result<bool, String> {
    let text =
        fs::read_to_string(path).map_err(|e| format!("could not read isolated auth file: {e}"))?;
    let mut value: Value =
        serde_json::from_str(&text).map_err(|_| "auth.json is not valid JSON".to_owned())?;
    let Some(map) = value.as_object_mut() else {
        return Ok(false);
    };
    if map.remove("opencode").is_none() {
        return Ok(false);
    }
    let backup = backup_path(base, "free-identity-auth", index)?;
    fs::write(&backup, text).map_err(|e| format!("could not back up auth file: {e}"))?;
    set_private(&backup);
    atomic_write(
        path,
        serde_json::to_vec_pretty(&value).map_err(|e| e.to_string())?,
    )?;
    Ok(true)
}
pub(crate) fn table_exists(conn: &Connection, name: &str) -> Result<bool, String> {
    conn.query_row(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1",
        [name],
        |_| Ok(()),
    )
    .optional()
    .map(|v| v.is_some())
    .map_err(|e| e.to_string())
}
pub(crate) fn table_columns(conn: &Connection, name: &str) -> Result<Vec<String>, String> {
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info(\"{}\")", name.replace('"', "")))
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |r| r.get::<_, String>(1))
        .map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())
}
pub(crate) fn rows_for(conn: &Connection, table: &str, filter: &str) -> Result<Vec<Value>, String> {
    if !table_exists(conn, table)? {
        return Ok(Vec::new());
    }
    let columns = table_columns(conn, table)?;
    let sql = format!(
        "SELECT * FROM \"{}\" WHERE {filter}",
        table.replace('"', "")
    );
    let mut stmt = conn.prepare(&sql).map_err(|e| e.to_string())?;
    let mut rows = stmt.query([]).map_err(|e| e.to_string())?;
    let mut result = Vec::new();
    while let Some(row) = rows.next().map_err(|e| e.to_string())? {
        let mut object = serde_json::Map::new();
        for (i, name) in columns.iter().enumerate() {
            let value: rusqlite::types::Value = row.get(i).map_err(|e| e.to_string())?;
            object.insert(
                name.clone(),
                match value {
                    rusqlite::types::Value::Null => Value::Null,
                    rusqlite::types::Value::Integer(v) => json!(v),
                    rusqlite::types::Value::Real(v) => json!(v),
                    rusqlite::types::Value::Text(v) => json!(v),
                    rusqlite::types::Value::Blob(v) => json!(
                        v.iter()
                            .map(|byte| format!("{byte:02x}"))
                            .collect::<String>()
                    ),
                },
            );
        }
        result.push(Value::Object(object));
    }
    Ok(result)
}
pub(crate) fn purge_db(base: &Path, path: &Path, index: usize) -> Result<bool, String> {
    let mut conn = Connection::open(path)
        .map_err(|e| format!("could not open isolated OpenCode database: {e}"))?;
    conn.busy_timeout(Duration::from_secs(5))
        .map_err(|e| e.to_string())?;
    let credential_filter = if table_columns(&conn, "credential")
        .unwrap_or_default()
        .iter()
        .any(|c| c == "integration_id")
    {
        "integration_id='opencode'"
    } else {
        "0"
    };
    let credential_columns = table_columns(&conn, "credential").unwrap_or_default();
    let account_columns = table_columns(&conn, "account").unwrap_or_default();
    let control_columns = table_columns(&conn, "control_account").unwrap_or_default();
    let account_filter = if account_columns.iter().any(|c| c == "url") {
        "url LIKE '%opencode.ai%'"
    } else {
        "0"
    };
    let control_filter = if control_columns.iter().any(|c| c == "url") {
        "url LIKE '%opencode.ai%'"
    } else {
        "0"
    };
    let credential = if table_exists(&conn, "credential")? {
        rows_for(&conn, "credential", credential_filter)?
    } else {
        Vec::new()
    };
    let account = if table_exists(&conn, "account")? {
        rows_for(&conn, "account", account_filter)?
    } else {
        Vec::new()
    };
    let control = if table_exists(&conn, "control_account")? {
        rows_for(&conn, "control_account", control_filter)?
    } else {
        Vec::new()
    };
    if credential.is_empty() && account.is_empty() && control.is_empty() {
        return Ok(false);
    }
    let backup = backup_path(base, "free-identity-db", index)?;
    let body = json!({"database":path.file_name().and_then(|s|s.to_str()).unwrap_or("opencode.db"),"credential":credential,"account":account,"control_account":control});
    fs::write(
        &backup,
        serde_json::to_vec_pretty(&body).map_err(|e| e.to_string())?,
    )
    .map_err(|e| format!("could not back up free identity rows: {e}"))?;
    set_private(&backup);
    let tx = conn.transaction().map_err(|e| e.to_string())?;
    if credential_columns.iter().any(|c| c == "integration_id") {
        tx.execute("DELETE FROM credential WHERE integration_id='opencode'", [])
            .map_err(|e| e.to_string())?;
    }
    if account_columns.iter().any(|c| c == "url") {
        tx.execute("DELETE FROM account WHERE url LIKE '%opencode.ai%'", [])
            .map_err(|e| e.to_string())?;
    }
    if control_columns.iter().any(|c| c == "url") {
        tx.execute(
            "DELETE FROM control_account WHERE url LIKE '%opencode.ai%'",
            [],
        )
        .map_err(|e| e.to_string())?;
    }
    if (!account.is_empty() || !control.is_empty()) && table_exists(&tx, "account_state")? {
        tx.execute(
            "UPDATE account_state SET active_account_id = NULL, active_org_id = NULL",
            [],
        )
        .map_err(|e| e.to_string())?;
    }
    tx.commit().map_err(|e| e.to_string())?;
    let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
    Ok(true)
}

pub(crate) fn read_cooldown(base: &Path) -> Option<i64> {
    let text = fs::read_to_string(base.join("rotation-cooldown.json")).ok()?;
    serde_json::from_str::<Value>(&text)
        .ok()?
        .get("until")?
        .as_i64()
}
pub(crate) fn write_cooldown(base: &Path, until: i64) -> Result<(), String> {
    atomic_write(
        &base.join("rotation-cooldown.json"),
        serde_json::to_vec(&json!({"until":until,"setAt":now_ms()})).map_err(|e| e.to_string())?,
    )
}
pub(crate) fn local_parts(ms: i64) -> Option<libc::tm> {
    let secs = ms.div_euclid(1000) as libc::time_t;
    let mut tm = std::mem::MaybeUninit::<libc::tm>::zeroed();
    let result = unsafe { libc::localtime_r(&secs, tm.as_mut_ptr()) };
    if result.is_null() {
        return None;
    }
    Some(unsafe { tm.assume_init() })
}
pub(crate) fn local_time(ms: i64) -> String {
    local_parts(ms)
        .map(|tm| format!("{:02}:{:02}", tm.tm_hour, tm.tm_min))
        .unwrap_or_else(|| "unknown local time".into())
}
pub(crate) fn local_datetime(ms: i64) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    local_parts(ms)
        .map(|tm| {
            format!(
                "{} {}, {:02}:{:02}",
                MONTHS.get(tm.tm_mon as usize).copied().unwrap_or("?"),
                tm.tm_mday,
                tm.tm_hour,
                tm.tm_min
            )
        })
        .unwrap_or_else(|| "unknown local time".into())
}
