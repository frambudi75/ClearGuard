use crate::db::{DbState, QuarantineItem};
use crate::error::{AppError, AppResult};
use chrono::Utc;
use rusqlite::params;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use tauri::State;

const VAULT_XOR_KEY: u8 = 0x5A;

fn vault_dir(db: &DbState) -> PathBuf {
    db.data_dir.join("quarantine")
}

fn transform_bytes(data: &mut [u8]) {
    for b in data.iter_mut() {
        *b ^= VAULT_XOR_KEY;
    }
}

pub fn compute_sha256(path: &Path) -> AppResult<String> {
    let bytes = fs::read(path)?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Ok(hex::encode(hasher.finalize()))
}

#[tauri::command]
pub fn quarantine_file(
    db: State<'_, DbState>,
    file_path: String,
    threat_name: String,
) -> AppResult<QuarantineItem> {
    let source = PathBuf::from(&file_path);
    if !source.exists() || !source.is_file() {
        return Err(AppError::Validation("Target file does not exist".into()));
    }

    let mut content = fs::read(&source)?;
    let file_size = content.len() as i64;
    let mut hasher = Sha256::new();
    hasher.update(&content);
    let sha256_hash = hex::encode(hasher.finalize());

    transform_bytes(&mut content);

    let now = Utc::now();
    let vault_filename = format!("{}_{}.cgq", now.timestamp_millis(), &sha256_hash[..12]);
    let dest = vault_dir(&db).join(&vault_filename);

    fs::write(&dest, &content)?;
    fs::remove_file(&source)?;

    let quarantined_at = now.to_rfc3339();
    let conn = db
        .conn
        .lock()
        .map_err(|_| AppError::Operation("Database lock poisoned".into()))?;

    conn.execute(
        "INSERT INTO quarantine_items (original_path, vault_filename, sha256_hash, threat_name, file_size, quarantined_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![file_path, vault_filename, sha256_hash, threat_name, file_size, quarantined_at],
    )?;
    let id = conn.last_insert_rowid();

    Ok(QuarantineItem {
        id,
        original_path: file_path,
        vault_filename,
        sha256_hash,
        threat_name,
        file_size,
        quarantined_at,
        restored_at: None,
    })
}

#[tauri::command]
pub fn list_quarantine(db: State<'_, DbState>) -> AppResult<Vec<QuarantineItem>> {
    let conn = db
        .conn
        .lock()
        .map_err(|_| AppError::Operation("Database lock poisoned".into()))?;

    let mut stmt = conn.prepare(
        "SELECT id, original_path, vault_filename, sha256_hash, threat_name, file_size, quarantined_at, restored_at
         FROM quarantine_items
         WHERE restored_at IS NULL
         ORDER BY id DESC",
    )?;

    let items = stmt
        .query_map([], |row| {
            Ok(QuarantineItem {
                id: row.get(0)?,
                original_path: row.get(1)?,
                vault_filename: row.get(2)?,
                sha256_hash: row.get(3)?,
                threat_name: row.get(4)?,
                file_size: row.get(5)?,
                quarantined_at: row.get(6)?,
                restored_at: row.get(7)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    Ok(items)
}

#[tauri::command]
pub fn restore_quarantine(db: State<'_, DbState>, id: i64) -> AppResult<()> {
    let conn = db
        .conn
        .lock()
        .map_err(|_| AppError::Operation("Database lock poisoned".into()))?;

    let (original_path, vault_filename): (String, String) = conn.query_row(
        "SELECT original_path, vault_filename FROM quarantine_items WHERE id = ?1 AND restored_at IS NULL",
        params![id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;

    let vault_file = vault_dir(&db).join(&vault_filename);
    if !vault_file.exists() {
        return Err(AppError::Operation("Quarantine file missing from vault".into()));
    }

    let mut content = fs::read(&vault_file)?;
    transform_bytes(&mut content);

    let restore_path = PathBuf::from(&original_path);
    if let Some(parent) = restore_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&restore_path, &content)?;
    fs::remove_file(&vault_file)?;

    let now = Utc::now().to_rfc3339();
    conn.execute(
        "UPDATE quarantine_items SET restored_at = ?1 WHERE id = ?2",
        params![now, id],
    )?;

    Ok(())
}

#[tauri::command]
pub fn delete_quarantine(db: State<'_, DbState>, id: i64) -> AppResult<()> {
    let conn = db
        .conn
        .lock()
        .map_err(|_| AppError::Operation("Database lock poisoned".into()))?;

    let vault_filename: String = conn.query_row(
        "SELECT vault_filename FROM quarantine_items WHERE id = ?1",
        params![id],
        |row| row.get(0),
    )?;

    let vault_file = vault_dir(&db).join(&vault_filename);
    if vault_file.exists() {
        fs::remove_file(&vault_file)?;
    }

    conn.execute("DELETE FROM quarantine_items WHERE id = ?1", params![id])?;
    Ok(())
}
