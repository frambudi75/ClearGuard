use crate::db::{insert_audit_log, DbState, QuarantineItem};
use crate::error::{AppError, AppResult};
use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use chrono::Utc;
use rand::RngCore;
use rusqlite::{params, Connection};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Component, Path, PathBuf};
use tauri::State;

fn vault_dir(db: &DbState) -> PathBuf {
    db.data_dir.join("quarantine")
}

fn has_active_quarantine_items(conn: &Connection) -> bool {
    conn.query_row(
        "SELECT COUNT(*) FROM quarantine_items WHERE restored_at IS NULL",
        [],
        |r| r.get::<_, i64>(0),
    )
    .map(|c| c > 0)
    .unwrap_or(true)
}

fn load_or_create_vault_key(db: &DbState, conn: &Connection) -> AppResult<[u8; 32]> {
    let key_path = db.data_dir.join("vault.key");
    if key_path.exists() {
        let bytes = fs::read(&key_path)?;
        if bytes.len() == 32 {
            let mut key = [0u8; 32];
            key.copy_from_slice(&bytes);
            return Ok(key);
        }
        return Err(AppError::Operation(
            "Vault key is corrupted (invalid length); refusing to overwrite existing key".into(),
        ));
    }

    if has_active_quarantine_items(conn) {
        return Err(AppError::Operation(
            "Vault key is missing while quarantined items exist; refusing to generate a new key"
                .into(),
        ));
    }

    let mut key = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut key);
    fs::write(&key_path, key)?;
    Ok(key)
}

fn validate_safe_restore_path(path: &Path) -> AppResult<()> {
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(AppError::Validation(
                "Restore path contains invalid parent traversal (..)".into(),
            ));
        }
    }
    for ancestor in path.ancestors() {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        if let Ok(meta) = fs::symlink_metadata(ancestor) {
            if meta.file_type().is_symlink() {
                return Err(AppError::Protected(
                    "Refusing to restore through or onto a symbolic link".into(),
                ));
            }
        }
    }
    Ok(())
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
    let meta = fs::symlink_metadata(&source)
        .map_err(|_| AppError::Validation("Target file does not exist".into()))?;
    if meta.file_type().is_symlink() {
        return Err(AppError::Protected(
            "Refusing to quarantine a symbolic link".into(),
        ));
    }
    if !meta.is_file() {
        return Err(AppError::Validation("Target is not a regular file".into()));
    }

    let content = fs::read(&source)?;
    let file_size = content.len() as i64;
    let mut hasher = Sha256::new();
    hasher.update(&content);
    let sha256_hash = hex::encode(hasher.finalize());

    let conn = db
        .conn
        .lock()
        .map_err(|_| AppError::Operation("Database lock poisoned".into()))?;

    let key = load_or_create_vault_key(&db, &conn)?;
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|e| AppError::Operation(format!("Cipher init failed: {}", e)))?;

    let mut nonce_bytes = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, content.as_ref())
        .map_err(|e| AppError::Operation(format!("Quarantine encryption failed: {}", e)))?;

    let mut blob = Vec::with_capacity(12 + ciphertext.len());
    blob.extend_from_slice(&nonce_bytes);
    blob.extend_from_slice(&ciphertext);

    let now = Utc::now();
    let vault_filename = format!("{}_{}.cgq", now.timestamp_millis(), &sha256_hash[..12]);
    let dest = vault_dir(&db).join(&vault_filename);

    fs::write(&dest, &blob)?;

    // Record DB metadata before deleting the original file so we never lose quarantine tracking
    let quarantined_at = now.to_rfc3339();
    if let Err(e) = conn.execute(
        "INSERT INTO quarantine_items (original_path, vault_filename, sha256_hash, threat_name, file_size, quarantined_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![file_path, vault_filename, sha256_hash, threat_name, file_size, quarantined_at],
    ) {
        let _ = fs::remove_file(&dest);
        return Err(e.into());
    }
    let id = conn.last_insert_rowid();

    if let Err(e) = fs::remove_file(&source) {
        let _ = conn.execute("DELETE FROM quarantine_items WHERE id = ?1", params![id]);
        let _ = fs::remove_file(&dest);
        return Err(e.into());
    }

    let _ = insert_audit_log(
        &conn,
        "quarantine_file",
        Some(&file_path),
        &format!("Encrypted with AES-256-GCM (threat: {})", threat_name),
    );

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

    let (original_path, vault_filename, expected_sha256): (String, String, String) = conn.query_row(
        "SELECT original_path, vault_filename, sha256_hash FROM quarantine_items WHERE id = ?1 AND restored_at IS NULL",
        params![id],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;

    let restore_path = PathBuf::from(&original_path);
    validate_safe_restore_path(&restore_path)?;
    if restore_path.exists() {
        return Err(AppError::Validation(
            "A file already exists at the original restore location".into(),
        ));
    }

    let vault_file = vault_dir(&db).join(&vault_filename);
    let vault_meta = fs::symlink_metadata(&vault_file)
        .map_err(|_| AppError::Operation("Quarantine file missing from vault".into()))?;
    if vault_meta.file_type().is_symlink() {
        return Err(AppError::Protected("Vault file is a symbolic link".into()));
    }

    let blob = fs::read(&vault_file)?;
    if blob.len() < 13 {
        return Err(AppError::Operation(
            "Corrupted quarantine file (invalid header)".into(),
        ));
    }

    let key = load_or_create_vault_key(&db, &conn)?;
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|e| AppError::Operation(format!("Cipher init failed: {}", e)))?;
    let nonce = Nonce::from_slice(&blob[..12]);
    let plaintext = cipher
        .decrypt(nonce, &blob[12..])
        .map_err(|_| AppError::Operation("Quarantine decryption/integrity tag failed".into()))?;

    let mut hasher = Sha256::new();
    hasher.update(&plaintext);
    let actual_sha256 = hex::encode(hasher.finalize());
    if actual_sha256 != expected_sha256 {
        return Err(AppError::Operation(
            "Integrity check failed: restored SHA-256 does not match original".into(),
        ));
    }

    if let Some(parent) = restore_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&restore_path, &plaintext)?;
    fs::remove_file(&vault_file)?;

    let now = Utc::now().to_rfc3339();
    conn.execute(
        "UPDATE quarantine_items SET restored_at = ?1 WHERE id = ?2",
        params![now, id],
    )?;
    let _ = insert_audit_log(
        &conn,
        "restore_quarantine",
        Some(&original_path),
        "Verified SHA-256 integrity and restored from AES-256-GCM vault",
    );

    Ok(())
}

#[tauri::command]
pub fn delete_quarantine(db: State<'_, DbState>, id: i64) -> AppResult<()> {
    let conn = db
        .conn
        .lock()
        .map_err(|_| AppError::Operation("Database lock poisoned".into()))?;

    let (vault_filename, original_path): (String, String) = conn.query_row(
        "SELECT vault_filename, original_path FROM quarantine_items WHERE id = ?1",
        params![id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;

    let vault_file = vault_dir(&db).join(&vault_filename);
    if vault_file.exists() {
        fs::remove_file(&vault_file)?;
    }

    conn.execute("DELETE FROM quarantine_items WHERE id = ?1", params![id])?;
    let _ = insert_audit_log(
        &conn,
        "delete_quarantine",
        Some(&original_path),
        "Permanently deleted quarantined item",
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes_gcm_encrypt_decrypt_and_tamper_detection() {
        let mut key = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut key);
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();

        let mut nonce_bytes = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let plaintext = b"sensitive-quarantine-payload";
        let mut ciphertext = cipher.encrypt(nonce, plaintext.as_ref()).unwrap();

        let decrypted = cipher.decrypt(nonce, ciphertext.as_ref()).unwrap();
        assert_eq!(decrypted, plaintext);

        ciphertext[0] ^= 0xFF;
        assert!(cipher.decrypt(nonce, ciphertext.as_ref()).is_err());
    }

    #[test]
    fn reject_parent_traversal_in_restore_path() {
        assert!(validate_safe_restore_path(Path::new("C:\\Temp\\..\\Windows\\evil.exe")).is_err());
        assert!(validate_safe_restore_path(Path::new("C:\\Users\\Test\\Downloads\\app.exe")).is_ok());
    }
}
