use crate::db::{get_setting_bool, insert_audit_log, set_setting, DbState};
use crate::error::{silent_cmd, AppError, AppResult};
use chrono::{DateTime, Utc};
use rusqlite::params;
use serde::Serialize;
use std::fs;
use std::path::{Component, Path, PathBuf};
use tauri::{AppHandle, Manager, State};
use walkdir::WalkDir;

#[derive(Debug, Serialize, Clone)]
pub struct CleanCategoryPreview {
    pub category: String,
    pub label: String,
    pub file_count: u64,
    pub total_bytes: u64,
}

#[derive(Debug, Serialize, Clone)]
pub struct CleanPreview {
    pub categories: Vec<CleanCategoryPreview>,
    pub total_files: u64,
    pub total_bytes: u64,
}

#[derive(Debug, Serialize, Clone)]
pub struct CleanResult {
    pub files_deleted: u64,
    pub bytes_reclaimed: u64,
    pub skipped_locked: u64,
}

#[derive(Debug, Serialize, Clone)]
pub struct LargeFileItem {
    pub path: String,
    pub size_bytes: u64,
}

const FORBIDDEN_PREFIXES: &[&str] = &[
    "c:\\windows\\system32",
    "c:\\windows\\winsxs",
    "c:\\program files",
    "c:\\program files (x86)",
];

fn is_safe_target(path: &Path) -> bool {
    if path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return false;
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return false;
        }
    }
    let lower = path.to_string_lossy().to_ascii_lowercase();
    if lower.contains("\\.git\\") || lower.ends_with("\\.git") {
        return false;
    }
    !FORBIDDEN_PREFIXES.iter().any(|p| lower.starts_with(p))
}

fn category_paths(category: &str) -> (String, Vec<PathBuf>) {
    let local_app = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    let user_temp = std::env::var_os("TEMP").map(PathBuf::from);
    let win_dir = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("C:\\Windows"));

    match category {
        "user_temp" => (
            "User Temporary Files".to_string(),
            user_temp.into_iter().collect(),
        ),
        "windows_temp" => (
            "Windows Temporary Files".to_string(),
            vec![win_dir.join("Temp")],
        ),
        "browser_cache" => {
            let mut paths = Vec::new();
            if let Some(la) = local_app {
                paths.push(
                    la.join("Google")
                        .join("Chrome")
                        .join("User Data")
                        .join("Default")
                        .join("Cache"),
                );
                paths.push(
                    la.join("Microsoft")
                        .join("Edge")
                        .join("User Data")
                        .join("Default")
                        .join("Cache"),
                );
            }
            ("Browser Cache (Chrome / Edge)".to_string(), paths)
        }
        "crash_dumps" => {
            let mut paths = Vec::new();
            if let Some(la) = local_app {
                paths.push(la.join("CrashDumps"));
            }
            ("Application Crash Dumps".to_string(), paths)
        }
        "windows_update" => (
            "Windows Update Download Cache".to_string(),
            vec![win_dir.join("SoftwareDistribution").join("Download")],
        ),
        "thumbnail_cache" => {
            let mut paths = Vec::new();
            if let Some(la) = local_app {
                paths.push(la.join("Microsoft").join("Windows").join("Explorer"));
            }
            ("Windows Thumbnail Cache".to_string(), paths)
        }
        "dev_caches" => {
            let mut paths = Vec::new();
            if let Some(la) = local_app {
                paths.push(la.join("npm-cache"));
                paths.push(la.join("pip").join("cache"));
            }
            ("Developer Package Caches (npm / pip)".to_string(), paths)
        }
        "recycle_bin" => ("Windows Recycle Bin".to_string(), Vec::new()),
        _ => (category.to_string(), Vec::new()),
    }
}

fn is_category_file_match(category: &str, path: &Path) -> bool {
    if category == "thumbnail_cache" {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        return name.starts_with("thumbcache_") && name.ends_with(".db");
    }
    true
}

fn load_whitelisted_folders(db: &DbState) -> Vec<String> {
    let Ok(conn) = db.conn.lock() else {
        return Vec::new();
    };
    let Ok(mut stmt) = conn.prepare("SELECT folder_path FROM cleaner_whitelist") else {
        return Vec::new();
    };
    stmt.query_map([], |row| row.get::<_, String>(0))
        .map(|rows| rows.filter_map(|r| r.ok()).collect())
        .unwrap_or_default()
}

fn is_whitelisted(path: &Path, whitelist: &[String]) -> bool {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    whitelist
        .iter()
        .any(|w| lower.starts_with(&w.to_ascii_lowercase()))
}

#[tauri::command]
pub async fn analyze_junk(
    db: State<'_, DbState>,
    categories: Vec<String>,
) -> AppResult<CleanPreview> {
    let whitelist = load_whitelisted_folders(&db);

    tauri::async_runtime::spawn_blocking(move || {
        let mut results = Vec::new();
        let mut total_files = 0u64;
        let mut total_bytes = 0u64;

        for cat in categories {
            if cat == "recycle_bin" {
                #[cfg(target_os = "windows")]
                {
                    let out = silent_cmd("powershell")
                        .args([
                            "-NoProfile",
                            "-Command",
                            "$s = (New-Object -ComObject Shell.Application).NameSpace(0x0a).Items(); [PSCustomObject]@{ count = $s.Count; bytes = ($s | Measure-Object -Property Size -Sum).Sum } | ConvertTo-Json -Compress",
                        ])
                        .output();
                    if let Ok(o) = out {
                        let v: serde_json::Value =
                            serde_json::from_slice(&o.stdout).unwrap_or_default();
                        let c = v["count"].as_u64().unwrap_or(0);
                        let b = v["bytes"].as_u64().unwrap_or(0);
                        total_files += c;
                        total_bytes += b;
                        results.push(CleanCategoryPreview {
                            category: cat,
                            label: "Windows Recycle Bin".to_string(),
                            file_count: c,
                            total_bytes: b,
                        });
                        continue;
                    }
                }
            }

            let (label, roots) = category_paths(&cat);
            let mut cat_files = 0u64;
            let mut cat_bytes = 0u64;

            for root in roots {
                if !root.exists() || !is_safe_target(&root) {
                    continue;
                }
                for entry in WalkDir::new(&root).into_iter().filter_map(|e| e.ok()) {
                    let p = entry.path();
                    if entry.file_type().is_file()
                        && is_safe_target(p)
                        && is_category_file_match(&cat, p)
                        && !is_whitelisted(p, &whitelist)
                    {
                        if let Ok(meta) = entry.metadata() {
                            cat_files += 1;
                            cat_bytes += meta.len();
                        }
                    }
                }
            }

            total_files += cat_files;
            total_bytes += cat_bytes;
            results.push(CleanCategoryPreview {
                category: cat,
                label,
                file_count: cat_files,
                total_bytes: cat_bytes,
            });
        }

        Ok(CleanPreview {
            categories: results,
            total_files,
            total_bytes,
        })
    })
    .await
    .map_err(|e| AppError::Operation(format!("Analyze task failed: {}", e)))?
}

#[tauri::command]
pub async fn execute_clean(
    db: State<'_, DbState>,
    categories: Vec<String>,
) -> AppResult<CleanResult> {
    let whitelist = load_whitelisted_folders(&db);

    let (files_deleted, bytes_reclaimed, skipped_locked, duration_ms) =
        tauri::async_runtime::spawn_blocking(move || {
            let mut files_deleted = 0u64;
            let mut bytes_reclaimed = 0u64;
            let mut skipped_locked = 0u64;
            let start = std::time::Instant::now();

            for cat in &categories {
                if cat == "recycle_bin" {
                    #[cfg(target_os = "windows")]
                    {
                        let _ = silent_cmd("powershell")
                            .args(["-NoProfile", "-Command", "Clear-RecycleBin -Force -ErrorAction SilentlyContinue"])
                            .output();
                        files_deleted += 1;
                        continue;
                    }
                }

                let (_label, roots) = category_paths(cat);
                for root in roots {
                    if !root.exists() || !is_safe_target(&root) {
                        continue;
                    }
                    for entry in WalkDir::new(&root).into_iter().filter_map(|e| e.ok()) {
                        let p = entry.path();
                        if entry.file_type().is_file()
                            && is_safe_target(p)
                            && is_category_file_match(cat, p)
                            && !is_whitelisted(p, &whitelist)
                        {
                            let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
                            match fs::remove_file(p) {
                                Ok(_) => {
                                    files_deleted += 1;
                                    bytes_reclaimed += size;
                                }
                                Err(_) => {
                                    skipped_locked += 1;
                                }
                            }
                        }
                    }
                }
            }

            (
                files_deleted,
                bytes_reclaimed,
                skipped_locked,
                start.elapsed().as_millis() as i64,
            )
        })
        .await
        .map_err(|e| AppError::Operation(format!("Clean task failed: {}", e)))?;

    let now = Utc::now().to_rfc3339();
    if let Ok(conn) = db.conn.lock() {
        let _ = conn.execute(
            "INSERT INTO scan_history (scan_type, files_scanned, bytes_reclaimed, duration_ms, status, started_at, finished_at)
             VALUES ('cleaner', ?1, ?2, ?3, 'completed', ?4, ?4)",
            params![files_deleted as i64, bytes_reclaimed as i64, duration_ms, now],
        );
        let _ = insert_audit_log(
            &conn,
            "execute_clean",
            None,
            &format!("Deleted {} files, reclaimed {} bytes", files_deleted, bytes_reclaimed),
        );
    }

    Ok(CleanResult {
        files_deleted,
        bytes_reclaimed,
        skipped_locked,
    })
}

#[tauri::command]
pub async fn find_large_files(
    root_path: String,
    min_size_mb: u64,
) -> AppResult<Vec<LargeFileItem>> {
    let root = PathBuf::from(&root_path);
    if !root.exists() {
        return Err(AppError::Validation("Target root path does not exist".into()));
    }

    tauri::async_runtime::spawn_blocking(move || {
        let min_bytes = min_size_mb.saturating_mul(1024 * 1024);
        let mut items: Vec<LargeFileItem> = WalkDir::new(&root)
            .max_depth(6)
            .into_iter()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().is_file())
            .filter_map(|e| {
                let meta = e.metadata().ok()?;
                if meta.len() >= min_bytes {
                    Some(LargeFileItem {
                        path: e.path().to_string_lossy().to_string(),
                        size_bytes: meta.len(),
                    })
                } else {
                    None
                }
            })
            .collect();

        items.sort_by_key(|item| std::cmp::Reverse(item.size_bytes));
        items.truncate(100);
        Ok(items)
    })
    .await
    .map_err(|e| AppError::Operation(format!("Large file search failed: {}", e)))?
}

#[tauri::command]
pub fn delete_large_file(db: State<'_, DbState>, file_path: String) -> AppResult<u64> {
    let path = PathBuf::from(&file_path);
    let meta = fs::symlink_metadata(&path)
        .map_err(|_| AppError::Validation("Target file does not exist".into()))?;
    if meta.file_type().is_symlink() {
        return Err(AppError::Protected(
            "Refusing to delete a symbolic link".into(),
        ));
    }
    if !meta.is_file() {
        return Err(AppError::Validation("Target is not a regular file".into()));
    }

    let whitelist = load_whitelisted_folders(&db);
    if !is_safe_target(&path) || is_whitelisted(&path, &whitelist) {
        return Err(AppError::Protected(
            "Cannot delete protected system or whitelisted file".into(),
        ));
    }

    let size = meta.len();
    fs::remove_file(&path)?;
    if let Ok(conn) = db.conn.lock() {
        let _ = insert_audit_log(
            &conn,
            "delete_large_file",
            Some(&file_path),
            &format!("Deleted {} bytes", size),
        );
    }
    Ok(size)
}

#[tauri::command]
pub fn get_auto_clean(db: State<'_, DbState>) -> AppResult<bool> {
    let conn = db
        .conn
        .lock()
        .map_err(|_| AppError::Operation("Database lock poisoned".into()))?;
    Ok(get_setting_bool(&conn, "auto_clean_enabled", false))
}

#[tauri::command]
pub fn set_auto_clean(db: State<'_, DbState>, enabled: bool) -> AppResult<()> {
    let conn = db
        .conn
        .lock()
        .map_err(|_| AppError::Operation("Database lock poisoned".into()))?;
    set_setting(
        &conn,
        "auto_clean_enabled",
        if enabled { "true" } else { "false" },
    )
}

/// Runs automatic safe Disk Cleanup once every 7 days when `auto_clean_enabled` is true.
pub fn spawn_auto_cleaner(app: AppHandle) {
    std::thread::spawn(move || loop {
        std::thread::sleep(std::time::Duration::from_secs(60));

        let should_run = app
            .try_state::<DbState>()
            .and_then(|db| {
                let conn = db.conn.lock().ok()?;
                if !get_setting_bool(&conn, "auto_clean_enabled", false) {
                    return Some(false);
                }
                let last_str: String = conn
                    .query_row(
                        "SELECT value FROM app_settings WHERE key = 'last_auto_clean_at'",
                        [],
                        |r| r.get(0),
                    )
                    .unwrap_or_default();

                if last_str.trim().is_empty() {
                    return Some(true);
                }
                if let Ok(last_dt) = DateTime::parse_from_rfc3339(&last_str) {
                    let elapsed = Utc::now().signed_duration_since(last_dt.with_timezone(&Utc));
                    return Some(elapsed.num_days() >= 7);
                }
                Some(true)
            })
            .unwrap_or(false);

        if should_run {
            if let Some(db_state) = app.try_state::<DbState>() {
                let whitelist = load_whitelisted_folders(&db_state);
                let mut reclaimed = 0u64;
                let mut deleted = 0u64;
                let auto_cats = ["user_temp", "browser_cache", "crash_dumps"];
                for cat in auto_cats {
                    let (_label, roots) = category_paths(cat);
                    for root in roots {
                        if !root.exists() || !is_safe_target(&root) {
                            continue;
                        }
                        for entry in WalkDir::new(&root).into_iter().filter_map(|e| e.ok()) {
                            let p = entry.path();
                            if entry.file_type().is_file()
                                && is_safe_target(p)
                                && !is_whitelisted(p, &whitelist)
                            {
                                let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
                                if fs::remove_file(p).is_ok() {
                                    deleted += 1;
                                    reclaimed += size;
                                }
                            }
                        }
                    }
                }

                let now = Utc::now().to_rfc3339();
                if let Ok(conn) = db_state.conn.lock() {
                    let _ = set_setting(&conn, "last_auto_clean_at", &now);
                    if deleted > 0 {
                        let _ = conn.execute(
                            "INSERT INTO scan_history (scan_type, files_scanned, bytes_reclaimed, duration_ms, status, started_at, finished_at)
                             VALUES ('cleaner', ?1, ?2, 0, 'completed', ?3, ?3)",
                            params![deleted as i64, reclaimed as i64, now],
                        );
                    }
                }
                if reclaimed > 0 {
                    let mb = reclaimed as f64 / (1024.0 * 1024.0);
                    crate::shield::notify_windows_toast(
                        "ClearGuard Auto-Clean",
                        &format!("Cleaned {} temporary files ({:.1} MB freed).", deleted, mb),
                    );
                }
            }
        }

        std::thread::sleep(std::time::Duration::from_secs(6 * 3600));
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_target_blocks_system_git_and_traversal() {
        assert!(!is_safe_target(Path::new("C:\\Windows\\System32\\cmd.exe")));
        assert!(!is_safe_target(Path::new("C:\\Program Files\\Git\\bin\\git.exe")));
        assert!(!is_safe_target(Path::new("C:\\Users\\Test\\repo\\.git\\config")));
        assert!(!is_safe_target(Path::new("C:\\Users\\Test\\..\\Windows\\Temp\\a.tmp")));
        assert!(is_safe_target(Path::new("C:\\Users\\Test\\AppData\\Local\\Temp\\a.tmp")));
    }
}
