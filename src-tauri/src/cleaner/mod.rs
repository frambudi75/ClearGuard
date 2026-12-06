use crate::db::DbState;
use crate::error::{AppError, AppResult};
use chrono::Utc;
use rusqlite::params;
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};
use tauri::State;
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
        _ => (category.to_string(), Vec::new()),
    }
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

        items.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));
        items.truncate(100);
        Ok(items)
    })
    .await
    .map_err(|e| AppError::Operation(format!("Large file search failed: {}", e)))?
}

#[tauri::command]
pub fn delete_large_file(db: State<'_, DbState>, file_path: String) -> AppResult<u64> {
    let path = PathBuf::from(&file_path);
    if !path.exists() || !path.is_file() {
        return Err(AppError::Validation("Target file does not exist".into()));
    }

    let whitelist = load_whitelisted_folders(&db);
    if !is_safe_target(&path) || is_whitelisted(&path, &whitelist) {
        return Err(AppError::Protected(
            "Cannot delete protected system or whitelisted file".into(),
        ));
    }

    let size = fs::metadata(&path)?.len();
    fs::remove_file(&path)?;
    Ok(size)
}
