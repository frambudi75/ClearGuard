use crate::db::{get_setting_bool, insert_incident, DbState};
use crate::error::{AppError, AppResult};
use crate::quarantine::compute_sha256;
use chrono::Utc;
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use rayon::prelude::*;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Emitter, Manager, State};
use walkdir::WalkDir;

pub struct ScannerState {
    pub cancel_flag: Arc<AtomicBool>,
    pub active_scan: Mutex<Option<i64>>,
}

impl Default for ScannerState {
    fn default() -> Self {
        Self {
            cancel_flag: Arc::new(AtomicBool::new(false)),
            active_scan: Mutex::new(None),
        }
    }
}

#[derive(Debug, Serialize, Clone)]
pub struct ScanProgressPayload {
    pub scan_id: i64,
    pub files_scanned: u64,
    pub current_path: String,
}

#[derive(Debug, Serialize, Clone)]
pub struct ThreatFoundPayload {
    pub scan_id: i64,
    pub file_path: String,
    pub sha256: String,
    pub threat_name: String,
}

#[derive(Debug, Serialize, Clone)]
pub struct ScanCompletedPayload {
    pub scan_id: i64,
    pub files_scanned: u64,
    pub threats_found: u64,
    pub duration_ms: u128,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ScanHistoryRecord {
    pub id: i64,
    pub scan_type: String,
    pub target_path: Option<String>,
    pub files_scanned: i64,
    pub threats_found: i64,
    pub bytes_reclaimed: i64,
    pub duration_ms: i64,
    pub status: String,
    pub started_at: String,
    pub finished_at: Option<String>,
}

const EICAR_SHA256: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

pub fn evaluate_file(path: &Path) -> Option<(String, String)> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > 50 * 1024 * 1024 {
        return None;
    }

    let hash = compute_sha256(path).ok()?;
    if hash == EICAR_SHA256 {
        return Some((hash, "EICAR-Test-File".to_string()));
    }

    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    let lower_path = path.to_string_lossy().to_ascii_lowercase();
    let in_trusted_dir = lower_path.starts_with("c:\\windows\\")
        || lower_path.starts_with("c:\\program files\\")
        || lower_path.starts_with("c:\\program files (x86)\\")
        || lower_path.starts_with("c:\\programdata\\")
        || lower_path.contains("\\appdata\\local\\programs\\")
        || lower_path.contains("\\node_modules\\")
        || lower_path.contains("\\.git\\");

    if !in_trusted_dir && matches!(ext.as_str(), "ps1" | "bat" | "cmd" | "vbs" | "hta") {
        if let Ok(text) = fs::read_to_string(path) {
            let lower = text.to_ascii_lowercase();
            let has_remote_url = lower.contains("http://") || lower.contains("https://");
            let has_iex = lower.contains("invoke-expression") || lower.contains("iex(") || lower.contains("iex ");
            let has_download = lower.contains("downloadstring") || lower.contains("downloadfile") || lower.contains("invoke-webrequest");
            let has_b64 = lower.contains("frombase64string");

            if has_iex && (has_remote_url || has_download || has_b64) {
                return Some((hash, "Heuristic.PowerShell.Dropper".to_string()));
            }
            if lower.contains("certutil -urlcache") && has_remote_url {
                return Some((hash, "Heuristic.LOLBin.CertutilDownload".to_string()));
            }
            if lower.contains("mshta http") {
                return Some((hash, "Heuristic.LOLBin.MshtaRemote".to_string()));
            }
        }
    }

    None
}

fn quick_scan_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    for env_key in ["TEMP", "TMP"] {
        if let Some(p) = std::env::var_os(env_key) {
            roots.push(PathBuf::from(p));
        }
    }
    if let Some(profile) = std::env::var_os("USERPROFILE") {
        let base = PathBuf::from(profile);
        roots.push(base.join("Downloads"));
        roots.push(
            base.join("AppData")
                .join("Roaming")
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup"),
        );
    }
    roots
}

#[tauri::command]
pub fn start_scan(
    app: AppHandle,
    db: State<'_, DbState>,
    scanner: State<'_, ScannerState>,
    mode: String,
    target_path: Option<String>,
) -> AppResult<i64> {
    if !matches!(mode.as_str(), "quick" | "custom" | "full") {
        return Err(AppError::Validation("Invalid scan mode".into()));
    }

    let roots: Vec<PathBuf> = match mode.as_str() {
        "quick" => quick_scan_roots(),
        "custom" => {
            let p = target_path
                .clone()
                .ok_or_else(|| AppError::Validation("target_path is required for custom scan".into()))?;
            let path = PathBuf::from(&p);
            if !path.exists() {
                return Err(AppError::Validation("Target path does not exist".into()));
            }
            vec![path]
        }
        "full" => vec![PathBuf::from(
            std::env::var_os("SystemDrive")
                .map(|s| format!("{}\\", s.to_string_lossy()))
                .unwrap_or_else(|| "C:\\".to_string()),
        )],
        _ => unreachable!(),
    };

    let started_at = Utc::now().to_rfc3339();
    let scan_id = {
        let conn = db
            .conn
            .lock()
            .map_err(|_| AppError::Operation("Database lock poisoned".into()))?;
        conn.execute(
            "INSERT INTO scan_history (scan_type, target_path, status, started_at) VALUES (?1, ?2, 'completed', ?3)",
            params![mode, target_path, started_at],
        )?;
        conn.last_insert_rowid()
    };

    scanner.cancel_flag.store(false, Ordering::SeqCst);
    if let Ok(mut active) = scanner.active_scan.lock() {
        *active = Some(scan_id);
    }

    let cancel_flag = Arc::clone(&scanner.cancel_flag);
    let app_handle = app.clone();

    std::thread::spawn(move || {
        let start = std::time::Instant::now();
        let files: Vec<PathBuf> = roots
            .iter()
            .flat_map(|root| {
                WalkDir::new(root)
                    .max_depth(6)
                    .into_iter()
                    .filter_map(|e| e.ok())
                    .filter(|e| e.file_type().is_file())
                    .map(|e| e.into_path())
            })
            .collect();

        let scanned = AtomicU64::new(0);
        let threats = AtomicU64::new(0);

        files.par_iter().for_each(|path| {
            if cancel_flag.load(Ordering::Relaxed) {
                return;
            }
            let count = scanned.fetch_add(1, Ordering::Relaxed) + 1;
            if count % 25 == 0 {
                let _ = app_handle.emit(
                    "scan:progress",
                    ScanProgressPayload {
                        scan_id,
                        files_scanned: count,
                        current_path: path.to_string_lossy().to_string(),
                    },
                );
            }
            if let Some((sha256, threat_name)) = evaluate_file(path) {
                threats.fetch_add(1, Ordering::Relaxed);
                let _ = app_handle.emit(
                    "scan:threat_found",
                    ThreatFoundPayload {
                        scan_id,
                        file_path: path.to_string_lossy().to_string(),
                        sha256,
                        threat_name,
                    },
                );
            }
        });

        let files_scanned = scanned.load(Ordering::Relaxed);
        let threats_found = threats.load(Ordering::Relaxed);
        let duration_ms = start.elapsed().as_millis();
        let status = if cancel_flag.load(Ordering::Relaxed) {
            "cancelled"
        } else {
            "completed"
        };

        if let Some(db_state) = app_handle.try_state::<DbState>() {
            if let Ok(conn) = db_state.conn.lock() {
                let finished_at = Utc::now().to_rfc3339();
                let _ = conn.execute(
                    "UPDATE scan_history SET files_scanned = ?1, threats_found = ?2, duration_ms = ?3, status = ?4, finished_at = ?5 WHERE id = ?6",
                    params![
                        files_scanned as i64,
                        threats_found as i64,
                        duration_ms as i64,
                        status,
                        finished_at,
                        scan_id
                    ],
                );
            }
        }

        let _ = app_handle.emit(
            "scan:completed",
            ScanCompletedPayload {
                scan_id,
                files_scanned,
                threats_found,
                duration_ms,
            },
        );
    });

    Ok(scan_id)
}

#[tauri::command]
pub fn cancel_scan(scanner: State<'_, ScannerState>) -> AppResult<()> {
    scanner.cancel_flag.store(true, Ordering::SeqCst);
    Ok(())
}

#[tauri::command]
pub fn list_scan_history(db: State<'_, DbState>) -> AppResult<Vec<ScanHistoryRecord>> {
    let conn = db
        .conn
        .lock()
        .map_err(|_| AppError::Operation("Database lock poisoned".into()))?;
    let mut stmt = conn.prepare(
        "SELECT id, scan_type, target_path, files_scanned, threats_found, bytes_reclaimed, duration_ms, status, started_at, finished_at
         FROM scan_history ORDER BY id DESC LIMIT 30",
    )?;
    let rows = stmt
        .query_map([], |row| {
            Ok(ScanHistoryRecord {
                id: row.get(0)?,
                scan_type: row.get(1)?,
                target_path: row.get(2)?,
                files_scanned: row.get(3)?,
                threats_found: row.get(4)?,
                bytes_reclaimed: row.get(5)?,
                duration_ms: row.get(6)?,
                status: row.get(7)?,
                started_at: row.get(8)?,
                finished_at: row.get(9)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Starts an event-driven watcher on Downloads and Temp for newly created executables/scripts.
pub fn spawn_download_watcher(app: AppHandle) {
    std::thread::spawn(move || {
        let watch_dirs: Vec<PathBuf> = quick_scan_roots()
            .into_iter()
            .filter(|p| p.exists())
            .collect();

        if watch_dirs.is_empty() {
            return;
        }

        let (tx, rx) = std::sync::mpsc::channel::<notify::Result<Event>>();
        let mut watcher: RecommendedWatcher = match Watcher::new(tx, notify::Config::default()) {
            Ok(w) => w,
            Err(_) => return,
        };

        for dir in &watch_dirs {
            let _ = watcher.watch(dir, RecursiveMode::NonRecursive);
        }

        let watched_exts: HashSet<&'static str> =
            ["exe", "msi", "bat", "cmd", "ps1", "vbs", "hta", "scr"]
                .into_iter()
                .collect();

        for res in rx {
            let Ok(event) = res else { continue };
            if !matches!(event.kind, EventKind::Create(_) | EventKind::Modify(_)) {
                continue;
            }

            let enabled = app
                .try_state::<DbState>()
                .and_then(|db| db.conn.lock().ok().map(|c| get_setting_bool(&c, "guard_download", true)))
                .unwrap_or(true);

            if !enabled {
                continue;
            }

            for path in event.paths {
                let ext = path
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|s| s.to_ascii_lowercase())
                    .unwrap_or_default();

                if !watched_exts.contains(ext.as_str()) {
                    continue;
                }

                if let Some((_hash, threat_name)) = evaluate_file(&path) {
                    if let Some(db_state) = app.try_state::<DbState>() {
                        if let Ok(conn) = db_state.conn.lock() {
                            let target_str = path.to_string_lossy().to_string();
                            if let Ok(incident) = insert_incident(
                                &conn,
                                "malware_download",
                                "high",
                                None,
                                None,
                                None,
                                Some(&target_str),
                                "alerted",
                                &format!("Suspicious downloaded file detected: {}", threat_name),
                            ) {
                                let _ = app.emit("security:incident_detected", incident);
                            }
                        }
                    }
                }
            }
        }
    });
}
