use crate::error::{AppError, AppResult};
use chrono::Utc;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Mutex;

pub struct DbState {
    pub conn: Mutex<Connection>,
    pub data_dir: PathBuf,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct SecurityIncident {
    pub id: i64,
    pub incident_type: String,
    pub severity: String,
    pub process_name: Option<String>,
    pub pid: Option<i64>,
    pub command_line: Option<String>,
    pub target_path: Option<String>,
    pub action_taken: String,
    pub details: String,
    pub acknowledged: bool,
    pub detected_at: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct QuarantineItem {
    pub id: i64,
    pub original_path: String,
    pub vault_filename: String,
    pub sha256_hash: String,
    pub threat_name: String,
    pub file_size: i64,
    pub quarantined_at: String,
    pub restored_at: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct FirewallRuleRecord {
    pub id: i64,
    pub rule_name: String,
    pub direction: String,
    pub action: String,
    pub program_path: Option<String>,
    pub remote_ip: Option<String>,
    pub remote_port: Option<String>,
    pub protocol: String,
    pub enabled: bool,
    pub created_at: String,
}

pub fn resolve_data_dir() -> AppResult<PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
        .ok_or_else(|| AppError::Operation("Unable to resolve local app data directory".into()))?;
    let dir = base.join("ClearGuard");
    std::fs::create_dir_all(&dir)?;
    std::fs::create_dir_all(dir.join("quarantine"))?;
    Ok(dir)
}

pub fn init_db() -> AppResult<DbState> {
    let data_dir = resolve_data_dir()?;
    let db_path = data_dir.join("clearguard.db");
    let conn = Connection::open(&db_path)?;

    conn.execute_batch(
        "
        PRAGMA journal_mode = WAL;
        PRAGMA foreign_keys = ON;

        CREATE TABLE IF NOT EXISTS scan_history (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_type       TEXT NOT NULL CHECK (scan_type IN ('quick', 'custom', 'full', 'cleaner')),
            target_path     TEXT,
            files_scanned   INTEGER NOT NULL DEFAULT 0,
            threats_found   INTEGER NOT NULL DEFAULT 0,
            bytes_reclaimed INTEGER NOT NULL DEFAULT 0,
            duration_ms     INTEGER NOT NULL DEFAULT 0,
            status          TEXT NOT NULL CHECK (status IN ('completed', 'cancelled', 'failed')),
            started_at      TEXT NOT NULL,
            finished_at     TEXT
        );

        CREATE TABLE IF NOT EXISTS quarantine_items (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            original_path   TEXT NOT NULL,
            vault_filename  TEXT NOT NULL UNIQUE,
            sha256_hash     TEXT NOT NULL,
            threat_name     TEXT NOT NULL,
            file_size       INTEGER NOT NULL,
            quarantined_at  TEXT NOT NULL,
            restored_at     TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_quarantine_hash ON quarantine_items(sha256_hash);

        CREATE TABLE IF NOT EXISTS firewall_rules (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            rule_name       TEXT NOT NULL UNIQUE,
            direction       TEXT NOT NULL CHECK (direction IN ('outbound', 'inbound')),
            action          TEXT NOT NULL CHECK (action IN ('block', 'allow')),
            program_path    TEXT,
            remote_ip       TEXT,
            remote_port     TEXT,
            protocol        TEXT DEFAULT 'ANY',
            enabled         INTEGER NOT NULL DEFAULT 1,
            created_at      TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS process_whitelist (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            executable_path TEXT NOT NULL UNIQUE,
            sha256_hash     TEXT,
            note            TEXT,
            added_at        TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS cleaner_whitelist (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            folder_path     TEXT NOT NULL UNIQUE,
            added_at        TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS app_settings (
            key             TEXT PRIMARY KEY,
            value           TEXT NOT NULL,
            updated_at      TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS security_incidents (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_type   TEXT NOT NULL CHECK (incident_type IN ('malware_download', 'cmd_phishing', 'browser_shield', 'suspicious_process', 'ransomware_alert')),
            severity        TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
            process_name    TEXT,
            pid             INTEGER,
            command_line    TEXT,
            target_path     TEXT,
            action_taken    TEXT NOT NULL CHECK (action_taken IN ('blocked', 'killed', 'quarantined', 'alerted')),
            details         TEXT NOT NULL,
            acknowledged    INTEGER NOT NULL DEFAULT 0,
            detected_at     TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_incidents_detected ON security_incidents(detected_at DESC);

        CREATE TABLE IF NOT EXISTS malware_signatures (
            sha256          TEXT PRIMARY KEY,
            label           TEXT NOT NULL,
            source          TEXT NOT NULL,
            added_at        TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS audit_logs (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            action          TEXT NOT NULL,
            target          TEXT,
            details         TEXT NOT NULL,
            created_at      TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC);
        ",
    )?;

    seed_default_settings(&conn)?;
    seed_default_signatures(&conn)?;

    Ok(DbState {
        conn: Mutex::new(conn),
        data_dir,
    })
}

fn seed_default_signatures(conn: &Connection) -> AppResult<()> {
    let now = Utc::now().to_rfc3339();
    conn.execute(
        "INSERT OR IGNORE INTO malware_signatures (sha256, label, source, added_at) VALUES (?1, ?2, ?3, ?4)",
        params![
            "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
            "EICAR-Test-File",
            "builtin",
            now
        ],
    )?;
    Ok(())
}

fn seed_default_settings(conn: &Connection) -> AppResult<()> {
    let now = Utc::now().to_rfc3339();
    let defaults = [
        ("minimize_to_tray", "true"),
        ("auto_start", "true"),
        ("theme", "dark"),
        ("monitor_poll_ms", "2000"),
        ("auto_quarantine", "false"),
        ("guard_download", "true"),
        ("guard_cmd_phishing", "true"),
        ("cmd_auto_kill", "false"),
        ("guard_browser_shield", "true"),
        ("guard_ransomware", "true"),
        ("auto_clean_enabled", "false"),
        ("last_auto_clean_at", ""),
    ];
    for (key, value) in defaults {
        conn.execute(
            "INSERT OR IGNORE INTO app_settings (key, value, updated_at) VALUES (?1, ?2, ?3)",
            params![key, value, now],
        )?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn insert_incident(
    conn: &Connection,
    incident_type: &str,
    severity: &str,
    process_name: Option<&str>,
    pid: Option<i64>,
    command_line: Option<&str>,
    target_path: Option<&str>,
    action_taken: &str,
    details: &str,
) -> AppResult<SecurityIncident> {
    let now = Utc::now().to_rfc3339();
    conn.execute(
        "INSERT INTO security_incidents
         (incident_type, severity, process_name, pid, command_line, target_path, action_taken, details, acknowledged, detected_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, ?9)",
        params![
            incident_type,
            severity,
            process_name,
            pid,
            command_line,
            target_path,
            action_taken,
            details,
            now
        ],
    )?;
    let id = conn.last_insert_rowid();
    Ok(SecurityIncident {
        id,
        incident_type: incident_type.to_string(),
        severity: severity.to_string(),
        process_name: process_name.map(String::from),
        pid,
        command_line: command_line.map(String::from),
        target_path: target_path.map(String::from),
        action_taken: action_taken.to_string(),
        details: details.to_string(),
        acknowledged: false,
        detected_at: now,
    })
}

pub fn get_setting_bool(conn: &Connection, key: &str, default_val: bool) -> bool {
    conn.query_row(
        "SELECT value FROM app_settings WHERE key = ?1",
        params![key],
        |row| row.get::<_, String>(0),
    )
    .map(|v| v == "true")
    .unwrap_or(default_val)
}

pub fn set_setting(conn: &Connection, key: &str, value: &str) -> AppResult<()> {
    let now = Utc::now().to_rfc3339();
    conn.execute(
        "INSERT INTO app_settings (key, value, updated_at) VALUES (?1, ?2, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
        params![key, value, now],
    )?;
    Ok(())
}

pub fn insert_audit_log(
    conn: &Connection,
    action: &str,
    target: Option<&str>,
    details: &str,
) -> AppResult<()> {
    let now = Utc::now().to_rfc3339();
    conn.execute(
        "INSERT INTO audit_logs (action, target, details, created_at) VALUES (?1, ?2, ?3, ?4)",
        params![action, target, details, now],
    )?;
    Ok(())
}
