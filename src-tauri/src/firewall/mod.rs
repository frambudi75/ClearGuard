use crate::db::{insert_audit_log, DbState, FirewallRuleRecord};
use crate::error::{silent_cmd, AppError, AppResult};
use chrono::Utc;
use rusqlite::params;
use serde::Deserialize;
use tauri::State;

#[derive(Debug, Deserialize)]
pub struct NewFirewallRule {
    pub rule_name: String,
    pub direction: String,
    pub action: String,
    pub program_path: Option<String>,
    pub remote_ip: Option<String>,
    pub remote_port: Option<String>,
    pub protocol: Option<String>,
}

const PROTECTED_EXECUTABLES: &[&str] = &[
    "svchost.exe",
    "lsass.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "smss.exe",
];

fn validate_not_critical(program_path: &Option<String>) -> AppResult<()> {
    if let Some(path) = program_path {
        let lower = path.to_ascii_lowercase();
        for critical in PROTECTED_EXECUTABLES {
            if lower.ends_with(critical) {
                return Err(AppError::Protected(format!(
                    "Cannot block critical Windows process: {}",
                    critical
                )));
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn apply_windows_firewall_rule(rule: &NewFirewallRule) -> AppResult<()> {
    let dir = if rule.direction == "inbound" { "in" } else { "out" };
    let action = if rule.action == "allow" { "allow" } else { "block" };
    let mut args = vec![
        "advfirewall".to_string(),
        "firewall".to_string(),
        "add".to_string(),
        "rule".to_string(),
        format!("name=ClearGuard_{}", rule.rule_name),
        format!("dir={}", dir),
        format!("action={}", action),
    ];

    if let Some(prog) = &rule.program_path {
        if !prog.trim().is_empty() {
            args.push(format!("program={}", prog.trim()));
        }
    }
    if let Some(ip) = &rule.remote_ip {
        if !ip.trim().is_empty() {
            args.push(format!("remoteip={}", ip.trim()));
        }
    }
    if let Some(port) = &rule.remote_port {
        if !port.trim().is_empty() {
            let proto = rule.protocol.as_deref().unwrap_or("TCP");
            args.push(format!("protocol={}", proto));
            args.push(format!("remoteport={}", port.trim()));
        }
    }

    let output = silent_cmd("netsh").args(&args).output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err(AppError::Operation(format!(
            "Windows Firewall rule failed (requires Administrator): {} {}",
            stdout.trim(),
            stderr.trim()
        )));
    }
    Ok(())
}

#[cfg(not(target_os = "windows"))]
fn apply_windows_firewall_rule(_rule: &NewFirewallRule) -> AppResult<()> {
    Ok(())
}

#[cfg(target_os = "windows")]
fn remove_windows_firewall_rule(rule_name: &str) -> AppResult<()> {
    let output = silent_cmd("netsh")
        .args([
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            &format!("name=ClearGuard_{}", rule_name),
        ])
        .output()?;

    if !output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err(AppError::Operation(format!(
            "Failed to delete Windows Firewall rule: {}",
            stdout.trim()
        )));
    }
    Ok(())
}

#[cfg(not(target_os = "windows"))]
fn remove_windows_firewall_rule(_rule_name: &str) -> AppResult<()> {
    Ok(())
}

#[tauri::command]
pub fn list_firewall_rules(db: State<'_, DbState>) -> AppResult<Vec<FirewallRuleRecord>> {
    let conn = db
        .conn
        .lock()
        .map_err(|_| AppError::Operation("Database lock poisoned".into()))?;

    let mut stmt = conn.prepare(
        "SELECT id, rule_name, direction, action, program_path, remote_ip, remote_port, protocol, enabled, created_at
         FROM firewall_rules ORDER BY id DESC",
    )?;

    let rules = stmt
        .query_map([], |row| {
            Ok(FirewallRuleRecord {
                id: row.get(0)?,
                rule_name: row.get(1)?,
                direction: row.get(2)?,
                action: row.get(3)?,
                program_path: row.get(4)?,
                remote_ip: row.get(5)?,
                remote_port: row.get(6)?,
                protocol: row.get(7)?,
                enabled: row.get::<_, i64>(8)? == 1,
                created_at: row.get(9)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    Ok(rules)
}

#[tauri::command]
pub async fn add_firewall_rule(
    db: State<'_, DbState>,
    rule: NewFirewallRule,
) -> AppResult<FirewallRuleRecord> {
    if rule.rule_name.trim().is_empty() {
        return Err(AppError::Validation("Rule name cannot be empty".into()));
    }
    if !matches!(rule.direction.as_str(), "outbound" | "inbound") {
        return Err(AppError::Validation("Direction must be outbound or inbound".into()));
    }
    if !matches!(rule.action.as_str(), "block" | "allow") {
        return Err(AppError::Validation("Action must be block or allow".into()));
    }

    validate_not_critical(&rule.program_path)?;

    let rule_name = rule.rule_name.trim().to_string();
    let direction = rule.direction.clone();
    let action = rule.action.clone();
    let program_path = rule.program_path.clone();
    let remote_ip = rule.remote_ip.clone();
    let remote_port = rule.remote_port.clone();
    let protocol = rule.protocol.clone().unwrap_or_else(|| "ANY".to_string());

    tauri::async_runtime::spawn_blocking(move || apply_windows_firewall_rule(&rule))
        .await
        .map_err(|e| AppError::Operation(format!("Firewall task failed: {}", e)))??;

    let created_at = Utc::now().to_rfc3339();
    let conn = db
        .conn
        .lock()
        .map_err(|_| AppError::Operation("Database lock poisoned".into()))?;

    conn.execute(
        "INSERT INTO firewall_rules (rule_name, direction, action, program_path, remote_ip, remote_port, protocol, enabled, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, ?8)",
        params![
            rule_name,
            direction,
            action,
            program_path,
            remote_ip,
            remote_port,
            protocol,
            created_at
        ],
    )?;

    let _ = insert_audit_log(
        &conn,
        "add_firewall_rule",
        Some(&rule_name),
        &format!("{} {} rule added", direction, action),
    );

    Ok(FirewallRuleRecord {
        id: conn.last_insert_rowid(),
        rule_name,
        direction,
        action,
        program_path,
        remote_ip,
        remote_port,
        protocol,
        enabled: true,
        created_at,
    })
}

#[tauri::command]
pub fn toggle_firewall_rule(
    db: State<'_, DbState>,
    id: i64,
    enabled: bool,
) -> AppResult<()> {
    let conn = db
        .conn
        .lock()
        .map_err(|_| AppError::Operation("Database lock poisoned".into()))?;

    let rule_name: String = conn.query_row(
        "SELECT rule_name FROM firewall_rules WHERE id = ?1",
        params![id],
        |row| row.get(0),
    )?;

    #[cfg(target_os = "windows")]
    {
        let enable_arg = if enabled { "yes" } else { "no" };
        let output = silent_cmd("netsh")
            .args([
                "advfirewall",
                "firewall",
                "set",
                "rule",
                &format!("name=ClearGuard_{}", rule_name),
                "new",
                &format!("enable={}", enable_arg),
            ])
            .output()?;
        if !output.status.success() {
            return Err(AppError::Operation(
                "Failed to toggle Windows Firewall rule (requires Administrator)".into(),
            ));
        }
    }

    conn.execute(
        "UPDATE firewall_rules SET enabled = ?1 WHERE id = ?2",
        params![if enabled { 1 } else { 0 }, id],
    )?;
    Ok(())
}

#[tauri::command]
pub fn delete_firewall_rule(db: State<'_, DbState>, id: i64) -> AppResult<()> {
    let conn = db
        .conn
        .lock()
        .map_err(|_| AppError::Operation("Database lock poisoned".into()))?;

    let rule_name: String = conn.query_row(
        "SELECT rule_name FROM firewall_rules WHERE id = ?1",
        params![id],
        |row| row.get(0),
    )?;

    let _ = remove_windows_firewall_rule(&rule_name);
    conn.execute("DELETE FROM firewall_rules WHERE id = ?1", params![id])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_critical_windows_executables_from_firewall_rules() {
        assert!(validate_not_critical(&Some("C:\\Windows\\System32\\svchost.exe".into())).is_err());
        assert!(validate_not_critical(&Some("C:\\Windows\\System32\\lsass.exe".into())).is_err());
        assert!(validate_not_critical(&Some("C:\\Users\\Test\\Downloads\\unknown.exe".into())).is_ok());
    }
}
