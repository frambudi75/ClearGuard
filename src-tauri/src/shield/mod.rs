use crate::db::DbState;
use crate::error::{AppError, AppResult};
use chrono::Utc;
use rusqlite::params;
use serde::Serialize;
use std::fs;
use std::process::Command;
use tauri::{AppHandle, State};

#[derive(Debug, Serialize, Clone)]
pub struct HostsEntry {
    pub ip: String,
    pub domain: String,
    pub suspicious: bool,
}

#[derive(Debug, Serialize, Clone)]
pub struct WhitelistItem {
    pub id: i64,
    pub value: String,
    pub note: Option<String>,
    pub added_at: String,
}

#[derive(Debug, Serialize, Clone)]
pub struct WhitelistBundle {
    pub processes: Vec<WhitelistItem>,
    pub cleaner_folders: Vec<WhitelistItem>,
}

#[derive(Debug, Serialize, Clone)]
pub struct BrowserExtensionInfo {
    pub browser: String,
    pub id: String,
    pub name: String,
    pub version: String,
    pub permissions: Vec<String>,
    pub risky: bool,
    pub risk_reason: Option<String>,
}

#[tauri::command]
pub async fn inspect_hosts_file() -> AppResult<Vec<HostsEntry>> {
    tauri::async_runtime::spawn_blocking(|| {
        #[cfg(target_os = "windows")]
        let hosts_path = r"C:\Windows\System32\drivers\etc\hosts";
        #[cfg(not(target_os = "windows"))]
        let hosts_path = "/etc/hosts";

        let content = fs::read_to_string(hosts_path).unwrap_or_default();
        let mut entries = Vec::new();

        for raw_line in content.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let mut parts = line.split_whitespace();
            let Some(ip) = parts.next() else { continue };
            for domain in parts {
                let is_local = ip == "127.0.0.1" || ip == "::1" || ip == "0.0.0.0";
                let is_localhost_name =
                    domain.eq_ignore_ascii_case("localhost") || domain.ends_with(".local");
                let suspicious = !is_local && !is_localhost_name;
                entries.push(HostsEntry {
                    ip: ip.to_string(),
                    domain: domain.to_string(),
                    suspicious,
                });
            }
        }
        Ok(entries)
    })
    .await
    .map_err(|e| AppError::Operation(format!("Hosts inspection failed: {}", e)))?
}

#[tauri::command]
pub async fn set_safe_dns(provider: String) -> AppResult<String> {
    tauri::async_runtime::spawn_blocking(move || {
        #[cfg(target_os = "windows")]
        {
            let script = match provider.as_str() {
                "cloudflare_malware" => {
                    "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | ForEach-Object { Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ServerAddresses ('1.1.1.2','1.0.0.2') }"
                }
                "quad9" => {
                    "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | ForEach-Object { Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ServerAddresses ('9.9.9.9','149.112.112.112') }"
                }
                "dhcp" => {
                    "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | ForEach-Object { Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ResetServerAddresses }"
                }
                _ => return Err(AppError::Validation("Unknown DNS provider".into())),
            };

            let output = Command::new("powershell")
                .args(["-NoProfile", "-Command", script])
                .output()?;

            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                return Err(AppError::Operation(format!(
                    "Failed to update DNS (requires Administrator): {}",
                    stderr.trim()
                )));
            }

            let msg = match provider.as_str() {
                "cloudflare_malware" => "Active DNS set to Cloudflare Malware Blocking (1.1.1.2)",
                "quad9" => "Active DNS set to Quad9 Security (9.9.9.9)",
                _ => "Active DNS reset to Automatic (DHCP)",
            };
            return Ok(msg.to_string());
        }

        #[cfg(not(target_os = "windows"))]
        {
            let _ = provider;
            Ok("DNS configuration is only supported on Windows".to_string())
        }
    })
    .await
    .map_err(|e| AppError::Operation(format!("DNS task failed: {}", e)))?
}

#[tauri::command]
pub fn get_whitelists(db: State<'_, DbState>) -> AppResult<WhitelistBundle> {
    let conn = db
        .conn
        .lock()
        .map_err(|_| AppError::Operation("Database lock poisoned".into()))?;

    let mut proc_stmt = conn.prepare(
        "SELECT id, executable_path, note, added_at FROM process_whitelist ORDER BY id DESC",
    )?;
    let processes = proc_stmt
        .query_map([], |row| {
            Ok(WhitelistItem {
                id: row.get(0)?,
                value: row.get(1)?,
                note: row.get(2)?,
                added_at: row.get(3)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let mut clean_stmt =
        conn.prepare("SELECT id, folder_path, added_at FROM cleaner_whitelist ORDER BY id DESC")?;
    let cleaner_folders = clean_stmt
        .query_map([], |row| {
            Ok(WhitelistItem {
                id: row.get(0)?,
                value: row.get(1)?,
                note: None,
                added_at: row.get(2)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    Ok(WhitelistBundle {
        processes,
        cleaner_folders,
    })
}

#[tauri::command]
pub fn add_cleaner_whitelist(db: State<'_, DbState>, folder_path: String) -> AppResult<()> {
    if folder_path.trim().is_empty() {
        return Err(AppError::Validation("Folder path cannot be empty".into()));
    }
    let conn = db
        .conn
        .lock()
        .map_err(|_| AppError::Operation("Database lock poisoned".into()))?;
    let now = Utc::now().to_rfc3339();
    conn.execute(
        "INSERT OR IGNORE INTO cleaner_whitelist (folder_path, added_at) VALUES (?1, ?2)",
        params![folder_path.trim(), now],
    )?;
    Ok(())
}

#[tauri::command]
pub fn remove_whitelist_item(db: State<'_, DbState>, kind: String, id: i64) -> AppResult<()> {
    let conn = db
        .conn
        .lock()
        .map_err(|_| AppError::Operation("Database lock poisoned".into()))?;
    match kind.as_str() {
        "process" => {
            conn.execute("DELETE FROM process_whitelist WHERE id = ?1", params![id])?;
        }
        "cleaner" => {
            conn.execute("DELETE FROM cleaner_whitelist WHERE id = ?1", params![id])?;
        }
        _ => return Err(AppError::Validation("Invalid whitelist kind".into())),
    }
    Ok(())
}

#[tauri::command]
pub fn restart_as_admin(app: AppHandle) -> AppResult<()> {
    #[cfg(target_os = "windows")]
    {
        let exe = std::env::current_exe()?;
        let exe_escaped = exe.to_string_lossy().replace('\'', "''");
        let status = Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                &format!("Start-Process -FilePath '{exe_escaped}' -Verb RunAs"),
            ])
            .status()?;

        if !status.success() {
            return Err(AppError::Operation(
                "UAC elevation cancelled or failed".into(),
            ));
        }
        app.exit(0);
        return Ok(());
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = app;
        Err(AppError::Operation(
            "Elevation is only supported on Windows".into(),
        ))
    }
}

fn resolve_ext_name(ver_dir: &std::path::Path, raw_name: &str, fallback_id: &str) -> String {
    if !raw_name.starts_with("__MSG_") {
        return if raw_name.is_empty() {
            fallback_id.to_string()
        } else {
            raw_name.to_string()
        };
    }

    let key = raw_name
        .trim_start_matches("__MSG_")
        .trim_end_matches("__");

    for locale in ["en", "en_US", "id"] {
        let msg_path = ver_dir.join("_locales").join(locale).join("messages.json");
        if let Ok(content) = fs::read_to_string(&msg_path) {
            if let Ok(json) = serde_json::from_str::<serde_json::Value>(&content) {
                if let Some(msg) = json
                    .get(key)
                    .and_then(|v| v.get("message"))
                    .and_then(|m| m.as_str())
                {
                    if !msg.is_empty() {
                        return msg.to_string();
                    }
                }
            }
        }
    }

    fallback_id.to_string()
}

#[tauri::command]
pub async fn scan_browser_extensions() -> AppResult<Vec<BrowserExtensionInfo>> {
    tauri::async_runtime::spawn_blocking(|| {
        let mut results = Vec::new();
        let Some(local_app) = std::env::var_os("LOCALAPPDATA").map(std::path::PathBuf::from) else {
            return Ok(results);
        };

        let browser_roots = [
            (
                "Chrome",
                local_app
                    .join("Google")
                    .join("Chrome")
                    .join("User Data")
                    .join("Default")
                    .join("Extensions"),
            ),
            (
                "Edge",
                local_app
                    .join("Microsoft")
                    .join("Edge")
                    .join("User Data")
                    .join("Default")
                    .join("Extensions"),
            ),
        ];

        let risky_perms = [
            "cookies",
            "webRequest",
            "webRequestBlocking",
            "<all_urls>",
            "clipboardRead",
            "nativeMessaging",
            "debugger",
            "proxy",
        ];

        for (browser, ext_root) in browser_roots {
            let Ok(ext_dirs) = fs::read_dir(&ext_root) else {
                continue;
            };
            for ext_entry in ext_dirs.filter_map(|e| e.ok()) {
                let ext_path = ext_entry.path();
                if !ext_path.is_dir() {
                    continue;
                }
                let ext_id = ext_entry.file_name().to_string_lossy().to_string();

                let Ok(ver_dirs) = fs::read_dir(&ext_path) else {
                    continue;
                };
                let Some(ver_dir) = ver_dirs
                    .filter_map(|v| v.ok())
                    .map(|v| v.path())
                    .find(|p| p.is_dir() && p.join("manifest.json").exists())
                else {
                    continue;
                };

                let Ok(manifest_raw) = fs::read_to_string(ver_dir.join("manifest.json")) else {
                    continue;
                };
                let Ok(manifest) = serde_json::from_str::<serde_json::Value>(&manifest_raw) else {
                    continue;
                };

                let raw_name = manifest["name"].as_str().unwrap_or("");
                let name = resolve_ext_name(&ver_dir, raw_name, &ext_id);
                let version = manifest["version"].as_str().unwrap_or("0.0").to_string();

                let mut perms = Vec::new();
                for field in ["permissions", "host_permissions"] {
                    if let Some(arr) = manifest[field].as_array() {
                        for p in arr {
                            if let Some(s) = p.as_str() {
                                perms.push(s.to_string());
                            }
                        }
                    }
                }

                let matched_risks: Vec<String> = perms
                    .iter()
                    .filter(|p| risky_perms.iter().any(|rp| p.contains(rp)))
                    .cloned()
                    .collect();

                let risky = !matched_risks.is_empty();
                let risk_reason = if risky {
                    Some(format!("Sensitive permissions: {}", matched_risks.join(", ")))
                } else {
                    None
                };

                results.push(BrowserExtensionInfo {
                    browser: browser.to_string(),
                    id: ext_id,
                    name,
                    version,
                    permissions: perms,
                    risky,
                    risk_reason,
                });
            }
        }

        results.sort_by(|a, b| b.risky.cmp(&a.risky).then_with(|| a.name.cmp(&b.name)));
        Ok(results)
    })
    .await
    .map_err(|e| AppError::Operation(format!("Browser extension scan failed: {}", e)))?
}
