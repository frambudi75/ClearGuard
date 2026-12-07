use crate::db::{get_setting_bool, insert_audit_log, insert_incident, set_setting, DbState, SecurityIncident};
use crate::error::{silent_cmd, AppError, AppResult};
use chrono::Utc;
use rusqlite::params;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use sysinfo::{Disks, Pid, System};
use tauri::{AppHandle, Emitter, Manager, State};

pub struct MonitorState {
    pub sys: Mutex<System>,
    pub sig_cache: Mutex<HashMap<String, String>>,
}

impl Default for MonitorState {
    fn default() -> Self {
        let mut sys = System::new_all();
        sys.refresh_all();
        Self {
            sys: Mutex::new(sys),
            sig_cache: Mutex::new(HashMap::new()),
        }
    }
}

#[derive(Debug, Serialize, Clone)]
pub struct SystemOverview {
    pub status: String,
    pub cpu_percent: f32,
    pub memory_used_bytes: u64,
    pub memory_total_bytes: u64,
    pub disk_free_bytes: u64,
    pub disk_total_bytes: u64,
    pub active_firewall_rules: i64,
    pub unacknowledged_incidents: i64,
    pub quarantine_count: i64,
}

#[derive(Debug, Serialize, Clone)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub exe_path: String,
    pub cmd_line: String,
    pub cpu_percent: f32,
    pub memory_bytes: u64,
    pub signature_status: String,
    pub suspicious: bool,
    pub reason: Option<String>,
}

#[derive(Debug, Serialize, Clone)]
pub struct NetworkConnection {
    pub protocol: String,
    pub local_addr: String,
    pub remote_addr: String,
    pub state: String,
    pub pid: u32,
    pub process_name: String,
}

#[derive(Debug, Serialize, Clone)]
pub struct StartupItem {
    pub id: String,
    pub name: String,
    pub command: String,
    pub location: String,
    pub enabled: bool,
}

const CRITICAL_PROCESSES: &[&str] = &[
    "system",
    "idle",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "winlogon.exe",
    "dwm.exe",
    "explorer.exe",
];

#[cfg(target_os = "windows")]
fn check_digital_signature(exe_path: &str) -> String {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{HANDLE, HWND};
    use windows::Win32::Security::WinTrust::{
        WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
        WINTRUST_DATA_PROVIDER_FLAGS, WINTRUST_DATA_UICONTEXT, WINTRUST_FILE_INFO, WTD_CHOICE_FILE,
        WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };

    if exe_path.is_empty() {
        return "unknown".to_string();
    }

    let wide: Vec<u16> = std::ffi::OsStr::new(exe_path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(wide.as_ptr()),
        hFile: HANDLE::default(),
        pgKnownSubject: std::ptr::null_mut(),
    };

    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let mut data = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        pPolicyCallbackData: std::ptr::null_mut(),
        pSIPClientData: std::ptr::null_mut(),
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 {
            pFile: &mut file_info,
        },
        dwStateAction: WTD_STATEACTION_VERIFY,
        hWVTStateData: HANDLE::default(),
        pwszURLReference: PWSTR::null(),
        dwProvFlags: WINTRUST_DATA_PROVIDER_FLAGS(0),
        dwUIContext: WINTRUST_DATA_UICONTEXT(0),
        pSignatureSettings: std::ptr::null_mut(),
    };

    let status = unsafe { WinVerifyTrust(HWND::default(), &mut action, &mut data as *mut _ as _) };
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe {
        let _ = WinVerifyTrust(HWND::default(), &mut action, &mut data as *mut _ as _);
    }

    if status == 0 {
        "signed".to_string()
    } else {
        "unsigned".to_string()
    }
}

#[cfg(not(target_os = "windows"))]
fn check_digital_signature(_exe_path: &str) -> String {
    "unknown".to_string()
}

fn detect_suspicious_cmdline(name: &str, cmd_line: &str) -> Option<String> {
    let lower_name = name.to_ascii_lowercase();
    let lower_cmd = cmd_line.to_ascii_lowercase();

    let is_shell = matches!(
        lower_name.as_str(),
        "cmd.exe" | "powershell.exe" | "pwsh.exe" | "mshta.exe" | "wscript.exe" | "cscript.exe" | "certutil.exe"
    );

    if !is_shell {
        return None;
    }

    let patterns = [
        ("invoke-expression", "PowerShell Invoke-Expression (IEX) detected"),
        ("iex ", "PowerShell IEX cradle detected"),
        ("-encodedcommand", "Encoded PowerShell command detected"),
        (" -enc ", "Encoded PowerShell command (-enc) detected"),
        ("frombase64string", "Base64 payload decoding in shell"),
        ("certutil -urlcache", "Certutil remote download detected"),
        ("mshta http", "Remote HTA execution via mshta"),
        ("irm http", "PowerShell Invoke-RestMethod remote script"),
        ("curl http", "Shell downloading from remote URL"),
    ];

    for (pat, reason) in patterns {
        if lower_cmd.contains(pat) {
            return Some(reason.to_string());
        }
    }
    None
}

fn load_process_whitelist(db: &DbState) -> HashSet<String> {
    let Ok(conn) = db.conn.lock() else {
        return HashSet::new();
    };
    let Ok(mut stmt) = conn.prepare("SELECT executable_path FROM process_whitelist") else {
        return HashSet::new();
    };
    stmt.query_map([], |row| row.get::<_, String>(0))
        .map(|rows| {
            rows.filter_map(|r| r.ok())
                .map(|s| s.to_ascii_lowercase())
                .collect()
        })
        .unwrap_or_default()
}

#[tauri::command]
pub fn get_system_overview(
    db: State<'_, DbState>,
    monitor: State<'_, MonitorState>,
) -> AppResult<SystemOverview> {
    let mut sys = monitor
        .sys
        .lock()
        .map_err(|_| AppError::Operation("Monitor lock poisoned".into()))?;
    sys.refresh_cpu_usage();
    sys.refresh_memory();

    let disks = Disks::new_with_refreshed_list();
    let (disk_free_bytes, disk_total_bytes) = disks
        .iter()
        .find(|d| d.mount_point().to_string_lossy().starts_with("C:"))
        .or_else(|| disks.iter().next())
        .map(|d| (d.available_space(), d.total_space()))
        .unwrap_or((0, 0));

    let conn = db
        .conn
        .lock()
        .map_err(|_| AppError::Operation("Database lock poisoned".into()))?;

    let active_firewall_rules: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM firewall_rules WHERE enabled = 1",
            [],
            |r| r.get(0),
        )
        .unwrap_or(0);

    let unacknowledged_incidents: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM security_incidents WHERE acknowledged = 0",
            [],
            |r| r.get(0),
        )
        .unwrap_or(0);

    let quarantine_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM quarantine_items WHERE restored_at IS NULL",
            [],
            |r| r.get(0),
        )
        .unwrap_or(0);

    let status = if unacknowledged_incidents > 0 {
        "Attention Needed".to_string()
    } else {
        "Protected".to_string()
    };

    Ok(SystemOverview {
        status,
        cpu_percent: sys.global_cpu_usage(),
        memory_used_bytes: sys.used_memory(),
        memory_total_bytes: sys.total_memory(),
        disk_free_bytes,
        disk_total_bytes,
        active_firewall_rules,
        unacknowledged_incidents,
        quarantine_count,
    })
}

#[tauri::command]
pub fn get_privilege_status() -> AppResult<serde_json::Value> {
    #[cfg(target_os = "windows")]
    let is_admin = silent_cmd("net")
        .arg("session")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);

    #[cfg(not(target_os = "windows"))]
    let is_admin = false;

    Ok(serde_json::json!({ "is_admin": is_admin }))
}

#[tauri::command]
pub async fn list_processes(
    db: State<'_, DbState>,
    monitor: State<'_, MonitorState>,
    only_suspicious: Option<bool>,
) -> AppResult<Vec<ProcessInfo>> {
    let whitelist = load_process_whitelist(&db);
    let only_susp = only_suspicious.unwrap_or(false);

    // Snapshot process list quickly under lock, then run WinVerifyTrust off the UI thread
    let raw_procs: Vec<(u32, String, String, String, f32, u64)> = {
        let mut sys = monitor
            .sys
            .lock()
            .map_err(|_| AppError::Operation("Monitor lock poisoned".into()))?;
        sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
        sys.processes()
            .iter()
            .map(|(pid, proc_)| {
                let name = proc_.name().to_string_lossy().to_string();
                let exe_path = proc_
                    .exe()
                    .map(|p| p.to_string_lossy().to_string())
                    .unwrap_or_default();
                let cmd_line = proc_
                    .cmd()
                    .iter()
                    .map(|s| s.to_string_lossy().to_string())
                    .collect::<Vec<_>>()
                    .join(" ");
                (
                    pid.as_u32(),
                    name,
                    exe_path,
                    cmd_line,
                    proc_.cpu_usage(),
                    proc_.memory(),
                )
            })
            .collect()
    };

    let existing_cache: HashMap<String, String> = monitor
        .sig_cache
        .lock()
        .map(|c| c.clone())
        .unwrap_or_default();

    let (items, new_sigs) = tauri::async_runtime::spawn_blocking(move || {
        let mut local_new_sigs: HashMap<String, String> = HashMap::new();
        let mut items = Vec::with_capacity(raw_procs.len());

        for (pid, name, exe_path, cmd_line, cpu_percent, memory_bytes) in raw_procs {
            let lower_exe = exe_path.to_ascii_lowercase();
            let whitelisted = !lower_exe.is_empty() && whitelist.contains(&lower_exe);

            let signature_status = if exe_path.is_empty() {
                "unknown".to_string()
            } else if lower_exe.starts_with("c:\\windows\\") {
                "signed".to_string()
            } else if let Some(cached) = existing_cache.get(&lower_exe) {
                cached.clone()
            } else if let Some(cached) = local_new_sigs.get(&lower_exe) {
                cached.clone()
            } else {
                let sig = check_digital_signature(&exe_path);
                local_new_sigs.insert(lower_exe.clone(), sig.clone());
                sig
            };

            let mut suspicious = false;
            let mut reason = None;

            if !whitelisted {
                if let Some(cmd_reason) = detect_suspicious_cmdline(&name, &cmd_line) {
                    suspicious = true;
                    reason = Some(cmd_reason);
                } else if signature_status == "unsigned"
                    && (lower_exe.contains("\\temp\\")
                        || lower_exe.contains("\\appdata\\local\\temp"))
                {
                    suspicious = true;
                    reason = Some("Unsigned executable running from Temp directory".to_string());
                } else if signature_status == "unsigned" && lower_exe.contains("\\downloads\\") {
                    suspicious = true;
                    reason = Some("Unsigned executable running directly from Downloads".to_string());
                }
            }

            if only_susp && !suspicious {
                continue;
            }

            items.push(ProcessInfo {
                pid,
                name,
                exe_path,
                cmd_line,
                cpu_percent,
                memory_bytes,
                signature_status,
                suspicious,
                reason,
            });
        }

        items.sort_by(|a, b| {
            b.suspicious
                .cmp(&a.suspicious)
                .then_with(|| b.memory_bytes.cmp(&a.memory_bytes))
        });

        (items, local_new_sigs)
    })
    .await
    .map_err(|e| AppError::Operation(format!("Process scan task failed: {}", e)))?;

    if !new_sigs.is_empty() {
        if let Ok(mut cache) = monitor.sig_cache.lock() {
            if cache.len() > 2000 {
                cache.clear();
            }
            cache.extend(new_sigs);
        }
    }

    Ok(items)
}

#[tauri::command]
pub async fn list_network_connections(
    monitor: State<'_, MonitorState>,
    pid: Option<u32>,
) -> AppResult<Vec<NetworkConnection>> {
    let proc_names: HashMap<u32, String> = {
        let sys = monitor
            .sys
            .lock()
            .map_err(|_| AppError::Operation("Monitor lock poisoned".into()))?;
        sys.processes()
            .iter()
            .map(|(p, proc_)| (p.as_u32(), proc_.name().to_string_lossy().to_string()))
            .collect()
    };

    tauri::async_runtime::spawn_blocking(move || {
        #[cfg(target_os = "windows")]
        {
            let output = silent_cmd("netstat").args(["-ano", "-p", "TCP"]).output()?;
            let text = String::from_utf8_lossy(&output.stdout);
            let mut connections = Vec::new();

            for line in text.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 5 && parts[0] == "TCP" {
                    if let Ok(line_pid) = parts[4].parse::<u32>() {
                        if let Some(filter_pid) = pid {
                            if line_pid != filter_pid {
                                continue;
                            }
                        }
                        let process_name = proc_names
                            .get(&line_pid)
                            .cloned()
                            .unwrap_or_else(|| "Unknown".to_string());
                        connections.push(NetworkConnection {
                            protocol: "TCP".to_string(),
                            local_addr: parts[1].to_string(),
                            remote_addr: parts[2].to_string(),
                            state: parts[3].to_string(),
                            pid: line_pid,
                            process_name,
                        });
                    }
                }
            }
            Ok(connections)
        }

        #[cfg(not(target_os = "windows"))]
        {
            let _ = (proc_names, pid);
            Ok(Vec::new())
        }
    })
    .await
    .map_err(|e| AppError::Operation(format!("Network scan task failed: {}", e)))?
}

#[tauri::command]
pub fn kill_process(db: State<'_, DbState>, monitor: State<'_, MonitorState>, pid: u32) -> AppResult<()> {
    let mut sys = monitor
        .sys
        .lock()
        .map_err(|_| AppError::Operation("Monitor lock poisoned".into()))?;
    sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);

    let target_pid = Pid::from_u32(pid);
    let proc_ = sys
        .process(target_pid)
        .ok_or_else(|| AppError::Validation(format!("Process PID {} not found", pid)))?;

    let proc_name = proc_.name().to_string_lossy().to_string();
    let lower_name = proc_name.to_ascii_lowercase();
    if CRITICAL_PROCESSES.contains(&lower_name.as_str()) {
        return Err(AppError::Protected(format!(
            "Cannot terminate critical Windows process: {}",
            lower_name
        )));
    }

    if proc_.kill() {
        if let Ok(conn) = db.conn.lock() {
            let _ = insert_audit_log(
                &conn,
                "kill_process",
                Some(&proc_name),
                &format!("Terminated PID {}", pid),
            );
        }
        Ok(())
    } else {
        Err(AppError::Operation(
            "Failed to terminate process (may require Administrator)".into(),
        ))
    }
}

#[tauri::command]
pub fn whitelist_process(
    db: State<'_, DbState>,
    executable_path: String,
    note: Option<String>,
) -> AppResult<()> {
    if executable_path.trim().is_empty() {
        return Err(AppError::Validation("Executable path cannot be empty".into()));
    }
    let conn = db
        .conn
        .lock()
        .map_err(|_| AppError::Operation("Database lock poisoned".into()))?;
    let now = Utc::now().to_rfc3339();
    conn.execute(
        "INSERT OR IGNORE INTO process_whitelist (executable_path, note, added_at) VALUES (?1, ?2, ?3)",
        params![executable_path.trim(), note, now],
    )?;
    Ok(())
}

#[tauri::command]
pub async fn list_startup_items() -> AppResult<Vec<StartupItem>> {
    tauri::async_runtime::spawn_blocking(|| {
        #[cfg(target_os = "windows")]
        {
            let script = r#"
$approvedRun = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run'
$approvedFolder = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder'
Get-CimInstance Win32_StartupCommand | ForEach-Object {
  $name = $_.Name
  $cmd = $_.Command
  $loc = $_.Location
  $enabled = -not ($cmd.TrimStart().StartsWith(';'))
  $regPath = if ($loc -like '*Startup*') { $approvedFolder } else { $approvedRun }
  if (Test-Path $regPath) {
    $val = (Get-ItemProperty -Path $regPath -Name $name -ErrorAction SilentlyContinue).$name
    if ($val -and $val.Length -gt 0 -and $val[0] -eq 3) { $enabled = $false }
    elseif ($val -and $val.Length -gt 0 -and $val[0] -eq 2) { $enabled = $true }
  }
  [PSCustomObject]@{ Name = $name; Command = $cmd; Location = $loc; Enabled = $enabled }
} | ConvertTo-Json -Compress
"#;
            let ps = silent_cmd("powershell")
                .args(["-NoProfile", "-Command", script])
                .output()?;

            let raw = String::from_utf8_lossy(&ps.stdout).trim().to_string();
            if raw.is_empty() {
                return Ok(Vec::new());
            }

            let parsed: serde_json::Value = serde_json::from_str(&raw)
                .map_err(|e| AppError::Operation(format!("Failed to parse startup items: {}", e)))?;

            let arr = match parsed {
                serde_json::Value::Array(a) => a,
                obj @ serde_json::Value::Object(_) => vec![obj],
                _ => Vec::new(),
            };

            let items = arr
                .into_iter()
                .enumerate()
                .map(|(idx, v)| {
                    let name = v["Name"].as_str().unwrap_or("Unknown").to_string();
                    let command = v["Command"].as_str().unwrap_or("").to_string();
                    let location = v["Location"].as_str().unwrap_or("Registry").to_string();
                    let enabled = v["Enabled"].as_bool().unwrap_or(true);
                    StartupItem {
                        id: format!("startup_{}", idx),
                        name,
                        command,
                        location,
                        enabled,
                    }
                })
                .collect();

            Ok(items)
        }

        #[cfg(not(target_os = "windows"))]
        Ok(Vec::new())
    })
    .await
    .map_err(|e| AppError::Operation(format!("Startup query task failed: {}", e)))?
}

#[tauri::command]
pub async fn toggle_startup_item(name: String, location: String, enabled: bool) -> AppResult<()> {
    if name.trim().is_empty() {
        return Err(AppError::Validation("Startup item name cannot be empty".into()));
    }

    tauri::async_runtime::spawn_blocking(move || {
        #[cfg(target_os = "windows")]
        {
            let is_folder = location.to_ascii_lowercase().contains("startup");
            let is_hklm = location.to_ascii_uppercase().contains("HKLM");

            let reg_path = if is_hklm {
                if is_folder {
                    r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder"
                } else {
                    r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"
                }
            } else if is_folder {
                r"HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder"
            } else {
                r"HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"
            };

            let state_byte = if enabled { "0x02" } else { "0x03" };
            let safe_name = name.replace('\'', "''");
            let script = format!(
                "if (-not (Test-Path '{reg_path}')) {{ New-Item -Path '{reg_path}' -Force | Out-Null }}; \
                 [byte[]]$bytes = @({state_byte},0,0,0,0,0,0,0,0,0,0,0); \
                 Set-ItemProperty -Path '{reg_path}' -Name '{safe_name}' -Value $bytes -Type Binary -Force"
            );

            let output = silent_cmd("powershell")
                .args(["-NoProfile", "-Command", &script])
                .output()?;

            if !output.status.success() {
                // If HKLM failed due to Standard User permissions, retry via on-demand UAC elevation
                if is_hklm {
                    let encoded_script = script.replace('"', "\\\"");
                    let uac_status = silent_cmd("powershell")
                        .args([
                            "-NoProfile",
                            "-Command",
                            &format!(
                                "Start-Process powershell -ArgumentList '-NoProfile -WindowStyle Hidden -Command \"{encoded_script}\"' -Verb RunAs -Wait"
                            ),
                        ])
                        .status()?;
                    if uac_status.success() {
                        return Ok(());
                    }
                }
                let stderr = String::from_utf8_lossy(&output.stderr);
                return Err(AppError::Operation(format!(
                    "Failed to update startup item: {}",
                    stderr.trim()
                )));
            }
            Ok(())
        }

        #[cfg(not(target_os = "windows"))]
        {
            let _ = (name, location, enabled);
            Ok(())
        }
    })
    .await
    .map_err(|e| AppError::Operation(format!("Startup toggle task failed: {}", e)))?
}

#[tauri::command]
pub fn list_incidents(
    db: State<'_, DbState>,
    only_unacknowledged: Option<bool>,
) -> AppResult<Vec<SecurityIncident>> {
    let conn = db
        .conn
        .lock()
        .map_err(|_| AppError::Operation("Database lock poisoned".into()))?;

    let sql = if only_unacknowledged.unwrap_or(false) {
        "SELECT id, incident_type, severity, process_name, pid, command_line, target_path, action_taken, details, acknowledged, detected_at
         FROM security_incidents WHERE acknowledged = 0 ORDER BY id DESC LIMIT 100"
    } else {
        "SELECT id, incident_type, severity, process_name, pid, command_line, target_path, action_taken, details, acknowledged, detected_at
         FROM security_incidents ORDER BY id DESC LIMIT 100"
    };

    let mut stmt = conn.prepare(sql)?;
    let rows = stmt
        .query_map([], |row| {
            Ok(SecurityIncident {
                id: row.get(0)?,
                incident_type: row.get(1)?,
                severity: row.get(2)?,
                process_name: row.get(3)?,
                pid: row.get(4)?,
                command_line: row.get(5)?,
                target_path: row.get(6)?,
                action_taken: row.get(7)?,
                details: row.get(8)?,
                acknowledged: row.get::<_, i64>(9)? == 1,
                detected_at: row.get(10)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

#[tauri::command]
pub fn acknowledge_incident(db: State<'_, DbState>, id: i64) -> AppResult<()> {
    let conn = db
        .conn
        .lock()
        .map_err(|_| AppError::Operation("Database lock poisoned".into()))?;
    conn.execute(
        "UPDATE security_incidents SET acknowledged = 1 WHERE id = ?1",
        params![id],
    )?;
    Ok(())
}

#[tauri::command]
pub fn toggle_realtime_guard(
    db: State<'_, DbState>,
    guard: String,
    enabled: bool,
) -> AppResult<()> {
    let key = match guard.as_str() {
        "download" => "guard_download",
        "cmd_phishing" => "guard_cmd_phishing",
        "browser_shield" => "guard_browser_shield",
        "ransomware" => "guard_ransomware",
        _ => return Err(AppError::Validation("Unknown guard type".into())),
    };
    let conn = db
        .conn
        .lock()
        .map_err(|_| AppError::Operation("Database lock poisoned".into()))?;
    set_setting(&conn, key, if enabled { "true" } else { "false" })
}

#[cfg(target_os = "windows")]
fn apply_autostart_registry(enabled: bool) -> AppResult<()> {
    let exe_path = std::env::current_exe()?;
    let exe_str = exe_path.to_string_lossy().to_string();
    let reg_path = r"HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
    let script = if enabled {
        let escaped = exe_str.replace('\'', "''");
        format!(
            "Set-ItemProperty -Path '{reg_path}' -Name 'ClearGuard' -Value '\"{escaped}\" --minimized' -Force"
        )
    } else {
        format!(
            "Remove-ItemProperty -Path '{reg_path}' -Name 'ClearGuard' -ErrorAction SilentlyContinue"
        )
    };

    let output = silent_cmd("powershell")
        .args(["-NoProfile", "-Command", &script])
        .output()?;

    if !output.status.success() {
        return Err(AppError::Operation(
            "Failed to update Windows startup registry".into(),
        ));
    }
    Ok(())
}

#[cfg(not(target_os = "windows"))]
fn apply_autostart_registry(_enabled: bool) -> AppResult<()> {
    Ok(())
}

pub fn ensure_autostart_on_launch(db: &DbState) {
    let enabled = db
        .conn
        .lock()
        .map(|c| get_setting_bool(&c, "auto_start", true))
        .unwrap_or(true);
    if enabled {
        let _ = apply_autostart_registry(true);
    }
}

#[tauri::command]
pub fn get_autostart(db: State<'_, DbState>) -> AppResult<bool> {
    let conn = db
        .conn
        .lock()
        .map_err(|_| AppError::Operation("Database lock poisoned".into()))?;
    Ok(get_setting_bool(&conn, "auto_start", true))
}

#[tauri::command]
pub fn set_autostart(db: State<'_, DbState>, enabled: bool) -> AppResult<()> {
    apply_autostart_registry(enabled)?;
    let conn = db
        .conn
        .lock()
        .map_err(|_| AppError::Operation("Database lock poisoned".into()))?;
    set_setting(&conn, "auto_start", if enabled { "true" } else { "false" })
}

/// Lightweight background guard checking for CMD/PowerShell phishing & unsigned Temp processes.
pub fn spawn_process_guard(app: AppHandle) {
    std::thread::spawn(move || {
        let mut sys = System::new();
        let mut seen_pids: HashSet<u32> = HashSet::new();

        loop {
            std::thread::sleep(std::time::Duration::from_secs(3));

            let cmd_guard_enabled = app
                .try_state::<DbState>()
                .and_then(|db| db.conn.lock().ok().map(|c| get_setting_bool(&c, "guard_cmd_phishing", true)))
                .unwrap_or(true);

            if !cmd_guard_enabled {
                continue;
            }

            sys.refresh_processes_specifics(
                sysinfo::ProcessesToUpdate::All,
                true,
                sysinfo::ProcessRefreshKind::nothing()
                    .with_cmd(sysinfo::UpdateKind::OnlyIfNotSet)
                    .with_exe(sysinfo::UpdateKind::OnlyIfNotSet),
            );
            let whitelist = app
                .try_state::<DbState>()
                .map(|db| load_process_whitelist(&db))
                .unwrap_or_default();

            for (pid, proc_) in sys.processes() {
                let pid_u32 = pid.as_u32();
                if !seen_pids.insert(pid_u32) {
                    continue;
                }

                let name = proc_.name().to_string_lossy().to_string();
                let exe_path = proc_
                    .exe()
                    .map(|p| p.to_string_lossy().to_string())
                    .unwrap_or_default();
                if whitelist.contains(&exe_path.to_ascii_lowercase()) {
                    continue;
                }

                let cmd_line = proc_
                    .cmd()
                    .iter()
                    .map(|s| s.to_string_lossy().to_string())
                    .collect::<Vec<_>>()
                    .join(" ");

                if let Some(reason) = detect_suspicious_cmdline(&name, &cmd_line) {
                    let auto_kill = app
                        .try_state::<DbState>()
                        .and_then(|db| db.conn.lock().ok().map(|c| get_setting_bool(&c, "cmd_auto_kill", false)))
                        .unwrap_or(false);

                    let action_taken = if auto_kill && proc_.kill() {
                        "killed"
                    } else {
                        "alerted"
                    };
                    if let Some(db_state) = app.try_state::<DbState>() {
                        if let Ok(conn) = db_state.conn.lock() {
                            if let Ok(incident) = insert_incident(
                                &conn,
                                "cmd_phishing",
                                if action_taken == "killed" { "critical" } else { "high" },
                                Some(&name),
                                Some(pid_u32 as i64),
                                Some(&cmd_line),
                                Some(&exe_path),
                                action_taken,
                                &reason,
                            ) {
                                crate::shield::notify_windows_toast(
                                    if action_taken == "killed" {
                                        "ClearGuard: CMD Phishing Blocked"
                                    } else {
                                        "ClearGuard: Suspicious Shell Command"
                                    },
                                    &format!("{} ({}) - {}", name, action_taken, reason),
                                );
                                let _ = app.emit("security:incident_detected", incident);
                            }
                        }
                    }
                }
            }

            if seen_pids.len() > 2000 {
                seen_pids.clear();
            }
        }
    });
}
