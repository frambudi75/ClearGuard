mod cleaner;
mod db;
mod error;
mod firewall;
mod monitor;
mod quarantine;
mod scanner;
mod shield;

use monitor::MonitorState;
use scanner::ScannerState;
use std::sync::atomic::{AtomicBool, Ordering};
use tauri::{
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    Manager, RunEvent, WebviewUrl, WebviewWindowBuilder, WindowEvent,
};

pub static ALLOW_EXIT: AtomicBool = AtomicBool::new(false);

pub fn request_app_exit(app: &tauri::AppHandle) {
    ALLOW_EXIT.store(true, Ordering::SeqCst);
    app.exit(0);
}

fn show_or_recreate_main_window(app: &tauri::AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.show();
        let _ = win.set_focus();
        return;
    }

    let _ = WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
        .title("ClearGuard")
        .inner_size(1160.0, 740.0)
        .min_inner_size(960.0, 620.0)
        .center()
        .build();
}

fn write_startup_error_log(msg: &str) {
    if let Some(local_app) = std::env::var_os("LOCALAPPDATA") {
        let dir = std::path::PathBuf::from(local_app).join("ClearGuard");
        let _ = std::fs::create_dir_all(&dir);
        let _ = std::fs::write(dir.join("startup_error.log"), msg);
    }
    eprintln!("{}", msg);
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let db_state = match db::init_db() {
        Ok(state) => state,
        Err(err) => {
            write_startup_error_log(&format!(
                "ClearGuard failed to initialize local database: {}",
                err
            ));
            std::process::exit(1);
        }
    };

    let app_result = tauri::Builder::default()
        .manage(db_state)
        .manage(ScannerState::default())
        .manage(MonitorState::default())
        .setup(|app| {
            let open_item = MenuItem::with_id(app, "open", "Open ClearGuard", true, None::<&str>)?;
            let update_item =
                MenuItem::with_id(app, "check_update", "Check for Updates", true, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "quit", "Quit ClearGuard", true, None::<&str>)?;
            let tray_menu = Menu::with_items(app, &[&open_item, &update_item, &quit_item])?;

            let mut tray_builder = TrayIconBuilder::with_id("clearguard-tray")
                .menu(&tray_menu)
                .tooltip("ClearGuard — Protected")
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "open" => show_or_recreate_main_window(app),
                    "check_update" => {
                        let app_handle = app.clone();
                        tauri::async_runtime::spawn(async move {
                            if let Ok(res) = shield::check_for_updates().await {
                                shield::notify_windows_toast(
                                    "ClearGuard Update Check",
                                    &res.status_message,
                                );
                                if res.update_available {
                                    show_or_recreate_main_window(&app_handle);
                                }
                            }
                        });
                    }
                    "quit" => request_app_exit(app),
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        show_or_recreate_main_window(tray.app_handle());
                    }
                });

            if let Some(icon) = app.default_window_icon() {
                tray_builder = tray_builder.icon(icon.clone());
            }
            tray_builder.build(app)?;

            // Start lightweight background watchers
            scanner::spawn_download_watcher(app.handle().clone());
            scanner::spawn_ransomware_guard(app.handle().clone());
            monitor::spawn_process_guard(app.handle().clone());
            cleaner::spawn_auto_cleaner(app.handle().clone());
            scanner::spawn_signature_auto_updater(app.handle().clone());

            if let Some(db_state) = app.try_state::<db::DbState>() {
                monitor::ensure_autostart_on_launch(&db_state);
            }

            // If launched at Windows startup with --minimized, destroy WebView to stay in Tray
            if std::env::args().any(|arg| arg == "--minimized") {
                if let Some(win) = app.get_webview_window("main") {
                    let _ = win.destroy();
                }
            }

            Ok(())
        })
        .on_window_event(|window, event| {
            // Destroy WebView window on close so idle tray RAM stays minimal (< 20 MB)
            if let WindowEvent::CloseRequested { api, .. } = event {
                if window.label() == "main" {
                    api.prevent_close();
                    let _ = window.destroy();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            monitor::get_system_overview,
            monitor::get_privilege_status,
            monitor::list_processes,
            monitor::list_network_connections,
            monitor::kill_process,
            monitor::whitelist_process,
            monitor::list_startup_items,
            monitor::toggle_startup_item,
            monitor::list_incidents,
            monitor::acknowledge_incident,
            monitor::toggle_realtime_guard,
            monitor::get_autostart,
            monitor::set_autostart,
            scanner::start_scan,
            scanner::cancel_scan,
            scanner::list_scan_history,
            scanner::get_signature_stats,
            scanner::sync_threat_signatures,
            quarantine::quarantine_file,
            quarantine::list_quarantine,
            quarantine::restore_quarantine,
            quarantine::delete_quarantine,
            firewall::list_firewall_rules,
            firewall::add_firewall_rule,
            firewall::toggle_firewall_rule,
            firewall::delete_firewall_rule,
            cleaner::analyze_junk,
            cleaner::execute_clean,
            cleaner::find_large_files,
            cleaner::delete_large_file,
            cleaner::get_auto_clean,
            cleaner::set_auto_clean,
            shield::inspect_hosts_file,
            shield::get_active_dns,
            shield::set_safe_dns,
            shield::get_whitelists,
            shield::add_cleaner_whitelist,
            shield::remove_whitelist_item,
            shield::restart_as_admin,
            shield::scan_browser_extensions,
            shield::list_usb_drives,
            shield::scan_usb_drive,
            shield::get_privacy_tweaks,
            shield::set_privacy_tweak,
            shield::export_activity_report,
            shield::check_for_updates,
            shield::download_and_install_update,
            shield::optimize_ram,
            shield::flush_dns,
            shield::get_optimizer_state,
            shield::set_optimizer_tweak,
            shield::set_power_plan,
        ])
        .build(tauri::generate_context!());

    match app_result {
        Ok(app) => {
            app.run(|_app_handle, event| {
                if let RunEvent::ExitRequested { api, .. } = event {
                    if !ALLOW_EXIT.load(Ordering::SeqCst) {
                        api.prevent_exit();
                    }
                }
            });
        }
        Err(err) => {
            write_startup_error_log(&format!("ClearGuard failed to start runtime: {}", err));
            std::process::exit(1);
        }
    }
}
