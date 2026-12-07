# Tauri IPC & Internal API Contract — ClearGuard

ClearGuard tidak menggunakan REST server eksternal untuk UI; seluruh komunikasi antara frontend (**Svelte 5**) dan backend (**Rust**) menggunakan **Tauri v2 IPC** (`invoke` untuk request-response dan `listen` untuk event streaming).

---

## 1. Overview & System Commands

| Command | Input | Output | Keterangan |
| :--- | :--- | :--- | :--- |
| `get_system_overview` | `-` | `SystemOverview` | Status proteksi, CPU%, RAM terpakai/total, disk free, jumlah aturan aktif. |
| `get_privilege_status` | `-` | `{ is_admin: bool }` | Mengecek apakah proses saat ini memiliki hak Administrator. |

---

## 2. Antimalware & Quarantine Commands

| Command | Input | Output | Keterangan |
| :--- | :--- | :--- | :--- |
| `start_scan` | `{ mode: "quick" \| "custom" \| "full", target_path?: string }` | `{ scan_id: number }` | Memulai scan di background thread; progres dikirim via event. |
| `cancel_scan` | `{ scan_id: number }` | `void` | Menghentikan scan yang sedang berjalan secara aman. |
| `quarantine_file` | `{ file_path: string, threat_name: string }` | `QuarantineItem` | Mengenkripsi & memindahkan file ke Quarantine Vault. |
| `list_quarantine` | `-` | `QuarantineItem[]` | Mengambil daftar file dalam karantina. |
| `restore_quarantine` | `{ id: number }` | `void` | Mengembalikan file ke lokasi semula & menambah opsi whitelist. |
| `delete_quarantine` | `{ id: number }` | `void` | Menghapus file karantina secara permanen. |

### Events (Rust → Svelte)
* `scan:progress`: `{ scan_id: number, files_scanned: number, current_path: string }`
* `scan:threat_found`: `{ scan_id: number, file_path: string, sha256: string, threat_name: string }`
* `scan:completed`: `{ scan_id: number, files_scanned: number, threats_found: number, duration_ms: number }`

---

## 3. Process, Network & Startup Monitor Commands

| Command | Input | Output | Keterangan |
| :--- | :--- | :--- | :--- |
| `list_processes` | `{ only_suspicious?: bool }` | `ProcessInfo[]` | Mengembalikan PID, nama, path, CPU/RAM, status signature (`signed`/`unsigned`/`unknown`), dan flag anomali. |
| `list_network_connections` | `{ pid?: number }` | `NetworkConnection[]` | Koneksi TCP/UDP aktif (`local_addr`, `remote_addr`, `state`, `pid`, `process_name`). |
| `kill_process` | `{ pid: number }` | `void` | Menghentikan proses (menolak jika termasuk proses inti Windows). |
| `whitelist_process` | `{ executable_path: string, note?: string }` | `void` | Menandai executable sebagai tepercaya di SQLite. |
| `list_startup_items` | `-` | `StartupItem[]` | Membaca Registry Run, Startup Folder, dan Task Scheduler. |
| `toggle_startup_item` | `{ id: string, enabled: bool }` | `void` | Mengaktifkan/menonaktifkan item startup. |

---

## 4. Firewall Commands

| Command | Input | Output | Keterangan |
| :--- | :--- | :--- | :--- |
| `list_firewall_rules` | `-` | `FirewallRule[]` | Daftar aturan yang dikelola ClearGuard + status aktif Windows Firewall. |
| `add_firewall_rule` | `NewFirewallRule` | `FirewallRule` | Menambah aturan blokir/izin outbound/inbound ke Windows Firewall & SQLite. |
| `toggle_firewall_rule` | `{ id: number, enabled: bool }` | `void` | Mengaktifkan/menonaktifkan rule tanpa menghapusnya. |
| `delete_firewall_rule` | `{ id: number }` | `void` | Menghapus rule dari Windows Firewall dan SQLite. |

---

## 5. Storage Cleaner Commands

| Command | Input | Output | Keterangan |
| :--- | :--- | :--- | :--- |
| `analyze_junk` | `{ categories: string[] }` | `CleanPreview` | Wajib *Dry-Run*: mengembalikan jumlah file & estimasi byte per kategori. |
| `execute_clean` | `{ categories: string[] }` | `CleanResult` | Menghapus file hasil preview, mengembalikan `bytes_reclaimed` dan daftar file terkunci. |
| `find_large_files` | `{ root_path: string, min_size_mb: number }` | `LargeFileItem[]` | Mencari file berukuran besar di folder target. |

---

## 6. Security Incident Report Commands & Events

| Command | Input | Output | Keterangan |
| :--- | :--- | :--- | :--- |
| `list_incidents` | `{ only_unacknowledged?: bool }` | `SecurityIncident[]` | Mengambil riwayat insiden pemblokiran (download, CMD phishing, browser shield). |
| `acknowledge_incident` | `{ id: number }` | `void` | Menandai laporan insiden sudah dibaca oleh pengguna. |
| `toggle_realtime_guard` | `{ guard: "download" \| "cmd_phishing" \| "browser_shield", enabled: bool }` | `void` | Mengaktifkan/menonaktifkan masing-masing modul proteksi real-time. |

### Events (Rust → Svelte)
* `security:incident_detected`: `SecurityIncident` — Dipancarkan segera saat sistem memblokir file unduhan berbahaya, skrip phishing di CMD/PowerShell, atau akses tidak sah ke data/cache browser.

---

## 7. Browser Shield, DNS, USB, Privacy & Export Commands (v0.2.0)

| Command | Input | Output | Keterangan |
| :--- | :--- | :--- | :--- |
| `get_signature_stats` / `sync_threat_signatures` | `-` | `SignatureStats` / `SignatureSyncResult` | Statistik & sinkronisasi hash SHA-256 malware publik ke SQLite. |
| `scan_browser_extensions` | `-` | `BrowserExtensionInfo[]` | Audit ekstensi Chrome/Edge dengan izin sensitif. |
| `inspect_hosts_file` / `set_safe_dns` | `{ provider }` | `HostsEntry[]` / `string` | Cek file `hosts` & ubah DNS ke `1.1.1.2`, `9.9.9.9`, atau DHCP. |
| `list_usb_drives` / `scan_usb_drive` | `{ mount_point }` | `UsbDriveInfo[]` / `UsbFinding[]` | Deteksi & scan flashdisk (`autorun.inf`, `.lnk` shell, root exe). |
| `get_privacy_tweaks` / `set_privacy_tweak` | `{ id, enabled }` | `PrivacyTweak[]` / `void` | Toggle privasi Windows (`HKCU`). |
| `export_activity_report` | `{ format: "csv" \| "json" }` | `string` | Ekspor riwayat `scan_history` ke folder `Downloads`. |
| `get_autostart` / `set_autostart` | `{ enabled }` | `bool` / `void` | Atur auto-start `--minimized` saat Windows menyala. |
| `restart_as_admin` | `-` | `void` | Elevasi ulang aplikasi sebagai Administrator (UAC). |

---

## 8. Auto-Update, Optimizer, Active DNS & Auto-Clean (v0.3.0)

| Command | Input | Output | Keterangan |
| :--- | :--- | :--- | :--- |
| `check_for_updates` | `-` | `UpdateCheckResult` | Cek rilis terbaru dari GitHub Releases API (`frambudi75/ClearGuard`). |
| `download_and_install_update` | `{ download_url }` | `void` | Unduh installer NSIS dari GitHub Releases ke `%TEMP%`, jalankan, dan keluar. |
| `optimize_ram` | `-` | `RamOptimizeResult` | Trim working set proses background via Win32 `EmptyWorkingSet`. |
| `flush_dns` | `-` | `string` | Bersihkan DNS resolver cache (`ipconfig /flushdns`, silent). |
| `get_optimizer_state` / `set_optimizer_tweak` | `{ id, enabled }` | `OptimizerState` / `void` | Baca & atur transparansi, animasi jendela, dan Delivery Optimization P2P. |
| `set_power_plan` | `{ plan: "balanced" \| "high" }` | `void` | Ubah skema daya aktif Windows via `powercfg`. |
| `get_active_dns` | `-` | `ActiveDnsInfo[]` | Tampilkan DNS aktif saat ini per adapter jaringan. |
| `get_auto_clean` / `set_auto_clean` | `{ enabled }` | `bool` / `void` | Atur jadwal pembersihan temp & cache otomatis setiap 7 hari. |
