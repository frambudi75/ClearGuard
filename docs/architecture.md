# System Architecture — ClearGuard

Dokumen ini menjelaskan arsitektur teknis **ClearGuard** yang dirancang untuk berjalan ringan di Windows 10/11 menggunakan **Tauri v2**, **Rust**, **Svelte 5**, dan **SQLite**.

---

## 1. Gambaran Umum Arsitektur
ClearGuard menggunakan arsitektur **3-Layer Local Desktop**:

1. **Presentation Layer (Svelte 5 + Tailwind CSS via WebView2):**
   * Bertanggung jawab hanya untuk rendering UI, state tampilan, tabel data, dan interaksi pengguna.
   * Tidak pernah mengakses filesystem atau Windows API secara langsung.
2. **Core Engine & IPC Layer (Rust — Tauri v2 Backend):**
   * Menangani seluruh logika bisnis, *command* dari frontend (`#[tauri::command]`), event streaming (`app.emit`), dan manajemen *System Tray*.
   * Membagi pekerjaan ke modul terisolasi: `scanner`, `quarantine`, `monitor`, `firewall`, `cleaner`, dan `db`.
3. **OS & Storage Layer (Windows APIs + SQLite + Quarantine Vault):**
   * Berinteraksi dengan Win32/COM API melalui crate `windows-rs`.
   * Menyimpan konfigurasi, rule, histori scan, dan metadata karantina di database SQLite lokal (`%LOCALAPPDATA%\ClearGuard\clearguard.db`).

---

## 2. Tray-First Memory Lifecycle (Kunci Hemat RAM)
WebView2 membutuhkan ~60–120 MB RAM saat aktif merender UI. Untuk memenuhi target **< 20 MB RAM saat idle**:
* **Startup / Background:** Aplikasi dapat dijalankan dengan flag `--minimized` (langsung ke *System Tray* tanpa membuat WebView window).
* **Window Open:** Saat user klik ikon tray atau membuka aplikasi, Rust memanggil `WebviewWindowBuilder` untuk membuat jendela UI.
* **Window Close:** Saat user menekan tombol `X`, aplikasi mencegah exit penuh, memanggil `window.destroy()` untuk melepas memori WebView2, dan tetap menyisakan proses Rust ringan di *System Tray*.

---

## 3. Desain Modul Core (Rust)

| Modul | Tanggung Jawab | Teknologi / Windows API |
| :--- | :--- | :--- |
| **`scanner`** | Scan file paralel, hitung SHA-256, evaluasi **YARA-X** rules (`yara-x`), pencocokan `malware_signatures`, & *Bounded 2-Worker Download/Ransomware Watcher* | `walkdir`, `rayon`, `sha2`, `yara-x`, `notify` (`ReadDirectoryChangesW`) |
| **`quarantine`** | Isolasi file mencurigakan dengan **AES-256-GCM** (random 96-bit nonce + `vault.key`), verifikasi SHA-256 saat restore, & blokir symlink | `std::fs`, `aes-gcm`, `rand`, SQLite |
| **`monitor`** | Daftar proses, command-line inspection (*Alert-First* CMD guard, `refresh_processes_specifics`), koneksi TCP per PID, Digital Signature, Startup items (`HKCU`/`HKLM` UAC) | `sysinfo`, `WinVerifyTrust`, Registry, `silent_cmd` (`CREATE_NO_WINDOW`) |
| **`firewall`** | Membaca & membuat aturan blokir outbound/inbound per exe/IP/port | Windows Firewall COM (`INetFwPolicy2`) |
| **`cleaner`** | Scan kategori sampah aman (*Dry-Run*) & eksekusi hapus selektif | `std::fs`, `KnownFolders` API |
| **`db`** | Migrasi skema, query histori, whitelist, dan settings | `rusqlite` (bundled SQLite) |

---

## 4. Batas Hak Akses (Privilege Boundary)
* **Standard User Mode:** Overview, Quick/Custom Scan folder user, Process & Network view, Dry-Run Cleaner.
* **Elevated / Admin Mode:** Mengubah aturan Windows Firewall, memindai/mengkarantina file di `Program Files` atau `Windows`, membersihkan Windows Update Cache / System Temp, dan menghentikan proses milik sistem lain.
* Jika aksi membutuhkan hak Admin sementara aplikasi berjalan sebagai user biasa, backend memicu prompt UAC terarah (*on-demand elevation* via helper binary atau *Windows Service* lokal).
