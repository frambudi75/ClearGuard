# Changelog — ClearGuard

Seluruh perubahan penting pada proyek **ClearGuard** akan dicatat di dokumen ini.

---

## [0.6.5] — 2026-12-22 (Native Rust HTTP, ETag Sync & UI Last Sync)
### Improved
* **Native Rust HTTP Client (`scanner/mod.rs`, `shield/mod.rs`, `Cargo.toml`):** Mengganti pemanggilan `powershell.exe` untuk sinkronisasi signature dan cek/unduh rilis GitHub dengan `ureq` + `rustls` langsung agar lebih cepat dan meminimalkan *false positive* heuristik Defender.
* **ETag Caching (`scanner/mod.rs`):** Menyimpan `signature_feed_etag` dan mengirim header `If-None-Match` sehingga respons `304 Not Modified` tidak mengunduh atau menulis ulang 5.000 baris signature.
* **Scanner UI (`ScannerView.svelte`):** Menambahkan listener `scanner:signatures_updated` dan menampilkan timestamp `Last sync` secara langsung di samping tombol **Update Signatures**.

---

## [0.6.4] — 2026-12-09 (Hotfix `app_settings.updated_at`)
### Fixed
* **Signature Sync DB Constraint (`scanner/mod.rs`):** Menyertakan kolom `updated_at` saat menyimpan `last_signature_sync_at` ke `app_settings` sehingga tombol **Update Signatures** maupun background auto-updater tidak gagal dengan error `NOT NULL constraint failed: app_settings.updated_at`.
* **Tests:** Menyamakan skema `app_settings` pada unit test `test_signature_sync_store_and_schedule` dengan skema produksi.

---

## [0.6.3] — 2026-12-09 (Reliable GitHub Releases Update Fallback)
### Fixed
* **GitHub Releases Update Checker (`shield/mod.rs`):** Menambahkan fallback otomatis ke halaman web `github.com/frambudi75/ClearGuard/releases/latest` dan `expanded_assets/<tag>` saat `api.github.com` terkena *rate limit* `403 Forbidden`, serta menampilkan pesan error jaringan yang jujur.

---

## [0.6.2] — 2026-12-09 (Automatic 24h Signature Sync)
### Added
* **Automatic Signature Updater (`scanner/mod.rs`, `lib.rs`):** Menjalankan background updater setiap 24 jam (dengan delay awal 30 detik setelah startup) untuk memperbarui hash SHA-256 dari feed `romainmarcoux/malicious-hash` tanpa mengunci database selama proses download.
* **Tests:** Menambahkan unit test `test_signature_sync_store_and_schedule` untuk memverifikasi penyimpanan, deduplikasi, dan interval jadwal 24 jam.

---

## [0.6.1] — 2026-12-08 (Low-Overhead & Bounded Worker Pool)
### Improved
* **Bounded Download Watcher Pool (`scanner/mod.rs`):** Mengganti *per-file thread spawn* dengan **2-worker bounded pool** + `sync_channel(64)` dan pre-compile YARA-X rules sekali saja saat startup agar ekstraksi file massal tidak memicu lonjakan CPU/RAM.
* **Lightweight Background Process Guard (`monitor/mod.rs`):** Menggunakan `refresh_processes_specifics` (`OnlyIfNotSet` untuk `cmd` & `exe`) agar polling background 3 detik memakai CPU seminimal mungkin.

---

## [0.6.0] — 2026-12-08 (Detection & Protection Reliability)
### Improved
* **Non-Blocking Download Watcher (`scanner/mod.rs`):** Setiap file baru dipantau pada worker thread terpisah (dengan deduplikasi `in_flight` dan jendela tunggu stabil hingga 60 detik) sehingga unduhan besar/lambat tetap ter-scan tanpa memblokir event file lain.
* **End-to-End Quarantine Integration Tests (`quarantine/mod.rs`):** Menambahkan test alur penuh SQLite + `vault.key` + AES-256-GCM `.cgq` + restore atomik + skenario gagal (*no-clobber* dan *missing vault key*).
* **YARA-X Rule Coverage Tests:** Menambahkan unit test untuk `ClearGuard_Certutil_Downloader` dan `ClearGuard_Mshta_Remote_Loader` (`10` unit test Rust lolos).

---

## [0.5.3] — 2026-12-08 (Clean Tag & Release Sync)
### Fixed
* Membuat tag rilis baru `v0.5.3` yang sinkron penuh dengan seluruh perbaikan *atomic restore* (`create_new(true)` + `sync_all()`), *file stability* Download Watcher, dan akurasi Hosts Guard dari `v0.5.2`.

---

## [0.5.2] — 2026-12-08 (Atomic Restore, Watcher Stability & Hosts Accuracy)
### Fixed & Hardened
* **Atomic No-Clobber Restore & Reparse Point Check (`quarantine/mod.rs`):** Menggunakan `OpenOptions::create_new(true)` + `sync_all()` saat restore, memeriksa `FILE_ATTRIBUTE_REPARSE_POINT` (`0x0400`) pada Windows, dan menghentikan operasi bila `symlink_metadata` gagal selain `NotFound`.
* **File Stability Detection (`scanner/mod.rs`):** Download Watcher menunggu ukuran dan `modified` timestamp file stabil dalam 2 pengecekan berturut-turut serta memastikan file dapat dibuka sebelum dipindai.
* **Domain Boundary & IP Classification (`shield/mod.rs`):** `inspect_hosts_file` kini memakai pencocokan subdomain yang tepat (`domain == target || domain.ends_with(".target")`) dan memisahkan IP loopback, private (`10.x`, `172.16-31.x`, `192.168.x`), link-local, dan public IP.
* **Unit Tests:** Menambahkan test no-clobber restore serta test akurasi Hosts Guard (`7` unit test Rust lolos).

---

## [0.5.1] — 2026-12-08 (Release Integrity & Quarantine Atomicity Hotfix)
### Fixed & Hardened
* **Strict SHA-256 Update Check:** `download_and_install_update` wajib memverifikasi `digest` SHA-256 dari aset rilis GitHub; eksekusi installer ditolak jika hash kosong atau tidak cocok.
* **Quarantine Atomicity & Key Safety:** `quarantine_file` menyimpan metadata SQLite sebelum menghapus file asli; `load_or_create_vault_key` menolak menimpa key yang hilang/rusak jika masih ada file karantina aktif; `restore_quarantine` memeriksa symlink seluruh parent directory dan menolak menimpa file yang sudah ada.
* **Recursive Download Watcher:** Pemantauan `Downloads` kini memakai `RecursiveMode::Recursive` dengan jeda *flush* 150ms.
* **Akurasi Hosts Guard:** `inspect_hosts_file` kini hanya menandai *Suspicious* pada domain sensitif yang dialihkan ke IP non-lokal.
* **Tag & Version Sync:** Menyelaraskan versi `0.5.1` di `Cargo.toml`, `tauri.conf.json`, `package.json`, UI, dan seluruh dokumentasi.

---

## [0.5.0] — 2026-12-08 (Real-time Protection & Update Integrity)
### Added
* **YARA-X Rule Engine (`yara-x` v0.14):** Mengintegrasikan engine YARA-X asli ke `scanner/mod.rs` untuk pemindaian skrip dropper & LOLBins (`ClearGuard_PS_Remote_Dropper`, `ClearGuard_Certutil_Downloader`, `ClearGuard_Mshta_Remote_Loader`).
* **Update SHA-256 Integrity Check:** `download_and_install_update` kini memverifikasi kecocokan hash SHA-256 installer yang diunduh terhadap digest rilis GitHub sebelum dieksekusi dan mencatatnya ke `audit_logs`.

---

## [0.4.0] — 2026-12-07 (Security & Reliability Hardening)
### Added
* **Rust Unit Tests:** 5 unit test inti untuk modul `quarantine`, `scanner`, `cleaner`, dan `firewall` (`cargo test`).
* **CI Quality Gates (`.github/workflows/release.yml`):** Menambahkan `cargo test` dan `cargo clippy -- -D warnings` sebelum build installer rilis.

### Changed & Fixed
* **Structured Startup Error Handling (`lib.rs`):** Menghilangkan `.expect()` pada inisialisasi database & runtime Tauri, mencatat kegagalan ke `%LOCALAPPDATA%\ClearGuard\startup_error.log`.
* **Documentation Accuracy:** Menyelaraskan seluruh dokumentasi (`prd.md`, `readme.md`, `architecture.md`, `DESIGN.md`) dengan kode aktual (SHA-256 + heuristic script inspection, tanpa klaim `YARA-X`).
* **Clippy Clean:** Memperbaiki seluruh 19 peringatan lint agar lolos `cargo clippy -- -D warnings`.

---

## [0.3.0] — 2026-12-07
### Added
* **Auto-Check & Auto-Update via GitHub Releases:** Pengecekan versi terbaru dan unduh/install installer NSIS langsung dari menu **About** serta menu **Check for Updates** di *System Tray*.
* **GitHub Actions Auto-Release (`.github/workflows/release.yml`):** Pipeline otomatis di `windows-latest` untuk mem-build dan mempublikasikan installer ke GitHub Releases saat tag `v*` di-push.
* **Windows Optimizer (`OptimizerView`):** *Trim Idle RAM* (Win32 `EmptyWorkingSet`), daftar *Top Heavy Apps* dengan tombol *End App*, *Flush DNS Cache*, *Power Plan Switcher*, serta toggle kurangi animasi, efek transparansi, dan Windows Update P2P.
* **Disk Cleanup & Weekly Auto-Clean:** Penambahan kategori *Windows Thumbnail Cache*, *Windows Update Download Cache*, *Developer Package Caches (npm/pip)*, *Windows Recycle Bin*, serta toggle **Auto-Clean Weekly** di background dengan notifikasi Windows Toast.

### Security Hardening (`v0.3.0`)
* **Quarantine Vault AES-256-GCM:** Mengganti enkripsi XOR dengan **AES-256-GCM** (random 96-bit nonce per file), verifikasi integritas SHA-256 saat restore, serta blokir symlink dan path traversal (`..`).
* **CMD Phishing Guard Alert-First:** Mengubah default dari *auto-kill* menjadi *Alert + Toast + Incident Report* (dengan tombol *Kill PID* langsung di Overview) agar tidak memutus skrip sah secara otomatis.
* **Anti-Symlink & Audit Log:** Menambahkan pengecekan `symlink_metadata` di `cleaner/mod.rs` dan tabel `audit_logs` di SQLite untuk mencatat aksi karantina, firewall, DNS, proses, dan pembersihan.
* **Active DNS Verification:** Menampilkan DNS aktif per adapter jaringan di menu **DNS & Settings**.

### Fixed
* **Zero Console Flicker (`CREATE_NO_WINDOW`):** Seluruh eksekusi `powershell`, `netsh`, `netstat`, `ipconfig`, dan `powercfg` kini menggunakan `0x08000000` agar tidak pernah memunculkan jendela konsol hitam.
* **Startup Monitor:** Merapikan kolom `Location` agar tombol `Disable/Enable` tidak terpotong, serta menambahkan elevasi UAC *on-demand* otomatis untuk item startup `HKLM`.

---

## [0.2.0] — 2026-12-06
### Added
* **Real-Time Overview Metrics:** Polling ringan setiap 2 detik untuk CPU, RAM, dan Disk saat dashboard terbuka.
* **Updatable Threat Signature Database:** Tabel SQLite `malware_signatures` dengan sinkronisasi hingga 5.000 hash SHA-256 malware publik tanpa Auth-Key.
* **Ransomware Burst Guard:** Pemantauan *event-driven* pada `Documents` & `Desktop` untuk ekstensi ransomware dan lonjakan modifikasi file massal.
* **USB & Drive Guard + Windows Privacy Toggles:** Pemindaian flashdisk (`autorun.inf`, `.lnk` shell, executable root) serta toggle privasi Windows (`HKCU`).
* **Browser & Extension Shield + DNS & Hosts Guard:** Audit izin sensitif ekstensi Chrome/Edge, cek file `hosts`, dan preset DNS anti-phishing (`1.1.1.2` / `9.9.9.9`).
* **Activity History & Export:** Riwayat scan/pembersihan dengan ekspor laporan CSV & JSON, plus halaman **About** dan **Native Windows Toast Notifications**.

### Security Hardening (`v0.3.0`)
* **Quarantine Vault AES-256-GCM:** Mengganti enkripsi XOR dengan **AES-256-GCM** (random 96-bit nonce per file), verifikasi integritas SHA-256 saat restore, serta blokir symlink dan path traversal (`..`).
* **CMD Phishing Guard Alert-First:** Mengubah default dari *auto-kill* menjadi *Alert + Toast + Incident Report* (dengan tombol *Kill PID* langsung di Overview) agar tidak memutus skrip sah secara otomatis.
* **Anti-Symlink & Audit Log:** Menambahkan pengecekan `symlink_metadata` di `cleaner/mod.rs` dan tabel `audit_logs` di SQLite untuk mencatat aksi karantina, firewall, DNS, proses, dan pembersihan.
* **Active DNS Verification:** Menampilkan DNS aktif per adapter jaringan di menu **DNS & Settings**.

### Fixed
* Memindahkan seluruh operasi I/O dan Windows API berat ke `async` + `spawn_blocking` serta menjaga state halaman tetap ter-mount saat pindah menu agar bebas *Not Responding* dan progres scan tidak ter-reset.
* Memperketat heuristik scanner untuk mencegah *false positive* pada file sistem Windows dan aplikasi terinstal.

---

## [0.1.0-alpha] — 2026-12-06
### Added
* Penetapan identitas produk **ClearGuard** dan aset logo di `assets/clearguard-logo.jpg`.
* Penetapan tech stack inti untuk Windows: **Tauri v2 (Rust) + Svelte 5 + TypeScript + Tailwind CSS + SQLite**.
* Penyusunan lengkap dokumentasi awal proyek di `docs/`:
  * Product Requirements Document (`prd.md`)
  * System Architecture (`architecture.md`) & Design System (`DESIGN.md`)
  * SQLite Database Schema (`database.md`)
  * Tauri IPC Contract (`api.md`)
  * Flowcharts (`flowchart.md`) & System Diagrams (`diagram.md`)
  * Engineering & Security Rules (`rules.md`)
  * Deployment Guide (`deployment.md`), Docker Notes (`docker.md`), dan User Guide (`user_guide.md`)
