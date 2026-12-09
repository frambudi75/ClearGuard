# ClearGuard

<p align="center">
  <img src="assets/clearguard-logo.jpg" alt="ClearGuard Logo" width="128" />
</p>

**ClearGuard** adalah aplikasi desktop Windows yang ringan (**Tauri v2 + Rust + Svelte 5 + SQLite**) sebagai lapisan perlindungan dan kontrol sistem pendamping Windows Defender (*Lightweight Desktop Security & Threat Protection*).

---

## Fitur Utama (`v0.6.3`)
* **Antimalware, YARA-X, Signature Sync & AES-256-GCM Quarantine:**
  * Pemindaian paralel (`Quick`/`Custom`/`Full`) dengan **YARA-X** (`yara-x` v0.14) + database hash SHA-256 lokal (`malware_signatures`) yang dapat disinkronkan dari threat feed publik.
  * **Bounded 2-Worker Download Watcher** (`Downloads` & `Temp`) dengan deteksi stabilitas file hingga 60 detik.
  * **Ransomware Burst Guard** pada `Documents` & `Desktop`.
  * **Quarantine Vault** terenkripsi **AES-256-GCM** (nonce 96-bit acak + verifikasi integritas SHA-256 & no-clobber `create_new(true)` saat restore + proteksi reparse point/symlink).
* **Process, Network & Startup Monitor:**
  * Inspeksi proses background secara *async* tanpa *console flicker* (`CREATE_NO_WINDOW`), verifikasi *Digital Signature* (`WinVerifyTrust`), *Alert-First* CMD Phishing Guard, koneksi TCP + *Block IP*, serta **Disable/Enable Startup Items** (`HKCU`/`HKLM` UAC *on-demand*).
* **Windows Optimizer:**
  * *Trim Idle RAM* (`EmptyWorkingSet`), *Top Heavy Background Apps* + *End App*, *Flush DNS Cache*, *Power Plan Switcher*, serta toggle animasi & efek transparansi Windows.
* **Firewall Control:**
  * Kelola aturan blokir/izin melalui Windows Defender Firewall (`netsh advfirewall`) dengan pencatatan ke `audit_logs`.
* **Disk Cleanup & Storage Cleaner:**
  * Kategori Disk Cleanup (*Temp*, *Browser Cache*, *Crash Dumps*, *Thumbnail Cache*, *Windows Update Cache*, *npm/pip Cache*, *Recycle Bin*) + **Auto-Clean Weekly**, *Dry-Run* wajib, serta **Large File Finder** dengan tombol **Delete** langsung.
* **Browser Shield, DNS Guard & USB Guard:**
  * Audit izin sensitif ekstensi Chrome/Edge, tampilan **Active DNS** & preset anti-phishing (`1.1.1.2` / `9.9.9.9`), inspeksi file `hosts` (domain boundary + klasifikasi IP), serta scan flashdisk USB.
* **Activity History, Verified Auto-Update & Tray-First:**
  * Ekspor laporan CSV/JSON, **Check for Updates** via GitHub Releases dengan verifikasi **SHA-256 wajib**, notifikasi Toast Windows native, dan *Auto-Start `--minimized`* di System Tray.

---

## Tech Stack
* **Desktop Framework:** Tauri v2
* **Core Engine:** Rust (`windows-rs`, `rayon`, `sha2`, `yara-x`, `aes-gcm`, `notify`, `sysinfo`)
* **Frontend UI:** Svelte 5 + TypeScript + Tailwind CSS
* **Local Database:** SQLite (WAL mode)

---

## Dokumentasi Lengkap
* [Product Requirements (PRD)](./docs/prd.md)
* [System Architecture](./docs/architecture.md)
* [UI/UX Design System](./docs/DESIGN.md)
* [Database Schema](./docs/database.md)
* [Tauri IPC & API Contract](./docs/api.md)
* [Flowcharts](./docs/flowchart.md) & [System Diagrams](./docs/diagram.md)
* [Engineering Rules](./docs/rules.md)
* [Deployment Guide](./docs/deployment.md)
* [User Guide](./docs/user_guide.md)
* [Changelog](./docs/changelog.md)

---

## Menjalankan & Build di Lokal (Windows 10/11)
```powershell
# Install dependensi frontend
npm install

# Jalankan mode development
npm run tauri dev

# Jalankan unit test, clippy, dan typecheck
cargo test --manifest-path src-tauri/Cargo.toml
cargo clippy --manifest-path src-tauri/Cargo.toml -- -D warnings
npm run check

# Build installer production (NSIS)
npm run tauri build
```
