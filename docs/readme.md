# ClearGuard

![ClearGuard Logo](../assets/clearguard-logo.jpg)

**ClearGuard** adalah aplikasi desktop Windows yang ringan untuk keamanan sistem dan pemeliharaan penyimpanan—menggabungkan **Antimalware Scanner**, **Firewall Rule Manager**, **Background Process & Network Monitor**, dan **Safe Junk Cleaner** dalam satu antarmuka yang bersih dan hemat resource.

---

## Fitur Utama (`v0.6.3`)
* **Antimalware, YARA-X, Signature Sync & AES-256-GCM Quarantine:** Pemindaian paralel (`Quick`/`Custom`/`Full`) dengan **YARA-X** (`yara-x`) + database hash SHA-256 yang dapat diperbarui, **Ransomware Burst Guard**, serta **Quarantine Vault** terenkripsi AES-256-GCM (verifikasi integritas SHA-256 saat restore & anti-symlink).
* **Process, Network & Startup Monitor:** Inspeksi aplikasi background secara *async* tanpa *console flicker* (`CREATE_NO_WINDOW`), verifikasi *Digital Signature*, *Alert-First* CMD Phishing Guard, koneksi TCP + *Block IP*, serta **Disable/Enable Startup Items** (`HKCU`/`HKLM` UAC *on-demand*).
* **Windows Optimizer:** *Trim Idle RAM* (`EmptyWorkingSet`), *Top Heavy Background Apps* + *End App*, *Flush DNS Cache*, *Power Plan Switcher*, serta toggle animasi & efek transparansi Windows.
* **Firewall Control:** Pantau koneksi dan kelola aturan blokir melalui Windows Defender Firewall dengan pencatatan ke `audit_logs`.
* **Disk Cleanup & Storage Cleaner:** Kategori Disk Cleanup + jadwal **Auto-Clean Weekly**, *Dry-Run* wajib, serta **Large File Finder** dengan tombol **Delete** langsung.
* **Browser Shield, DNS Guard & USB Guard:** Audit izin sensitif ekstensi Chrome/Edge, tampilan **Active DNS** & preset anti-phishing (`1.1.1.2` / `9.9.9.9`), cek file `hosts`, serta scan flashdisk USB.
* **Activity History, Auto-Update & Tray-First:** Ekspor laporan CSV/JSON, **Check for Updates** via GitHub Releases (menu About & System Tray), notifikasi Toast Windows native, dan *Auto-Start `--minimized`* di System Tray (`< 20 MB` RAM).

---

## Tech Stack
* **Desktop Framework:** Tauri v2
* **Backend / Core Engine:** Rust (`windows-rs`, `rayon`, `sha2`, `yara-x`, `aes-gcm`, `notify`, `sysinfo`)
* **Frontend UI:** Svelte 5 + TypeScript + Tailwind CSS
* **Local Database:** SQLite

---

## Struktur Dokumentasi
Seluruh rancangan teknis dan panduan tersedia di folder `docs/`:
* [Product Requirements (PRD)](./prd.md)
* [System Architecture](./architecture.md)
* [UI/UX Design System](./DESIGN.md)
* [Database Schema](./database.md)
* [Tauri IPC & API Contract](./api.md)
* [Flowcharts](./flowchart.md)
* [System Diagrams](./diagram.md)
* [Engineering Rules](./rules.md)
* [Deployment Guide](./deployment.md)
* [Docker (CI & Auxiliary)](./docker.md)
* [User Guide](./user_guide.md)
* [Changelog](./changelog.md)

---

## Prasyarat Pengembangan (Windows)
* **Rust** (stable toolchain via `rustup`)
* **Node.js** (v20 LTS atau lebih baru) + `pnpm` / `npm`
* **Microsoft Edge WebView2 Runtime** (sudah terpasang bawaan di Windows 10/11)
* **Visual Studio Build Tools** (C++ Desktop Development workload untuk kompilasi crate Windows)

---

## Menjalankan di Lokal (Setelah Inisialisasi Proyek)
```bash
# Install dependensi frontend
npm install

# Jalankan mode development (Tauri + Svelte)
npm run tauri dev

# Build installer production (NSIS / MSI)
npm run tauri build
```
