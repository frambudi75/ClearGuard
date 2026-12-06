# ClearGuard

![ClearGuard Logo](../assets/clearguard-logo.jpg)

**ClearGuard** adalah aplikasi desktop Windows yang ringan untuk keamanan sistem dan pemeliharaan penyimpanan—menggabungkan **Antimalware Scanner**, **Firewall Rule Manager**, **Background Process & Network Monitor**, dan **Safe Junk Cleaner** dalam satu antarmuka yang bersih dan hemat resource.

---

## Fitur Utama
* **Antimalware & Quarantine:** Pemindaian cepat (*Quick Scan*) dan kustom berbasis hash SHA-256 + YARA-X rules, lengkap dengan ruang karantina aman (*Quarantine Vault*).
* **Process & Network Monitor:** Inspeksi aplikasi background secara *real-time*, verifikasi *Digital Signature* (`Signed`/`Unsigned`), deteksi path mencurigakan, serta audit *Startup* & *Task Scheduler*.
* **Firewall Control:** Pantau koneksi keluar/masuk per proses dan kelola aturan blokir langsung melalui Windows Defender Firewall API.
* **Storage Analyzer & Cleaner:** Analisis ruang disk dan pembersihan file sampah aman dengan mode *Dry-Run* (preview sebelum hapus).
* **Tray-First Architecture:** Saat ditutup ke *System Tray*, jendela WebView dilepas sehingga konsumsi RAM idle tetap sangat rendah (`< 20 MB`).

---

## Tech Stack
* **Desktop Framework:** Tauri v2
* **Backend / Core Engine:** Rust (`windows-rs`, `rayon`, `sha2`, `yara-x`, `sysinfo`)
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
