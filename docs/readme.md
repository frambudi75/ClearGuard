# ClearGuard

![ClearGuard Logo](../assets/clearguard-logo.jpg)

**ClearGuard** adalah aplikasi desktop Windows yang ringan untuk keamanan sistem dan pemeliharaan penyimpanan—menggabungkan **Antimalware Scanner**, **Firewall Rule Manager**, **Background Process & Network Monitor**, dan **Safe Junk Cleaner** dalam satu antarmuka yang bersih dan hemat resource.

---

## Fitur Utama (`v0.2.0`)
* **Antimalware, Signature Sync & Quarantine:** Pemindaian paralel (`Quick`/`Custom`/`Full`) dengan database hash SHA-256 yang dapat diperbarui (*public threat feed*) + **Ransomware Burst Guard** & **Quarantine Vault**.
* **Process, Network & Startup Monitor:** Inspeksi aplikasi background secara *async*, verifikasi *Digital Signature* (`Signed`/`Unsigned`), deteksi path mencurigakan, koneksi TCP + *Block IP*, serta **Disable/Enable Startup Items**.
* **Firewall Control:** Pantau koneksi keluar/masuk dan kelola aturan blokir langsung melalui Windows Defender Firewall.
* **Storage Cleaner:** Analisis ruang disk dan pembersihan file sampah aman dengan mode *Dry-Run*, plus **Large File Finder** dengan tombol **Delete** langsung.
* **Browser Shield & DNS Guard:** Audit izin sensitif ekstensi Chrome/Edge, cek file `hosts`, dan preset DNS anti-phishing (`1.1.1.2` / `9.9.9.9`).
* **USB Guard & Windows Privacy:** Scan flashdisk (`autorun.inf`, `.lnk` shell) serta toggle privasi Windows (`HKCU`).
* **Activity History, Toast & Tray-First:** Riwayat scan/pembersihan dengan ekspor CSV/JSON, notifikasi toast Windows native, dan *Auto-Start `--minimized`* di System Tray (`< 20 MB` RAM).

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
