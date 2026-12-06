# Deployment & Release Guide — ClearGuard

Dokumen ini menjelaskan proses build, packaging, dan rilis **ClearGuard** untuk sistem operasi Windows 10 dan Windows 11 (64-bit).

---

## 1. Build Target & Format Installer
Tauri v2 menghasilkan installer native Windows yang ringan:
* **NSIS Installer (`.exe`):** Direkomendasikan untuk distribusi utama karena mendukung install per-user atau per-machine serta mode *silent install*.
* **MSI Installer (`.msi`):** Opsional untuk distribusi enterprise/GPO.
* **WebView2 Strategy:** Menggunakan `embedBootstrapper` (jika WebView2 belum ada, installer mengunduh otomatis; di Windows 11 WebView2 sudah tersedia bawaan sehingga ukuran installer tetap `< 15 MB`).

---

## 2. Langkah Build Production (Lokal / Windows CI)

```powershell
# 1. Pastikan toolchain Rust & Node siap
rustup update stable
node -v

# 2. Install dependensi frontend
npm ci

# 3. Jalankan pengecekan tipe & lint sebelum build
npm run check
cargo clippy --manifest-path src-tauri/Cargo.toml -- -D warnings

# 4. Build release binary + installer
npm run tauri build
```

Output hasil build akan berada di:
* `src-tauri/target/release/clearguard.exe`
* `src-tauri/target/release/bundle/nsis/ClearGuard_x.x.x_x64-setup.exe`

---

## 3. Code Signing (Sangat Disarankan untuk Aplikasi Keamanan)
Karena ClearGuard berinteraksi dengan Windows Firewall, proses sistem, dan filesystem:
* Tanpa tanda tangan digital (*Code Signing*), Windows SmartScreen akan menampilkan peringatan *"Windows protected your PC"* saat pertama kali dijalankan.
* Gunakan **Authenticode Code Signing Certificate** (atau layanan cloud signing seperti *Azure Trusted Signing*) pada binary `.exe` dan installer NSIS di pipeline CI/CD.

---

## 4. Checklist Sebelum Rilis
- [ ] Verifikasi RAM idle saat minimize ke System Tray `< 20 MB`.
- [ ] Uji *Dry-Run* dan *Execute Clean* tidak menyentuh direktori yang masuk *safe-list*.
- [ ] Uji *Quarantine* dan *Restore* mengembalikan file ke path semula dengan hash identik.
- [ ] Uji *Firewall Rule* berhasil dibuat & dihapus di Windows Defender Firewall.
- [ ] Update versi di `package.json`, `src-tauri/Cargo.toml`, `src-tauri/tauri.conf.json`, dan [changelog.md](./changelog.md).
