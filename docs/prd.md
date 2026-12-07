# Product Requirements Document (PRD) — ClearGuard

**Version:** 0.3.0  
**Platform Target:** Windows 10 / Windows 11 (64-bit)  
**Tech Stack:** Tauri v2 (Rust + Svelte 5 + TypeScript + Tailwind CSS) + SQLite  

---

## 1. Ringkasan Produk
**ClearGuard** adalah aplikasi keamanan dan utilitas sistem Windows yang ringan (*lightweight*), berjalan tenang di *System Tray*, serta menggabungkan empat kebutuhan utama pengguna dalam satu antarmuka yang bersih:
1. **Antimalware Scanner & Quarantine**
2. **Firewall & Network Rule Manager**
3. **Background Process & Suspicious Activity Monitor**
4. **Storage Analyzer & Safe Junk Cleaner**

Masalah yang diselesaikan: banyak aplikasi antivirus dan cleaner di Windows terasa berat (memakan ratusan MB RAM), penuh iklan/upsell, serta menampilkan skor palsu. ClearGuard berfokus pada transparansi data, konsumsi resource minimal, dan kontrol penuh di tangan pengguna.

---

## 2. Target Pengguna
* Pengguna Windows harian (pelajar, developer, pekerja kantoran) yang membutuhkan proteksi & pembersihan tanpa memperlambat PC/laptop.
* Pengguna teknis yang ingin melihat proses background apa saja yang membuka koneksi internet dan memblokirnya dengan cepat.

---

## 3. Target Performa (Non-Functional Requirements)
| Metrik | Target |
| :--- | :--- |
| **RAM saat Idle (Minimize to Tray)** | `< 20 MB` (WebView window di-*destroy*, hanya proses Rust aktif) |
| **RAM saat UI Terbuka** | `< 120 MB` |
| **CPU saat Idle** | `< 1%` |
| **Ukuran Installer (NSIS/MSI)** | `< 15 MB` |
| **Waktu Buka Window dari Tray** | `< 300 ms` |

---

## 4. Ruang Lingkup Fitur MVP (v1.0)

### 4.1 Overview (Beranda)
* Status sistem yang jujur dan faktual (contoh: *Protected*, *2 Unsigned Processes Active*, *1.4 GB Cleanable*).
* Ringkasan pemakaian CPU, RAM, Disk, dan aksi cepat (*Quick Scan*, *Clean Junk*).
* **Tanpa gimmick skor persentase palsu.**

### 4.2 Antimalware Scanner, Real-Time Guard & Quarantine
* **Quick Scan:** Memindai lokasi rawan (`Temp`, `AppData`, `Downloads`, `Startup`).
* **Custom / Full Scan:** Memindai folder atau drive pilihan pengguna dengan *multi-threaded* Rust (`rayon`).
* **Engine Deteksi Aktif:** Kombinasi *local SHA-256 signature database* (`malware_signatures` di SQLite, dapat disinkronkan dari threat feed publik) + *heuristic script inspection* (kombinasi berisiko tinggi pada skrip di luar direktori sistem). *(Catatan: YARA-X masuk roadmap v0.4+).*
* **Download & Dropper Watcher:** Memantau folder `Downloads` dan `Temp` secara *event-driven* (0% CPU saat idle). File executable/script baru (`.exe`, `.msi`, `.bat`, `.ps1`, `.vbs`, `.scr`) otomatis dipindai; jika berbahaya, langsung dikarantina/diblokir dan dicatat ke **Incident Report**.
* **CMD / PowerShell Phishing Guard:** Memeriksa argumen baris perintah (*command line*) pada proses berisiko (`cmd.exe`, `powershell.exe`, `mshta.exe`, `certutil.exe`, `wscript.exe`). Jika terdeteksi pola unduh/eksekusi link phishing atau payload tersandi (mis. `irm`/`iex`, `-EncodedCommand`, `curl` ke executable, `certutil -urlcache`), proses langsung dihentikan/diblokir dan dilaporkan.
* **Browser Data & Cache Shield:** Mendeteksi proses *non-browser* atau *unsigned* yang mencoba mengakses folder sensitif/cache browser (`Chrome`, `Edge`, `Firefox` — seperti `Login Data`, `Cookies`, `Local State`) untuk mencegah pencurian data oleh *infostealer*, serta menyediakan opsi pembersihan cache sensitif berkala.
* **Quarantine Vault:** File terdeteksi tidak langsung dihapus permanen, melainkan dipindahkan ke folder karantina terisolasi agar bisa di-*restore* jika terjadi *false positive*.
* **Security Incident Report:** Halaman/log terpusat yang merekam setiap pemblokiran (nama proses, command line, path asal, target yang diakses, dan tindakan yang diambil).

### 4.3 Background Process & Startup Monitor
* Daftar proses aktif lengkap dengan: `PID`, `Name`, `CPU %`, `RAM`, `Path`, status **Digital Signature** (`Signed` / `Unsigned`), dan koneksi jaringan aktif (`Local/Remote IP:Port`).
* **Indikator Anomali:** Menandai proses yang `Unsigned`, berjalan dari direktori sementara (`Temp`/`AppData`), atau membuka koneksi keluar mencurigakan.
* **Startup & Scheduled Task Auditor:** Melihat dan menonaktifkan program di *Registry Run* / *Startup Folder* / *Task Scheduler*.

### 4.4 Firewall & Connection Control
* Memantau koneksi keluar/masuk per proses menggunakan Windows API (`GetExtendedTcpTable` / `GetExtendedUdpTable`).
* Menambah/menghapus aturan blokir IP, port, atau executable melalui **Windows Defender Firewall API** (`INetFwPolicy2`).
* Daftar *whitelist* aplikasi tepercaya agar tidak mengganggu aktivitas normal.

### 4.5 Storage Analyzer & Safe Junk Cleaner
* Analisis kategori sampah aman: Windows Temp, User Temp, Browser Cache, Windows Update Cache, Recycle Bin, dan file log lama.
* **Wajib Dry-Run (Preview):** Menampilkan daftar kategori, jumlah file, dan total ukuran sebelum eksekusi hapus.
* **Large File Finder:** Menemukan file berukuran besar (mis. `> 500 MB`) di folder pilihan lengkap dengan tombol **Delete** langsung yang tetap dilindungi *safe-list*.

### 4.6 Browser Shield, USB Guard, Privacy & Activity History (v0.2.0)
* **Browser & Extension Shield:** Memindai ekstensi Chrome/Edge dengan izin sensitif (`cookies`, `webRequest`, `<all_urls>`, `clipboardRead`, `nativeMessaging`) dan pembersihan cepat cache browser.
* **DNS & Hosts Guard:** Inspeksi file `hosts` Windows dan preset DNS anti-phishing (`1.1.1.2` Cloudflare / `9.9.9.9` Quad9).
* **USB & Drive Guard:** Memeriksa drive eksternal untuk `autorun.inf`, shortcut `.lnk` mencurigakan, dan executable di root drive.
* **Windows Privacy Toggles:** Toggle aman di `HKCU` (*Advertising ID*, *Bing Start Search*, *UWP Background Apps*, *Tailored Experiences*).
* **Ransomware Burst Guard & Native Toast:** Deteksi ekstensi ransomware / modifikasi massal di `Documents` & `Desktop` dengan notifikasi Windows native.
* **Activity History & Export:** Riwayat `scan_history` lengkap dengan ekspor laporan CSV/JSON.

---

## 5. Di Luar Ruang Lingkup v1 (Non-Goals)
* Kernel-mode NDIS/Minifilter driver (`.sys`) — ditunda karena membutuhkan *EV Code Signing Certificate*.
* Dukungan macOS, Linux, atau Android (fokus Windows terlebih dahulu).
* Cloud sync akun pengguna atau fitur berlangganan (*subscription*).

---

## 6. Kriteria Keberhasilan MVP
* Aplikasi berjalan stabil di Windows 10/11 dengan konsumsi RAM idle di bawah 20 MB.
* Seluruh 4 modul inti berfungsi end-to-end tanpa merusak file sistem atau memblokir koneksi esensial Windows.
* Setiap aksi destruktif (hapus file / blokir proses / karantina) memiliki konfirmasi atau mekanisme *undo/restore*.
