# Engineering & Security Rules — ClearGuard

Dokumen ini berisi aturan wajib dalam pengembangan **ClearGuard** agar aplikasi tetap ringan, aman, dan bebas dari *bloat* maupun pola desain generik (*AI slop*).

---

## 1. Aturan Keamanan & Keselamatan Sistem
1. **Never Delete Directly on Malware Detection:**  
   File yang terdeteksi sebagai ancaman **wajib** dipindahkan ke **Quarantine Vault** terlebih dahulu (disertai metadata path asli & hash di SQLite). Penghapusan permanen hanya boleh dilakukan atas aksi eksplisit pengguna dari halaman Karantina.
2. **Mandatory Dry-Run & Safe-List pada Cleaner:**  
   * Storage Cleaner wajib menjalankan fase *scan/preview* sebelum menghapus file.
   * Direktori kritis sistem (`C:\Windows\System32`, `WinSxS`, `Program Files`, direktori proyek `.git`, dokumen pribadi user) **dilarang keras** masuk target hapus otomatis.
3. **Least Privilege Separation:**  
   * Proses UI berjalan dengan hak akses user standar.
   * Aksi yang membutuhkan hak Administrator (mengubah Windows Firewall rules, membersihkan cache sistem, karantina file sistem) harus melalui mekanisme elevasi terkontrol / *Windows Service* terpisah.
4. **Proteksi Proses Kritis Windows:**  
   ClearGuard tidak boleh mengizinkan user menghentikan (*kill*) atau memblokir proses inti OS (`System`, `csrss.exe`, `lsass.exe`, `wininit.exe`, `services.exe`, `svchost.exe` inti).

---

## 2. Aturan Performa (Lightweight First)
1. **Tray-First Memory Lifecycle:**  
   Saat jendela utama ditutup oleh user, aplikasi meminimalkan diri ke *System Tray* dan **menghancurkan (destroy) WebView window** agar RAM idle tetap di bawah `20 MB`.
2. **Non-Blocking UI:**  
   Seluruh operasi I/O berat (scanning direktori, hashing SHA-256, parsing koneksi, penghapusan file) wajib berjalan di *async thread/worker* Rust dan mengirim progres bertahap ke frontend via Tauri Events.
3. **Polling Hemat CPU:**  
   * Monitoring proses & jaringan hanya melakukan *polling* saat tab Monitor sedang aktif dibuka (interval default `2000 ms`), atau dengan interval lambat/event-driven saat di background.
   * Hindari alokasi memory berulang dalam loop monitoring.

---

## 3. Aturan UI/UX (Anti-AI-Slop)
1. **No Fake Metrics:** Dilarang menampilkan skor persentase keamanan palsu (seperti *"Your PC is 94% Secure"*). Tampilkan fakta terukur.
2. **No Visual Noise:** Tidak menggunakan gradient neon mencolok, animasi radar berlebihan, atau kartu statistik yang penuh badge dekoratif.
3. **Monospace untuk Data Teknis:** IP address, Port, PID, SHA-256 hash, path file, dan ukuran byte wajib menggunakan font `monospace` dengan `tabular-nums`.
4. **Minimal Confirmations, Maximum Clarity:** Konfirmasi hanya untuk aksi destruktif/berisiko, dengan pesan spesifik (nama file/proses dan dampaknya).

---

## 4. Aturan Kode (Rust & Svelte)
* **Rust:**
  * Dilarang menggunakan `.unwrap()` atau `.expect()` pada jalur produksi/runtime yang memproses input user atau I/O OS; gunakan `Result<T, AppError>` yang terstruktur.
  * Pisahkan modul berdasarkan domain: `scanner/`, `monitor/`, `firewall/`, `cleaner/`, `quarantine/`, `db/`.
* **Svelte / TypeScript:**
  * Strict TypeScript (`strict: true`), tidak boleh memakai `any` kecuali pada boundary yang belum bertipe dengan komentar alasan.
  * Gunakan *virtualized list* jika merender tabel di atas 200 baris (misal hasil scan file sampah atau daftar proses).
