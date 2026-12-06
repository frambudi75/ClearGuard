# User Guide — ClearGuard

Selamat datang di **ClearGuard**, utilitas keamanan dan pemeliharaan ringan untuk Windows 10 & 11.

---

## 1. Memulai & Mode System Tray
* Setelah instalasi selesai, jalankan **ClearGuard**.
* Saat Anda menekan tombol tutup (`X`), ClearGuard **tidak benar-benar mati**—aplikasi akan beralih ke **System Tray** (pojok kanan bawah taskbar) dengan pemakaian RAM minimal.
* Klik ikon ClearGuard di System Tray kapan saja untuk membuka kembali dashboard. Untuk keluar sepenuhnya, klik kanan ikon tray lalu pilih **Quit ClearGuard**.

---

## 2. Memindai Malware (Antimalware Scan)
1. Buka menu **Malware Scan**.
2. Pilih mode pemindaian:
   * **Quick Scan:** Memeriksa folder yang paling sering menjadi target malware (`Temp`, `AppData`, `Downloads`, `Startup`).
   * **Custom Scan:** Pilih folder atau drive tertentu secara manual.
3. Jika ditemukan file mencurigakan, klik **Quarantine** untuk mengisolasi file secara aman.
4. **Salah deteksi (*False Positive*)?** Buka tab **Quarantine Vault**, pilih file terkait, lalu klik **Restore** untuk mengembalikannya ke lokasi semula.

---

## 3. Memeriksa Aplikasi Background Mencurigakan
1. Buka menu **Process & Network**.
2. Gunakan filter **Suspicious Only** untuk melihat proses yang:
   * Tidak memiliki tanda tangan digital (`Unsigned`),
   * Berjalan dari folder sementara (`Temp` / `AppData`), atau
   * Membuka koneksi jaringan keluar yang tidak biasa.
3. Dari setiap baris proses, Anda bisa memilih:
   * **Block in Firewall** — Memutus akses internet aplikasi tersebut.
   * **End Process** — Menghentikan proses yang tidak diinginkan.
   * **Trust / Whitelist** — Menandai aplikasi sebagai aman agar tidak muncul lagi sebagai peringatan.
4. Gunakan tab **Startup Items** untuk menonaktifkan program yang otomatis berjalan saat Windows menyala.

---

## 4. Mengelola Firewall
1. Buka menu **Firewall**.
2. Anda dapat membuat aturan baru untuk memblokir aplikasi (`.exe`), alamat IP, atau port tertentu baik untuk koneksi keluar (*Outbound*) maupun masuk (*Inbound*).
3. Aturan yang dibuat di ClearGuard langsung diterapkan ke **Windows Defender Firewall** dan dapat diaktifkan/dinonaktifkan kapan saja lewat tombol *toggle*.

> **Catatan:** Mengubah aturan firewall membutuhkan izin Administrator Windows (UAC).

---

## 5. Membersihkan Penyimpanan dengan Aman (Storage Cleaner)
1. Buka menu **Storage Cleaner**.
2. Centang kategori sampah yang ingin diperiksa (misalnya *User Temp*, *Windows Temp*, *Browser Cache*, *Recycle Bin*).
3. Klik **Analyze (Dry-Run)** terlebih dahulu—ClearGuard **tidak akan menghapus apa pun** pada tahap ini, melainkan hanya menghitung jumlah file dan total ruang yang bisa dihemat.
4. Periksa hasilnya, lalu klik **Clean Now** untuk membersihkan.
5. Gunakan fitur **Large File Finder** jika ingin mencari file berukuran besar dan klik **Delete** (dengan konfirmasi) untuk langsung menghapus file yang tidak lagi dibutuhkan.

---

## 6. Browser Shield, USB Guard, Privacy & Activity History
* **Browser Shield:** Klik **Scan Extensions** untuk memeriksa ekstensi Chrome/Edge yang meminta izin sensitif, atau **Clear Browser Cache**.
* **USB & Privacy:** Colokkan flashdisk lalu klik **Scan USB** untuk memeriksa `autorun.inf`/shortcut mencurigakan, serta atur toggle privasi Windows di tab **Privacy & Bloat**.
* **Activity History:** Lihat riwayat lengkap scan & pembersihan, lalu ekspor laporan ke **CSV** atau **JSON** (tersimpan di folder `Downloads`).
* **DNS & Settings:** Ubah DNS ke **Cloudflare Security (`1.1.1.2`)** / **Quad9 (`9.9.9.9`)**, periksa file `hosts`, kelola Whitelist, atau klik **Restart as Admin** bila diperlukan.
