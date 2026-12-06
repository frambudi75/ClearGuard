# Flowcharts — ClearGuard

Dokumen ini memetakan alur kerja utama untuk empat modul inti ClearGuard.

---

## 1. Alur Antimalware Scan & Quarantine

```mermaid
flowchart TD
    A["User pilih Quick / Custom Scan"] --> B["Rust Scanner kumpulkan daftar file"]
    B --> C{"File ada di Whitelist?"}
    C -- Ya --> D["Lewati file"]
    C -- Tidak --> E["Hitung SHA-256 & evaluasi YARA-X"]
    E --> F{"Terdeteksi Ancaman?"}
    F -- Tidak --> G["Catat sebagai aman, lanjut file berikutnya"]
    F -- Ya --> H["Tandai ancaman & kirim event ke UI"]
    D --> I{"Masih ada file?"}
    G --> I
    H --> I
    I -- Ya --> C
    I -- Tidak --> J["Simpan ringkasan ke SQLite scan_history"]
    J --> K["User review hasil di UI"]
    K --> L{"Pilih Karantina?"}
    L -- Ya --> M["Enkripsi & pindahkan ke Quarantine Vault (.cgq)"]
    M --> N["Catat metadata ke quarantine_items"]
    L -- Tidak --> O["Tambahkan ke Whitelist atau abaikan"]
```

---

## 2. Alur Deteksi Proses Background Mencurigakan

```mermaid
flowchart TD
    A["Monitor aktif di UI"] --> B["Ambil daftar proses aktif (PID, Path, CPU, RAM)"]
    B --> C["Cek koneksi TCP/UDP aktif per PID"]
    C --> D["Verifikasi Digital Signature (WinVerifyTrust)"]
    D --> E{"Unsigned ATAU jalan dari Temp/AppData?"}
    E -- Tidak --> F["Tandai Normal"]
    E -- Ya --> G{"Ada di process_whitelist?"}
    G -- Ya --> F
    G -- Tidak --> H["Tandai Suspicious / Needs Review"]
    H --> I["User pilih aksi di UI"]
    I --> J["Kill Process (kecuali proses inti OS)"]
    I --> K["Block di Firewall"]
    I --> L["Scan Binary / Whitelist"]
```

---

## 3. Alur Firewall Rule Management

```mermaid
flowchart TD
    A["User klik Block App / IP / Port"] --> B["Validasi input & cek bukan proses kritis Windows"]
    B --> C{"Aplikasi punya hak Admin?"}
    C -- Tidak --> D["Minta elevasi UAC / jalankan via Helper"]
    C -- Ya --> E["Terapkan rule ke Windows Firewall (INetFwPolicy2)"]
    D --> E
    E --> F{"Berhasil diterapkan OS?"}
    F -- Ya --> G["Simpan rule ke SQLite firewall_rules"]
    F -- Tidak --> H["Tampilkan error spesifik ke UI"]
    G --> I["Perbarui daftar rule aktif di UI"]
```

---

## 4. Alur Storage Cleaner (Mandatory Dry-Run)

```mermaid
flowchart TD
    A["User pilih kategori sampah"] --> B["Jalankan Dry-Run Scan"]
    B --> C["Filter terhadap cleaner_whitelist & path terlarang"]
    C --> D["Tampilkan preview jumlah file & total ukuran ke UI"]
    D --> E{"User klik Clean Now?"}
    E -- Tidak --> F["Batal tanpa menghapus apa pun"]
    E -- Ya --> G["Hapus file yang lolos filter secara aman"]
    G --> H["Catat file terkunci/gagal jika sedang dipakai OS"]
    H --> I["Simpan bytes_reclaimed ke scan_history"]
    I --> J["Tampilkan ringkasan ruang yang berhasil dibebaskan"]
```

---

## 5. Alur Real-Time Guard (Download, CMD Phishing & Browser Cache Shield)

```mermaid
flowchart TD
    A["Event Sistem: File Baru di Downloads/Temp ATAU Proses Baru Muncul"] --> B{"Jenis Event?"}
    B -- File Executable/Script Baru --> C["Scan SHA-256 + YARA-X + Signature"]
    C --> D{"Berbahaya / Unsigned Mencurigakan?"}
    D -- Ya --> E["Karantina / Blokir Eksekusi"]

    B -- Proses CMD / PowerShell / MSHTA --> F["Inspeksi Command Line Arguments"]
    F --> G{"Ada pola URL Phishing / Encoded Payload / LOLBins?"}
    G -- Ya --> H["Suspend / Kill Proses & Blokir Koneksi"]

    B -- Proses Non-Browser di Folder Cache/Profil Browser --> I{"Proses ada di Whitelist?"}
    I -- Tidak --> H

    E --> J["Simpan ke security_incidents & Kirim Desktop Notification + Report"]
    H --> J
    D -- Tidak --> K["Aman, tidak ada aksi"]
    G -- Tidak --> K
    I -- Ya --> K
```
