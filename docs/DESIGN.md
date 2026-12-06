# UI/UX Design System — ClearGuard

Prinsip utama desain ClearGuard: **Tenang, Fungsional, Padat Informasi, dan Bebas AI Slop.**  
Terinspirasi oleh kejelasan visual *Linear*, *Mullvad VPN*, dan *Windows 11 Settings*.

---

## 1. Prinsip Desain Inti
1. **Jujur Secara Data (No Fake Scores):**  
   Tidak ada skor persentase keamanan palsu atau grafik radar hiasan. Status sistem dinyatakan secara eksplisit:
   * `Protected` — Tidak ada ancaman aktif & firewall aktif.
   * `Attention Needed` — Ada proses *unsigned* mencurigakan atau file terdeteksi.
   * `Scanning...` — Progres real-time dengan path file yang sedang dipindai.
2. **Hierarki Tanpa Kebisingan:**  
   Hindari kartu berwarna-warni dengan shadow tebal atau gradient neon. Gunakan border tipis (`1px solid`), kontras teks yang jelas, dan ruang bernapas (*whitespace*) yang konsisten.
3. **Kepadatan Data ala Desktop Utility:**  
   Tabel proses, koneksi jaringan, dan file sampah harus mudah dipindai mata dalam sekali lihat (*scannable*), mendukung pencarian cepat dan filter satu klik.

---

## 2. Palet Warna (Dark Mode Default + Light Mode)

### Dark Mode (Utama — Selaras dengan Logo ClearGuard)
| Token | Hex | Penggunaan |
| :--- | :--- | :--- |
| `--bg-canvas` | `#0B0F19` | Latar belakang utama aplikasi |
| `--bg-surface` | `#111827` | Sidebar, panel, dan kartu utama |
| `--bg-elevated` | `#1E293B` | Hover state, dropdown, modal |
| `--border-subtle` | `#1F2937` | Garis pemisah tipis (`1px`) |
| `--text-primary` | `#F8FAFC` | Judul & data utama |
| `--text-secondary` | `#94A3B8` | Label, metadata, timestamp |
| `--accent-primary` | `#10B981` | Status aman, tombol aksi utama, proteksi aktif |
| `--status-warn` | `#F59E0B` | Proses *unsigned* / perlu ditinjau |
| `--status-danger` | `#EF4444` | Malware terdeteksi, koneksi diblokir, aksi hapus |

---

## 3. Tipografi
* **UI Font:** `Inter` atau system font Windows (`Segoe UI Variable`) untuk label dan navigasi.
* **Technical / Monospace Font:** `JetBrains Mono` / `Cascadia Mono` / `Consolas` dengan `font-variant-numeric: tabular-nums` wajib digunakan untuk:
  * Alamat IP & Port (`192.168.1.14:443`)
  * `PID` proses
  * Ukuran file (`1.42 GB`)
  * SHA-256 hash & path direktori

---

## 4. Struktur Navigasi (5 Menu Inti)
Sidebar kiri berukuran tetap (`220px`), ringkas, dan dapat diakses dengan keyboard shortcut:
1. **Overview** — Status sistem aktual, ringkasan resource (CPU/RAM/Disk), dan tombol aksi cepat (*Quick Scan*, *Analyze Junk*).
2. **Malware Scan** — Pilihan *Quick Scan*, *Custom Folder Scan*, progres real-time, dan tab **Quarantine Vault**.
3. **Process & Network** — Tabel proses background aktif dengan filter *Suspicious / Unsigned*, koneksi IP/Port per proses, dan tab **Startup Items**.
4. **Firewall** — Daftar aturan blokir/izin aktif, log koneksi yang diblokir, dan tombol *Quick Block* per aplikasi/IP.
5. **Storage Cleaner** — Kategori sampah dengan checkbox, hasil *Dry-Run* (jumlah file & ukuran), serta *Large File Finder*.

Footer sidebar menampilkan versi aplikasi dan indikator status **Service / Admin Privilege**.
