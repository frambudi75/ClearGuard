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

## 4. Struktur Navigasi (`v0.5.3`)
Sidebar kiri berukuran tetap (`220px`) dengan komponen halaman tetap ter-mount (*state-preserving* saat pindah menu):
1. **Overview** — Status sistem aktual, metrik CPU/RAM/Disk real-time (polling 2 detik), toggle real-time guards + auto-start, dan Security Incident Report (dengan tombol *Kill PID* untuk alert).
2. **Malware Scan** — *Quick/Custom/Full Scan*, tombol **Update Signatures**, daftar ancaman (*Ignore* / *Quarantine*), dan tab **Quarantine Vault** (AES-256-GCM).
3. **Process & Network** — Tabel proses background (*Signed`/`Unsigned*), koneksi TCP + *Block IP*, dan **Startup Items** (dengan tombol *Disable/Enable* + UAC *on-demand* untuk `HKLM`).
4. **Firewall** — Daftar aturan blokir/izin Windows Defender Firewall.
5. **Storage Cleaner** — *Dry-Run* kategori Disk Cleanup + toggle **Auto-Clean Weekly** + *Large File Finder* dengan tombol **Delete** langsung.
6. **Browser Shield** — Audit izin sensitif ekstensi Chrome/Edge dan pembersihan cache browser.
7. **USB & Privacy** — Scan drive eksternal/flashdisk dan toggle privasi Windows (`HKCU`).
8. **Optimizer** — *Trim Idle RAM*, *Top Heavy Apps*, *Flush DNS*, *Power Plan Switcher*, dan toggle animasi/transparansi.
9. **Activity History** — Riwayat scan/pembersihan lengkap dengan ekspor **CSV / JSON**.
10. **DNS & Settings** — Tampilan **Active DNS**, DNS anti-phishing, inspeksi file `hosts`, Whitelist Manager, dan **Restart as Admin**.
11. **About** — Info versi `v0.5.3`, fitur inti, **Check for Updates** (GitHub Releases dengan verifikasi SHA-256 wajib), dan informasi developer.

Footer sidebar menampilkan versi aplikasi dan indikator status **Service / Admin Privilege**.
