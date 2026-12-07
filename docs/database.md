# Database Schema — ClearGuard

ClearGuard menggunakan **SQLite** lokal yang disimpan di `%LOCALAPPDATA%\ClearGuard\clearguard.db` (mode `WAL` aktif untuk performa baca/tulis bersamaan).

---

## 1. Tabel Utama

### `scan_history`
Menyimpan riwayat pemindaian antimalware dan pembersihan penyimpanan.
```sql
CREATE TABLE IF NOT EXISTS scan_history (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_type       TEXT NOT NULL CHECK (scan_type IN ('quick', 'custom', 'full', 'cleaner')),
    target_path     TEXT,
    files_scanned   INTEGER NOT NULL DEFAULT 0,
    threats_found   INTEGER NOT NULL DEFAULT 0,
    bytes_reclaimed INTEGER NOT NULL DEFAULT 0,
    duration_ms     INTEGER NOT NULL DEFAULT 0,
    status          TEXT NOT NULL CHECK (status IN ('completed', 'cancelled', 'failed')),
    started_at      TEXT NOT NULL,
    finished_at     TEXT
);
```

### `quarantine_items`
Menyimpan metadata file yang diisolasi di Quarantine Vault agar bisa di-*restore* atau dihapus permanen.
```sql
CREATE TABLE IF NOT EXISTS quarantine_items (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    original_path   TEXT NOT NULL,
    vault_filename  TEXT NOT NULL UNIQUE,
    sha256_hash     TEXT NOT NULL,
    threat_name     TEXT NOT NULL,
    file_size       INTEGER NOT NULL,
    quarantined_at  TEXT NOT NULL,
    restored_at     TEXT
);
CREATE INDEX IF NOT EXISTS idx_quarantine_hash ON quarantine_items(sha256_hash);
```

### `firewall_rules`
Menyimpan aturan firewall yang dibuat melalui ClearGuard (tersinkronisasi dengan Windows Defender Firewall).
```sql
CREATE TABLE IF NOT EXISTS firewall_rules (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_name       TEXT NOT NULL UNIQUE,
    direction       TEXT NOT NULL CHECK (direction IN ('outbound', 'inbound')),
    action          TEXT NOT NULL CHECK (action IN ('block', 'allow')),
    program_path    TEXT,
    remote_ip       TEXT,
    remote_port     TEXT,
    protocol        TEXT DEFAULT 'ANY',
    enabled         INTEGER NOT NULL DEFAULT 1,
    created_at      TEXT NOT NULL
);
```

### `process_whitelist`
Daftar proses/executable tepercaya yang tidak akan ditandai sebagai mencurigakan oleh Process Monitor.
```sql
CREATE TABLE IF NOT EXISTS process_whitelist (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    executable_path TEXT NOT NULL UNIQUE,
    sha256_hash     TEXT,
    note            TEXT,
    added_at        TEXT NOT NULL
);
```

### `cleaner_whitelist`
Daftar path/folder yang dikecualikan dari pembersihan otomatis Storage Cleaner.
```sql
CREATE TABLE IF NOT EXISTS cleaner_whitelist (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    folder_path     TEXT NOT NULL UNIQUE,
    added_at        TEXT NOT NULL
);
```

### `app_settings`
Key-value store untuk preferensi aplikasi.
```sql
CREATE TABLE IF NOT EXISTS app_settings (
    key             TEXT PRIMARY KEY,
    value           TEXT NOT NULL,
    updated_at      TEXT NOT NULL
);
```

### `security_incidents`
Menyimpan laporan insiden keamanan saat ClearGuard memblokir file terunduh, skrip phishing CMD/PowerShell, atau akses mencurigakan ke profil/cache browser.
```sql
CREATE TABLE IF NOT EXISTS security_incidents (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_type   TEXT NOT NULL CHECK (incident_type IN ('malware_download', 'cmd_phishing', 'browser_shield', 'suspicious_process')),
    severity        TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    process_name    TEXT,
    pid             INTEGER,
    command_line    TEXT,
    target_path     TEXT,
    action_taken    TEXT NOT NULL CHECK (action_taken IN ('blocked', 'killed', 'quarantined', 'alerted')),
    details         TEXT NOT NULL,
    acknowledged    INTEGER NOT NULL DEFAULT 0,
    detected_at     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_incidents_detected ON security_incidents(detected_at DESC);
```

### `malware_signatures`
Menyimpan hash SHA-256 malware lokal (termasuk hasil sinkronisasi dari threat feed publik).
```sql
CREATE TABLE IF NOT EXISTS malware_signatures (
    sha256          TEXT PRIMARY KEY,
    label           TEXT NOT NULL,
    source          TEXT NOT NULL,
    added_at        TEXT NOT NULL
);
```

### `audit_logs`
Mencatat jejak audit untuk setiap aksi sensitif (karantina/restore AES-256-GCM, firewall, perubahan DNS, terminasi proses, dan pembersihan file).
```sql
CREATE TABLE IF NOT EXISTS audit_logs (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    action          TEXT NOT NULL,
    target          TEXT,
    details         TEXT NOT NULL,
    created_at      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC);
```

---

## 2. Pengaturan Default (`app_settings`)
* `minimize_to_tray`: `"true"`
* `theme`: `"dark"`
* `monitor_poll_ms`: `"2000"`
* `auto_quarantine`: `"false"` (default: tanya/tampilkan hasil scan ke user sebelum karantina)
