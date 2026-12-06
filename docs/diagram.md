# System Diagrams — ClearGuard

---

## 1. Diagram Arsitektur Komponen

```mermaid
flowchart LR
    subgraph UI["Presentation Layer (WebView2)"]
        Svelte["Svelte 5 + Tailwind CSS"]
    end

    subgraph Core["Core Engine (Rust / Tauri v2)"]
        IPC["Tauri IPC Commands & Events"]
        Tray["System Tray Manager"]
        Scan["Scanner & YARA-X"]
        Mon["Process & Net Monitor"]
        FW["Firewall Manager"]
        Clean["Safe Cleaner"]
        Quar["Quarantine Vault"]
    end

    subgraph OS["Windows OS & Local Storage"]
        WinAPI["Win32 / COM APIs (INetFwPolicy2, WinVerifyTrust)"]
        FS["Windows File System"]
        DB["SQLite (clearguard.db)"]
    end

    Svelte <--> IPC
    IPC --> Tray
    IPC --> Scan
    IPC --> Mon
    IPC --> FW
    IPC --> Clean
    IPC --> Quar

    Scan --> FS
    Clean --> FS
    Quar --> FS
    Mon --> WinAPI
    FW --> WinAPI
    Scan --> DB
    Quar --> DB
    FW --> DB
```

---

## 2. Sequence Diagram: Tray-First Window Lifecycle

```mermaid
sequenceDiagram
    participant User
    participant Tray as Rust System Tray
    participant Win as WebView2 Window
    participant Core as Rust Background Core

    User->>Tray: Launch ClearGuard (--minimized)
    Tray->>Core: Inisialisasi SQLite & Tray Icon (< 20 MB RAM)
    Note over Win: WebView2 belum dibuat (0 MB)

    User->>Tray: Klik ikon ClearGuard di Tray
    Tray->>Win: Build & Show WebviewWindow
    Win->>Core: invoke("get_system_overview")
    Core-->>Win: Status sistem & resource

    User->>Win: Klik tombol Close (X)
    Win->>Tray: Intercept CloseRequested
    Tray->>Win: window.destroy()
    Note over Tray,Core: RAM kembali turun ke < 20 MB
```

---

## 3. Sequence Diagram: Elevated Action (Firewall Block)

```mermaid
sequenceDiagram
    participant UI as Svelte UI
    participant Core as Rust Core (Standard User)
    participant Helper as Elevated Helper / UAC
    participant WinFW as Windows Firewall API

    UI->>Core: invoke("add_firewall_rule", rule)
    Core->>Core: Validasi bukan proses sistem kritis
    alt Sudah berjalan sebagai Admin
        Core->>WinFW: Tambah rule via INetFwPolicy2
        WinFW-->>Core: OK
    else User standar
        Core->>Helper: Trigger UAC Elevation dengan payload rule
        Helper->>WinFW: Tambah rule via INetFwPolicy2
        WinFW-->>Helper: OK
        Helper-->>Core: Sukses
    end
    Core-->>UI: Simpan ke SQLite & return RuleCreated
```
