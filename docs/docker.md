# Docker Usage — ClearGuard

## Catatan Penting: Aplikasi Native Windows vs Docker
**ClearGuard adalah aplikasi desktop native Windows** (menggunakan Win32/COM API, WebView2, Windows Defender Firewall, dan akses langsung ke proses/filesystem Windows).  

Oleh karena itu, **aplikasi utama ClearGuard tidak dijalankan di dalam container Docker Linux**, karena container Linux tidak memiliki kernel Windows, Registry, maupun Windows Firewall API.

---

## Kapan Docker Digunakan di Proyek Ini?
Docker hanya digunakan secara opsional untuk:
1. **CI Linting & Frontend Check** (menjalankan `npm run check`, `svelte-check`, formatting, dan audit dependensi di lingkungan yang konsisten).
2. **Threat-Feed / Hash-Sync Service (Opsional di Masa Depan):** Jika nanti ClearGuard memiliki server eksternal untuk mendistribusikan pembaruan *YARA rules* dan *SHA-256 signature database*.

---

## Contoh Dockerfile untuk CI / Frontend & Docs Check

```dockerfile
FROM node:20-alpine

WORKDIR /app
COPY package*.json ./
RUN npm ci

COPY . .
CMD ["npm", "run", "check"]
```

Menjalankan pengecekan lokal via Docker:
```bash
docker build -t clearguard-ci .
docker run --rm clearguard-ci
```

> Untuk kompilasi binary `clearguard.exe` dan pengujian fitur OS (Firewall, Process Monitor, Cleaner), selalu gunakan runner **Windows native** (lokal atau `windows-latest` di GitHub Actions).
