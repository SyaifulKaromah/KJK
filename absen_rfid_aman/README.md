# Absen RFID ESP32 — Versi Hardened

Fokus paket ini: **konsep serangan → mitigasi → preventif**, langsung dalam bentuk kode,
untuk tiga kategori yang diuji di paper (SQL Injection, Brute Force, ARP Spoofing/MITM).

## 1. SQL Injection

| | |
|---|---|
| **Serangan** | Payload SQL disisipkan lewat `uid` (api.php) atau field dashboard (`nama`, `nomor_induk`, dll). |
| **Mitigasi** | Semua query pakai `PDO::prepare()` dengan `PDO::ATTR_EMULATE_PREPARES => false` (`config.php`) — query dan data dikirim terpisah ke MySQL, bukan digabung jadi string. |
| **Preventif** | - Validasi *whitelist* sebelum data sampai ke query: `uidValid()`, `inputTeks()`, `inputId()`, `inputTanggal()` di `config.php`.<br>- Akun DB `rfid_app` dengan hak `SELECT/INSERT/UPDATE/DELETE` saja, bukan `root` (`schema.sql`) — *least privilege*, andai suatu titik tetap bisa diinjeksi, dampaknya tidak sampai `DROP`/`GRANT`.<br>- Pesan error asli tidak pernah dikirim ke client (`set_exception_handler`, pesan generik "Terjadi kesalahan pada server"), supaya penyerang tidak mendapat info struktur query dari pesan error. |

## 2. Brute Force Attack

| | |
|---|---|
| **Serangan** | Login dashboard (`index.php`) dan validasi `key`/`sig` di `api.php` dicoba berulang, termasuk paralel (Hydra `-t 16`) dan dari banyak IP (distributed). |
| **Mitigasi** | `rlPakai()` di `config.php`: rate limit **atomik** di database (`SELECT ... FOR UPDATE` dalam transaksi) — slot percobaan dipesan sebelum password diperiksa, sehingga request paralel tidak bisa lolos lewat race condition seperti pada file `lockout_*.json` versi lama. Penguncian berlipat dua tiap pengulangan (60s → 120s → … maks 15 menit). |
| **Preventif** | - Password admin memakai `password_hash`/`password_verify`, bukan `===` plaintext (`secrets.php`, buat hash lewat perintah di `secrets.example.php`).<br>- Dua lapis limit: per-IP **dan** per-akun (`login:akun:admin`) — menahan brute force terdistribusi dari banyak IP.<br>- `usleep(random_int(...))` di tiap login gagal, waktu respons admin/bukan-admin dibuat seragam (tidak membocorkan username lewat timing).<br>- `session_regenerate_id(true)` + cookie `HttpOnly`, `Secure`, `SameSite=Strict` (cegah session fixation/hijacking).<br>- Endpoint API (`api.php`) memakai secret HMAC 256-bit per perangkat (`DEVICES`), bukan satu `API_KEY` statis yang pendek — ruang tebak praktis tak terjangkau brute force, dan tetap dilindungi rate limit `API_MAKS_GAGAL`.<br>- Halaman **Log Keamanan** di dashboard mencatat tiap login gagal/terkunci untuk deteksi dini. |

## 3. ARP Spoofing / MITM

| | |
|---|---|
| **Serangan** | Penyerang di LAN membelokkan traffic ESP32↔server (arpspoof), menyadap `uid`+`key` (replay) dan/atau membalas dengan data palsu ke ESP32. |
| **Mitigasi (kode)** | - **HTTPS wajib** (`paksaHttps()`): bila belum TLS, request ditolak (API) atau dialihkan paksa (dashboard) — isi traffic tak terbaca meski berhasil disadap.<br>- **HMAC-SHA256** pada tiap request `api.php` (`sig = HMAC(secret, dev\|uid\|ts\|nonce)`) — penyerang yang hanya menyadap traffic tidak tahu secret, tidak bisa memalsukan request baru.<br>- **Nonce sekali pakai** (`nonce_dipakai`, UNIQUE) + jendela waktu `TOLERANSI_WAKTU` — traffic hasil sadap tidak bisa **diputar ulang** (replay).<br>- **Respons server juga ditandatangani**, terikat ke nonce request (`balas()` di `api.php`, diverifikasi firmware) — MITM yang mencoba membalas dengan data palsu ke ESP32 akan tertolak oleh LCD sendiri ("RESPONS PALSU!").<br>- **Discovery server (`server_discovery.py`) ditandatangani** juga — mencegah "rogue discovery": penyerang yang membalas duluan dengan IP server palsu akan ditolak ESP32 karena tanda tangannya tidak cocok. |
| **Preventif (infrastruktur, di luar kode)** | - Sertifikat server di-*pin* di firmware (`setCACert`) agar ESP32 hanya percaya server asli, bukan sembarang HTTPS.<br>- Dynamic ARP Inspection (DAI) di switch terkelola + VLAN terpisah untuk IoT, bila tersedia.<br>- Rotasi `DEVICE_SECRET` secara berkala dan segera jika perangkat hilang/dicuri; aktifkan Flash Encryption + Secure Boot ESP32 agar secret tidak bisa diekstrak dari firmware. |

## Menjalankan

1. `mysql -u root -p < schema.sql` — ganti dulu `GANTI_PASSWORD_DB_KUAT` di file ini.
2. `cp secrets.example.php secrets.php`, isi `DB_PASS` (sama dengan langkah 1), buat hash admin:
   `php -r "echo password_hash('PasswordKuatAnda', PASSWORD_DEFAULT);"`, dan buat secret perangkat:
   `openssl rand -hex 32` → isi ke `DEVICES['ESP32-01']`.
3. Taruh seluruh folder ini di document root (mis. `htdocs/rfid/`). **Idealnya** `secrets.php` dipindah
   ke luar `htdocs` dan path `require` di `config.php` disesuaikan.
4. Aktifkan HTTPS (sertifikat self-signed untuk LAN tertutup cukup) sebelum set `REQUIRE_HTTPS` ke `true`
   di `config.php`. Untuk uji coba cepat tanpa TLS dulu, boleh sementara `false` — tapi HMAC/nonce
   tetap aktif sehingga replay tetap tercegah walau belum HTTPS.
5. `cp firmware/absensi_esp32/secrets.h.example firmware/absensi_esp32/secrets.h`, isi SSID/password
   WiFi dan `DEVICE_SECRET` yang **sama persis** dengan langkah 2, lalu upload ke ESP32.
6. Jalankan `server_discovery.py` dengan environment variable `RFID_DEVICE_SECRETS` berisi secret yang sama
   (lihat contoh perintah di dalam file).

## Berkas

```
absen_rfid_aman/
├── index.php              dashboard (CSRF, rate limit, CSP, log keamanan)
├── api.php                endpoint ESP32 (HMAC + anti replay + rate limit)
├── config.php             DB, sesi, rate limit atomik, helper HMAC & log
├── secrets.example.php    contoh kredensial — salin jadi secrets.php
├── schema.sql             skema DB + tabel keamanan baru + akun DB least-privilege
├── .htaccess              blokir akses langsung ke file sensitif, header keamanan
├── server_discovery.py    UDP discovery bertanda tangan (anti rogue server)
├── assets/                Bootstrap & ikon di-host lokal (tanpa CDN)
└── firmware/absensi_esp32/
    ├── absensi_esp32.ino      firmware referensi (HMAC, nonce, verifikasi respons)
    └── secrets.h.example      salin jadi secrets.h
```
