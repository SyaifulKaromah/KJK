# Absen RFID ESP32 — Versi BASELINE (SENGAJA TIDAK AMAN)

> ⚠️ **PERINGATAN**: Paket ini sengaja dibuat rentan untuk kebutuhan
> penelitian/skripsi (rumusan masalah → eksperimen serangan → mitigasi).
> **Jangan** pernah memasangnya di server publik, jaringan produksi, atau
> jaringan yang terhubung ke internet. Jalankan hanya di laboratorium
> jaringan tertutup (isolated LAN / VLAN terpisah) yang memang disiapkan
> untuk pengujian, dan hanya terhadap sistem milik sendiri / yang sudah
> mendapat izin tertulis.

Paket ini adalah **pasangan "sebelum"** dari paket `absen_rfid_aman` (versi
hardened). Fiturnya sama persis (dashboard admin, endpoint ESP32, RFID
RC522), tetapi **seluruh mitigasi keamanan sengaja dihilangkan** supaya tiga
skenario serangan berikut benar-benar bisa diwujudkan sebagai bukti
rumusan masalah penelitian:

| # | Kerentanan | Lokasi | Dampak |
|---|---|---|---|
| 1 | SQL Injection | `index.php` (login, filter riwayat, tambah/hapus pengguna), `api.php` (parameter `uid`) | Bypass login, dump/ubah/hapus data lewat `UNION SELECT`, `OR 1=1`, dll. |
| 2 | Brute Force | Login dashboard (`index.php`), `api_key` statis di `api.php` | Tidak ada rate limit/lockout, password plaintext dibandingkan `==`, API key 4 digit bisa ditebak Hydra dalam hitungan detik |
| 3 | ARP Spoofing / MITM | Seluruh komunikasi ESP32 ↔ server (`api.php`) | HTTP polos tanpa TLS, tanpa HMAC, tanpa nonce → trafik bisa disadap (sniffing) dan `uid`+`api_key` diputar ulang (replay) oleh penyerang di LAN yang sama |
| 4 | Rogue Discovery Server (varian MITM tanpa perlu ARP Spoofing) | `server_discovery.py`, fungsi `cariServer()` di firmware | ESP32 broadcast UDP mencari IP server (`FIND_RFID_SERVER`) dan **mempercayai begitu saja balasan pertama** yang datang — tanpa device_id/nonce/tanda tangan. Siapa pun di jaringan yang sama bisa menjalankan listener serupa yang membalas lebih cepat dengan IP palsu, membajak seluruh trafik absensi tanpa perlu meracuni ARP sama sekali |

Daftar lengkap kerentanan dan baris kode penyebabnya ada di komentar
`// KERENTANAN ...` pada tiap file (`config.php`, `index.php`, `api.php`).

## Menjalankan (lab tertutup)

1. `mysql -u root -p < schema.sql` — membuat database `rfid_absen_rentan`,
   akun admin default `admin` / `admin123` (plaintext), dan akun DB
   `rfid_demo` dengan hak `ALL PRIVILEGES` (sengaja tidak least-privilege).
2. Taruh folder ini di document root server lab (mis. XAMPP/LAMP
   `htdocs/absen_rfid_rentan/`). Pastikan server **hanya** bisa diakses dari
   dalam jaringan lab (bukan 0.0.0.0 ke internet).
3. Buka `http://<ip-server-lab>/absen_rfid_rentan/` — login dengan
   `admin` / `admin123`, atau coba payload SQL Injection (lihat panduan
   eksperimen terpisah).
4. Jalankan `python server_discovery.py` di server (laptop/XAMPP) yang
   sama tempat `absen_rfid_rentan/` di-hosting. Skrip ini membuat ESP32
   tidak perlu IP server di-hardcode — tapi perhatikan: balasannya TIDAK
   ditandatangani (lihat kerentanan #4 di tabel atas).
5. (Opsional) Upload `firmware/absensi_esp32_rentan/absensi_esp32_rentan.ino`
   ke ESP32 setelah mengganti `WIFI_SSID` dan `WIFI_PASS` sesuai jaringan
   lab. Firmware ini **otomatis mencari IP server** lewat UDP broadcast ke
   `server_discovery.py` (tidak perlu `SERVER_URL` hardcode). `API_KEY` di
   firmware harus sama dengan `API_KEY` di `config.php` (`1234`).

## Alur penelitian yang disarankan

1. **Baseline (paket ini)** — jalankan sistem tanpa pengaman apa pun,
   buktikan ketiga serangan (SQLi, brute force, ARP spoofing/MITM) berhasil
   → inilah **rumusan masalah**.
2. **Serang** — ikuti `PANDUAN_PENGUJIAN_KEAMANAN.md` (terpisah) yang berisi
   langkah demi langkah dari Kali Linux: `sqlmap`, `Hydra`,
   `arpspoof`/`bettercap` + `Wireshark`, lengkap dengan slot tangkapan layar.
3. **Mitigasi** — ganti/jalankan paket `absen_rfid_aman` (lihat
   `README.md` di paket tersebut untuk detail mitigasi tiap kerentanan).
4. **Uji ulang** — ulangi persis skenario serangan yang sama terhadap
   `absen_rfid_aman`, buktikan serangan gagal/tertolak/tercatat di Log
   Keamanan → ini menjawab **tujuan penelitian** dan menjadi bahan
   bab Hasil & Pembahasan pada paper.

## Berkas

```
absen_rfid_rentan/
├── index.php              dashboard (SENGAJA: SQLi, tanpa CSRF, tanpa rate limit)
├── api.php                endpoint ESP32 (SENGAJA: SQLi, api_key statis, tanpa HMAC/nonce/HTTPS)
├── config.php             DB + api_key statis, error ditampilkan ke client
├── schema.sql             skema DB + akun admin plaintext + akun DB over-privileged
├── server_discovery.py    UDP discovery TANPA tanda tangan (rentan "rogue discovery")
├── assets/                Bootstrap & ikon (sama seperti versi aman)
└── firmware/absensi_esp32_rentan/
    └── absensi_esp32_rentan.ino   firmware HTTP polos, api_key statis, auto-discovery tanpa verifikasi
```
