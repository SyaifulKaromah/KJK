<?php
// =====================================================================
//  config.php — VERSI BASELINE (SENGAJA TIDAK AMAN)
//  Dipakai HANYA sebagai titik awal/rumusan masalah penelitian.
//  JANGAN dipasang di jaringan produksi atau jaringan yang terhubung
//  ke internet. Hanya untuk lab tertutup / isolated network.
// =====================================================================
date_default_timezone_set('Asia/Jakarta');

// KERENTANAN #1 (mendukung SQL Injection): error PHP & MySQL asli
// ditampilkan ke browser -> membocorkan struktur query/tabel ke penyerang.
ini_set('display_errors', '1');
ini_set('display_startup_errors', '1');
error_reporting(E_ALL);

// KERENTANAN #2 (kredensial tertanam di kode, bukan file terpisah/ENV,
// dan tanpa hashing untuk admin dashboard)
define('DB_HOST', 'localhost');
define('DB_NAME', 'rfid_absen_rentan');
define('DB_USER', 'rfid_demo');
define('DB_PASS', 'demo123');

// KERENTANAN #3: satu API key statis pendek, dikirim polos di tiap
// request ESP32->server, tanpa HMAC, tanpa timestamp, tanpa nonce.
// Mudah ditebak (brute force) DAN mudah disadap lalu diputar ulang
// (replay) oleh penyerang yang melakukan ARP Spoofing di jaringan LAN.
define('API_KEY', '1234');

// KERENTANAN #4: tidak ada penegakan HTTPS sama sekali -> seluruh
// trafik (termasuk password login & API_KEY) mengalir sebagai HTTP
// plaintext yang bisa disadap lewat ARP Spoofing / MITM.
// (tidak ada fungsi paksaHttps() di baseline ini)

// KERENTANAN #5: TIDAK ADA rate limiting / lockout sama sekali untuk
// percobaan login maupun request API -> brute force (mis. Hydra)
// bisa dicoba tanpa batas, secepat mungkin, dari satu atau banyak IP.

// ---------- Koneksi DB: PDO dengan emulasi prepare AKTIF (default) ----------
// Catatan: meski pakai PDO, baseline ini akan tetap menyusun sebagian
// query dengan PENGGABUNGAN STRING (lihat index.php/api.php), bukan
// placeholder, sehingga tetap rentan SQL Injection walau drivernya PDO.
try {
    $pdo = new PDO(
        'mysql:host=' . DB_HOST . ';dbname=' . DB_NAME . ';charset=utf8mb4',
        DB_USER, DB_PASS
    );
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
} catch (PDOException $e) {
    // KERENTANAN: pesan error asli (termasuk kredensial pada beberapa versi
    // driver) ditampilkan langsung ke client.
    die('Koneksi database gagal: ' . $e->getMessage());
}

function esc($s): string { return htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8'); }
