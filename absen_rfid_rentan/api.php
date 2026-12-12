<?php
// =====================================================================
//  api.php — VERSI BASELINE (SENGAJA TIDAK AMAN) - endpoint untuk ESP32
//  Balasan sederhana: STATUS|baris1 LCD|baris2 LCD   (tanpa tanda tangan)
//
//  Kerentanan yang SENGAJA ditanam untuk baseline penelitian:
//   1. SQL Injection : $uid langsung di-concat ke query (tanpa prepared statement)
//   2. Brute Force    : API_KEY statis pendek, dibandingkan dengan '==' (bukan
//                       hash_equals -> rentan timing attack), tanpa rate limit
//   3. ARP Spoofing/MITM : HTTP polos (tanpa HTTPS wajib), tanpa HMAC,
//                       tanpa timestamp, tanpa nonce -> mudah disadap &
//                       di-replay oleh penyerang di jaringan LAN yang sama
// =====================================================================
require __DIR__ . '/config.php';

header('Content-Type: text/plain; charset=utf-8');

// Tidak ada paksaHttps() di sini sama sekali -> trafik ESP32<->server
// (termasuk uid dan api_key) mengalir sebagai HTTP plaintext.

// Tidak ada pembatasan metode/rate limit -> endpoint ini bisa dipanggil
// berkali-kali tanpa batas (brute force api_key / flood).

$uid = $_REQUEST['uid']     ?? '';
$key = $_REQUEST['api_key'] ?? '';

// KERENTANAN brute force: '==' bukan hash_equals(), dan API_KEY pendek +
// statis -> mudah ditebak/disadap, tidak ada lockout sama sekali.
if ($key != API_KEY) {
    http_response_code(401);
    // KERENTANAN: pesan error informatif, memudahkan penyerang tahu
    // bagian mana yang salah (bukan pesan generik).
    exit('ERR|API key salah|');
}

if ($uid === '') {
    exit('ERR|UID kosong|');
}

// KERENTANAN SQL Injection: $uid (dari request HTTP, bisa disadap/diubah
// via ARP Spoofing, atau dikirim langsung oleh penyerang) di-concat
// LANGSUNG ke query SQL, tanpa prepared statement dan tanpa whitelist regex.
// Contoh payload demonstrasi:
//   uid = ABCD1234' UNION SELECT username,password,1,1 FROM admin -- 
$sql  = "SELECT id, nama FROM users WHERE uid = '$uid'";
$res  = $pdo->query($sql);
$user = $res ? $res->fetch(PDO::FETCH_ASSOC) : false;

$now     = date('Y-m-d H:i:s');
$tanggal = date('Y-m-d');
$jam     = date('H:i:s');

$pdo->query("UPDATE scan_terakhir SET uid='$uid', waktu='$now' WHERE id=1");

if (!$user) {
    exit('TIDAK_DIKENAL|Belum Terdaftar|' . substr($uid, 0, 16));
}

$nama = substr($user['nama'], 0, 16);
$id   = (int)$user['id'];   // id boleh di-cast, tapi uid di atas tidak difilter

// ---------- Absensi: TIDAK atomik (tanpa UNIQUE constraint di baseline),
// berpotensi duplikat/race condition saat dua request datang bersamaan ----------
$cek = $pdo->query("SELECT id, jam_masuk, jam_pulang FROM absensi WHERE user_id=$id AND tanggal='$tanggal'")
            ->fetch(PDO::FETCH_ASSOC);

if (!$cek) {
    $pdo->query("INSERT INTO absensi (user_id, tanggal, jam_masuk) VALUES ($id, '$tanggal', '$jam')");
    exit('MASUK|' . $nama . '|Masuk ' . substr($jam, 0, 5));
}

if ($cek['jam_pulang'] === null) {
    $pdo->query("UPDATE absensi SET jam_pulang='$jam' WHERE id=" . (int)$cek['id']);
    exit('PULANG|' . $nama . '|Pulang ' . substr($jam, 0, 5));
}

exit('SELESAI|' . $nama . '|Absen lengkap');
