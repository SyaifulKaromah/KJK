<?php
// =====================================================================
//  api.php  (versi hardened) - endpoint untuk ESP32
//  Balasan : STATUS|baris1 LCD|baris2 LCD|SIGNATURE
//
//  Mitigasi yang diterapkan
//   - SQL Injection : validasi whitelist ketat + prepared statement native
//   - Brute Force   : rate limit atomik per IP; secret HMAC 256-bit (tak bisa ditebak)
//   - ARP Spoofing  : HTTPS wajib, tanda tangan HMAC, timestamp, nonce sekali pakai,
//                     respons ikut ditandatangani (server palsu tidak bisa menyamar)
// =====================================================================
require __DIR__ . '/config.php';

header('Content-Type: text/plain; charset=utf-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');

paksaHttps(true);

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    http_response_code(405);
    exit('ERR|Metode salah|');
}

// ---------- 1. Rate limit: pesan slot SEBELUM verifikasi (tahan serangan paralel) ----------
$ip   = ipKlien();
$kunciRl = 'api:ip:' . $ip;
$sisa = rlPakai($pdo, $kunciRl, API_MAKS_GAGAL, API_JENDELA, API_KUNCI_DASAR);
if ($sisa > 0) {
    http_response_code(429);
    header('Retry-After: ' . $sisa);
    exit('ERR|Terlalu sering|Tunggu ' . $sisa . ' dtk');
}

function tolak(PDO $pdo, int $kode, string $jenis, string $detail): void {
    catatLog($pdo, $jenis, $detail);
    http_response_code($kode);
    exit('ERR|Ditolak|');           // pesan generik: jangan beri petunjuk ke penyerang
}

// ---------- 2. Validasi format (whitelist) ----------
$dev   = $_POST['dev']   ?? '';
$uid   = $_POST['uid']   ?? '';
$ts    = $_POST['ts']    ?? '';
$nonce = $_POST['nonce'] ?? '';
$sig   = $_POST['sig']   ?? '';

if (!is_string($dev) || !is_string($uid) || !is_string($ts) || !is_string($nonce) || !is_string($sig)
    || !preg_match('/^[A-Za-z0-9_-]{1,32}$/', $dev)
    || !uidValid($uid)
    || !preg_match('/^\d{10}$/', $ts)
    || !preg_match('/^[0-9a-f]{32}$/', $nonce)
    || !preg_match('/^[0-9a-f]{64}$/', $sig)) {
    tolak($pdo, 400, 'api_format', 'format request tidak valid');
}

// ---------- 3. Verifikasi tanda tangan HMAC (waktu konstan) ----------
$devTerdaftar = array_key_exists($dev, DEVICES);
$secret   = $devTerdaftar ? DEVICES[$dev] : str_repeat('0', 64);   // tetap hitung agar waktu respons seragam
$expected = hmacHex($secret, "$dev|$uid|$ts|$nonce");
if (!$devTerdaftar || !hash_equals($expected, $sig)) {
    tolak($pdo, 401, 'api_sig_salah', 'dev=' . substr($dev, 0, 32));
}

// ---------- 4. Anti replay: jendela waktu + nonce sekali pakai ----------
if (abs(time() - (int)$ts) > TOLERANSI_WAKTU) {
    tolak($pdo, 401, 'api_waktu', "dev=$dev selisih=" . (time() - (int)$ts) . 's');
}
try {
    $pdo->prepare('INSERT INTO nonce_dipakai (nonce, waktu) VALUES (?, ?)')->execute([$nonce, time()]);
} catch (PDOException $e) {
    if ($e->getCode() === '23000') tolak($pdo, 409, 'api_replay', "dev=$dev nonce dipakai ulang");
    throw $e;
}
if (random_int(1, 50) === 1) {   // bersihkan nonce kedaluwarsa
    $pdo->prepare('DELETE FROM nonce_dipakai WHERE waktu < ?')->execute([time() - 3 * TOLERANSI_WAKTU]);
}

// Request sah -> kosongkan hitungan gagal untuk IP ini
rlReset($pdo, $kunciRl);

// ---------- Balasan bertanda tangan (terikat ke nonce request) ----------
function balas(string $status, string $b1, string $b2): void {
    global $nonce, $secret;
    $bersih = fn(string $s) => str_replace('|', ' ', $s);
    $isi = $status . '|' . $bersih($b1) . '|' . $bersih($b2);
    exit($isi . '|' . hmacHex($secret, $nonce . '|' . $isi));
}

$now     = date('Y-m-d H:i:s');
$tanggal = date('Y-m-d');
$jam     = date('H:i:s');

// UID terakhir (dipakai halaman Pengguna untuk daftar kartu baru) - hanya dari request sah
$pdo->prepare('UPDATE scan_terakhir SET uid = ?, waktu = ? WHERE id = 1')->execute([$uid, $now]);

$st = $pdo->prepare('SELECT id, nama FROM users WHERE uid = ?');
$st->execute([$uid]);
$user = $st->fetch();
if (!$user) balas('TIDAK_DIKENAL', 'Belum Terdaftar', substr($uid, 0, 16));

$nama = mb_substr($user['nama'], 0, 16);

// ---------- Absensi: atomik lewat UNIQUE(user_id, tanggal) ----------
try {
    $pdo->prepare('INSERT INTO absensi (user_id, tanggal, jam_masuk) VALUES (?,?,?)')
        ->execute([$user['id'], $tanggal, $jam]);
    balas('MASUK', $nama, 'Masuk ' . substr($jam, 0, 5));
} catch (PDOException $e) {
    if ($e->getCode() !== '23000') throw $e;     // selain duplikat -> error sungguhan
}

$st = $pdo->prepare('SELECT id, jam_masuk, jam_pulang FROM absensi WHERE user_id = ? AND tanggal = ?');
$st->execute([$user['id'], $tanggal]);
$abs = $st->fetch();

if ($abs && $abs['jam_pulang'] === null) {
    if (time() - strtotime("$tanggal {$abs['jam_masuk']}") < JEDA_TAP_DETIK) {
        balas('SUDAH', $nama, 'Sudah absen');
    }
    $u = $pdo->prepare('UPDATE absensi SET jam_pulang = ? WHERE id = ? AND jam_pulang IS NULL');
    $u->execute([$jam, $abs['id']]);
    if ($u->rowCount() === 1) balas('PULANG', $nama, 'Pulang ' . substr($jam, 0, 5));
}

balas('SELESAI', $nama, 'Absen lengkap');
