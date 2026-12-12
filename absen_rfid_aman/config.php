<?php
// =====================================================================
//  config.php  (versi hardened)
//  Mitigasi: SQL Injection, Brute Force, ARP Spoofing/MITM
// =====================================================================
date_default_timezone_set('Asia/Jakarta');

// ---- Jangan bocorkan detail error ke client (information disclosure) ----
ini_set('display_errors', '0');
ini_set('log_errors', '1');
error_reporting(E_ALL);

require __DIR__ . '/secrets.php';   // DB_USER, DB_PASS, ADMIN_USER, ADMIN_PASS_HASH, DEVICES

define('DB_HOST', 'localhost');
define('DB_NAME', 'rfid_absen');

// Set false HANYA selama lab belum punya TLS. Produksi: true.
define('REQUIRE_HTTPS', true);

// Kebijakan anti brute force
define('LOGIN_MAKS_IP',     5);    // percobaan per jendela per IP
define('LOGIN_JENDELA',     300);  // detik
define('LOGIN_KUNCI_DASAR', 60);   // detik, berlipat 2x tiap pengulangan (maks 900)
define('LOGIN_MAKS_AKUN',   20);   // percobaan per akun dari SEMUA IP (lawan brute force terdistribusi)
define('API_MAKS_GAGAL',    10);   // request tidak valid per IP per jendela
define('API_JENDELA',       60);
define('API_KUNCI_DASAR',   120);

// Kebijakan anti replay / MITM
define('TOLERANSI_WAKTU', 60);     // detik selisih jam ESP32 vs server yang diterima
define('JEDA_TAP_DETIK',  30);     // minimal jeda masuk -> pulang

// ---------- Error handler global: pesan generik ke client, detail ke log ----------
set_exception_handler(function (Throwable $e) {
    error_log('[absen-rfid] ' . get_class($e) . ': ' . $e->getMessage() . ' @ ' . $e->getFile() . ':' . $e->getLine());
    if (!headers_sent()) http_response_code(500);
    echo 'ERR|Kesalahan server|';
});

// ---------- Koneksi DB: prepared statement NATIF (bukan emulasi) ----------
try {
    $pdo = new PDO(
        'mysql:host=' . DB_HOST . ';dbname=' . DB_NAME . ';charset=utf8mb4',
        DB_USER, DB_PASS,
        [
            PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES   => false,   // query & data dikirim terpisah ke MySQL
        ]
    );
} catch (PDOException $e) {
    error_log('[absen-rfid] DB connect: ' . $e->getMessage());
    http_response_code(500);
    exit('ERR|Kesalahan server|');
}

// =====================================================================
//  Utilitas umum
// =====================================================================
function ipKlien(): string {
    // Hanya REMOTE_ADDR. Header X-Forwarded-For bisa dipalsukan penyerang.
    return substr($_SERVER['REMOTE_ADDR'] ?? '0.0.0.0', 0, 45);
}
function esc($s): string { return htmlspecialchars((string)$s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); }

function adaHttps(): bool {
    return (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || (int)($_SERVER['SERVER_PORT'] ?? 0) === 443;
}
// PREVENTIF ARP Spoofing: paksa kanal terenkripsi (TLS)
function paksaHttps(bool $api): void {
    if (!REQUIRE_HTTPS || adaHttps()) return;
    if ($api) { http_response_code(426); exit('ERR|HTTPS wajib|'); }
    $host = preg_replace('/[^A-Za-z0-9.\-:\[\]]/', '', $_SERVER['SERVER_NAME'] ?? 'localhost');
    header('Location: https://' . $host . ($_SERVER['REQUEST_URI'] ?? '/'), true, 301);
    exit;
}

// ---------- Validasi input (whitelist, bukan blacklist) ----------
function inputTeks($v, int $maks): string {
    $v = trim((string)$v);
    $v = preg_replace('/[\x00-\x1F\x7F]/u', '', $v) ?? '';
    return mb_substr($v, 0, $maks);
}
function inputId($v): int {
    $n = filter_var($v, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
    return $n === false ? 0 : (int)$n;
}
function inputTanggal($v, string $default): string {
    $v = (string)$v;
    $d = DateTime::createFromFormat('!Y-m-d', $v);
    return ($d && $d->format('Y-m-d') === $v) ? $v : $default;
}
function uidValid(string $uid): bool {   // UID RC522: 4/7/10 byte = 8/14/20 hex
    return (bool)preg_match('/^(?:[0-9A-F]{8}|[0-9A-F]{14}|[0-9A-F]{20})$/', $uid);
}

// =====================================================================
//  Log keamanan (DETEKSI)
// =====================================================================
function catatLog(PDO $pdo, string $jenis, string $detail = ''): void {
    try {
        $detail = mb_substr(preg_replace('/[\x00-\x1F\x7F]/u', ' ', $detail) ?? '', 0, 255);
        $pdo->prepare('INSERT INTO log_keamanan (waktu, jenis, ip, detail) VALUES (?,?,?,?)')
            ->execute([date('Y-m-d H:i:s'), substr($jenis, 0, 30), ipKlien(), $detail]);
    } catch (Throwable $e) {
        error_log('[absen-rfid] gagal menulis log: ' . $e->getMessage());
    }
}

// Catat hanya bila belum ada log sejenis dari IP yang sama dalam $detik terakhir
function catatLogSekali(PDO $pdo, string $jenis, string $detail, int $detik = 60): void {
    $st = $pdo->prepare('SELECT 1 FROM log_keamanan WHERE jenis = ? AND ip = ? AND waktu > ? LIMIT 1');
    $st->execute([$jenis, ipKlien(), date('Y-m-d H:i:s', time() - $detik)]);
    if (!$st->fetchColumn()) catatLog($pdo, $jenis, $detail);
}

// =====================================================================
//  ANTI BRUTE FORCE: rate limit ATOMIK di database
//  - Slot percobaan dipesan SEBELUM kredensial diperiksa, di dalam transaksi
//    dengan SELECT ... FOR UPDATE -> serangan paralel (Hydra -t 16) tidak
//    bisa lolos lewat race condition.
//  - Penguncian bertingkat: durasi berlipat dua tiap pengulangan (maks 15 menit).
//  Return: 0 = boleh lanjut (slot terpakai); >0 = sisa detik terkunci.
// =====================================================================
function rlPakai(PDO $pdo, string $kunci, int $maks, int $jendela, int $durasiDasar): int {
    $now = time();
    if (random_int(1, 100) === 1) {   // buang baris lama agar tabel tidak membengkak
        $pdo->prepare('DELETE FROM rate_limit WHERE terakhir < ? AND kunci_sampai < ?')->execute([$now - 86400, $now]);
    }
    $pdo->beginTransaction();
    try {
        $pdo->prepare('INSERT IGNORE INTO rate_limit (kunci, gagal, level, kunci_sampai, terakhir) VALUES (?,0,0,0,?)')
            ->execute([$kunci, $now]);
        $st = $pdo->prepare('SELECT gagal, level, kunci_sampai, terakhir FROM rate_limit WHERE kunci = ? FOR UPDATE');
        $st->execute([$kunci]);
        $r = $st->fetch();

        if ((int)$r['kunci_sampai'] > $now) {
            $pdo->commit();
            return (int)$r['kunci_sampai'] - $now;
        }

        $gagal = (int)$r['gagal'];
        $level = (int)$r['level'];
        $idle  = $now - (int)$r['terakhir'];
        if ($idle > $jendela) $gagal = 0;
        if ($idle > 3600)     $level = 0;

        $gagal++;
        $sampai = 0;
        if ($gagal >= $maks) {                       // percobaan terakhir yang diizinkan -> kunci berikutnya
            $sampai = $now + min($durasiDasar * (2 ** $level), 900);
            $level  = min($level + 1, 10);
            $gagal  = 0;
        }
        $pdo->prepare('UPDATE rate_limit SET gagal=?, level=?, kunci_sampai=?, terakhir=? WHERE kunci=?')
            ->execute([$gagal, $level, $sampai, $now, $kunci]);
        $pdo->commit();
        return 0;
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) $pdo->rollBack();
        throw $e;
    }
}
function rlReset(PDO $pdo, string $kunci): void {
    $pdo->prepare('DELETE FROM rate_limit WHERE kunci = ?')->execute([$kunci]);
}

// =====================================================================
//  ANTI ARP SPOOFING / MITM: HMAC-SHA256 + timestamp + nonce
//  Request  : sig = HMAC(secret, dev|uid|ts|nonce)           (secret tidak pernah dikirim)
//  Response : sig = HMAC(secret, nonce|STATUS|baris1|baris2) (terikat ke nonce request)
// =====================================================================
function hmacHex(string $secret, string $pesan): string {
    return hash_hmac('sha256', $pesan, $secret);
}

// =====================================================================
//  Sesi & CSRF (dashboard)
// =====================================================================
function mulaiSesiAman(): void {
    ini_set('session.use_strict_mode', '1');
    ini_set('session.use_only_cookies', '1');
    session_name('ABSENSID');
    session_set_cookie_params([
        'lifetime' => 0,
        'path'     => '/',
        'secure'   => adaHttps(),
        'httponly' => true,
        'samesite' => 'Strict',
    ]);
    session_start();
}
function csrfToken(): string {
    if (empty($_SESSION['csrf'])) $_SESSION['csrf'] = bin2hex(random_bytes(32));
    return $_SESSION['csrf'];
}
function csrfField(): string {
    return '<input type="hidden" name="csrf" value="' . esc(csrfToken()) . '">';
}
function csrfCek(): bool {
    $t = $_POST['csrf'] ?? '';
    return is_string($t) && !empty($_SESSION['csrf']) && hash_equals($_SESSION['csrf'], $t);
}

// ---------- Header keamanan + CSP dengan nonce ----------
function kirimHeaderAman(string $nonce): void {
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: DENY');
    header('Referrer-Policy: no-referrer');
    header('Permissions-Policy: camera=(), microphone=(), geolocation=()');
    header('Cache-Control: no-store');
    header("Content-Security-Policy: default-src 'self'; script-src 'self' 'nonce-$nonce'; "
         . "style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; "
         . "frame-ancestors 'none'; form-action 'self'; base-uri 'none'; object-src 'none'");
}
