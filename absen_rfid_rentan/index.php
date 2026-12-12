<?php
// =====================================================================
//  index.php — VERSI BASELINE (SENGAJA TIDAK AMAN) - dashboard admin
//  Kerentanan yang SENGAJA ditanam untuk baseline penelitian:
//   1. SQL Injection pada form login (query disusun dengan string concat)
//   2. SQL Injection pada filter riwayat (parameter GET langsung ke query)
//   3. Brute force: tanpa rate limit, tanpa lockout, password dibandingkan
//      polos (plaintext) dengan '==', tanpa delay
//   4. Tanpa CSRF token pada form manapun
//   5. Tanpa HTTPS, cookie sesi tanpa HttpOnly/Secure/SameSite eksplisit
// =====================================================================
require __DIR__ . '/config.php';
session_start();

function tgl($d) { return $d ? date('d-m-Y', strtotime($d)) : '-'; }
function jam($j) { return $j ? substr($j, 0, 5) : '-'; }

function head($title) { ?>
<!doctype html>
<html lang="id">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title><?= $title ?> - Absen RFID (BASELINE - TIDAK AMAN)</title>
<link href="assets/bootstrap.min.css" rel="stylesheet">
<link href="assets/bootstrap-icons.min.css" rel="stylesheet">
<style>
  body{background:#fff5f5;font-family:'Segoe UI',system-ui,sans-serif}
  .topbar{background:#b91c1c;color:#fff}
  .warn{background:#fee2e2;border:1px solid #fecaca;color:#991b1b;padding:.5rem 1rem;border-radius:.5rem;font-size:.85rem}
  .login-wrap{min-height:100vh;display:grid;place-items:center;background:#b91c1c}
</style>
</head>
<body>
<?php }
function foot() { ?>
<script src="assets/bootstrap.bundle.min.js"></script>
</body></html>
<?php }

// ---------- LOGOUT ----------
if (isset($_GET['logout'])) {
    session_destroy();
    header('Location: index.php'); exit;
}

$err = '';

// ---------- LOGIN (SENGAJA RENTAN SQL INJECTION) ----------
// Contoh payload demonstrasi (skenario penelitian):
//   username: admin' -- 
//   username: ' OR '1'='1
if (isset($_POST['login'])) {
    $user = $_POST['user'] ?? '';
    $pass = $_POST['pass'] ?? '';

    // KERENTANAN SQLi: input dimasukkan langsung ke string query (concat),
    // TANPA prepared statement, TANPA validasi whitelist.
    $sql = "SELECT * FROM admin WHERE username = '$user' AND password = '$pass'";
    $res = $pdo->query($sql);          // query() langsung, bukan prepare()
    $row = $res ? $res->fetch(PDO::FETCH_ASSOC) : false;

    // KERENTANAN brute force: tidak ada hitungan percobaan gagal, tidak ada
    // penguncian akun/IP, tidak ada delay, password dibandingkan plaintext.
    if ($row) {
        $_SESSION['admin'] = true;
        $_SESSION['user']  = $row['username'];
        header('Location: index.php'); exit;
    } else {
        $err = 'Username atau password salah';
    }
}

// ---------- Halaman login ----------
if (empty($_SESSION['admin'])) {
    head('Login'); ?>
    <div class="login-wrap">
      <div style="width:360px">
        <div class="warn mb-2"><i class="bi bi-exclamation-triangle"></i>
          BASELINE PENELITIAN — form ini SENGAJA rentan SQL Injection & Brute Force.
          Jangan pernah dipasang di luar lab tertutup.</div>
        <form method="post" class="card p-4">
          <div class="text-center mb-3">
            <i class="bi bi-credit-card-2-front-fill text-danger" style="font-size:3rem"></i>
            <h4 class="fw-bold mb-0">Absen RFID</h4><small class="text-muted">[BASELINE - TIDAK AMAN]</small>
          </div>
          <?php if ($err): ?><div class="alert alert-danger py-2"><?= esc($err) ?></div><?php endif; ?>
          <input name="user" class="form-control mb-2" placeholder="Username" autofocus>
          <input name="pass" type="password" class="form-control mb-3" placeholder="Password">
          <button name="login" value="1" class="btn btn-danger w-100">Masuk</button>
        </form>
      </div>
    </div>
    <?php foot(); exit;
}

// ---------- DATA HELPER ----------
$today = date('Y-m-d');
function barisHariIni($pdo, $today) {
    $st = $pdo->query("SELECT u.nama,u.nomor_induk,u.kelompok,a.jam_masuk,a.jam_pulang
        FROM absensi a JOIN users u ON u.id=a.user_id WHERE a.tanggal='$today'
        ORDER BY COALESCE(a.jam_pulang,a.jam_masuk) DESC");
    $html = '';
    foreach ($st as $r) {
        $badge = $r['jam_pulang'] ? '<span class="badge text-bg-secondary">Pulang</span>' : '<span class="badge text-bg-success">Hadir</span>';
        $html .= '<tr><td>' . $r['nama'] . '</td><td>' . $r['nomor_induk'] . '</td><td>' . $r['kelompok'] .
                 '</td><td>' . jam($r['jam_masuk']) . '</td><td>' . jam($r['jam_pulang']) . '</td><td>' . $badge . '</td></tr>';
    }
    return $html ?: '<tr><td colspan="6" class="text-center text-muted py-4">Belum ada yang absen hari ini</td></tr>';
}

// ---------- AKSI: tambah pengguna (tanpa CSRF, tanpa validasi whitelist) ----------
$flash = '';
if (isset($_POST['aksi']) && $_POST['aksi'] === 'simpan_user') {
    $uid  = $_POST['uid']  ?? '';
    $nama = $_POST['nama'] ?? '';
    $ni   = $_POST['nomor_induk'] ?? '';
    $kel  = $_POST['kelompok'] ?? '';
    // KERENTANAN SQLi: concat langsung, field bebas dari web bisa berisi payload
    $pdo->query("INSERT INTO users (uid,nama,nomor_induk,kelompok) VALUES ('$uid','$nama','$ni','$kel')");
    $flash = 'Data pengguna disimpan';
}
if (isset($_POST['aksi']) && $_POST['aksi'] === 'hapus_user') {
    $id = $_POST['id'] ?? '0';
    // KERENTANAN SQLi: ID dari form langsung di-concat
    $pdo->query("DELETE FROM users WHERE id = $id");
    $flash = 'Pengguna dihapus';
}

// ---------- Halaman (tanpa whitelist ketat) ----------
$page = $_GET['page'] ?? 'dashboard';

// ---------- Filter riwayat (SENGAJA RENTAN SQL INJECTION) ----------
// Contoh payload demonstrasi:
//   dari = 2024-01-01' UNION SELECT username,password,1,1,1,1,1 FROM admin -- 
$dari   = $_GET['dari']   ?? date('Y-m-01');
$sampai = $_GET['sampai'] ?? $today;

function ambilRiwayat($pdo, $dari, $sampai) {
    // KERENTANAN SQLi: $dari dan $sampai (dari $_GET) langsung di-concat ke query
    $sql = "SELECT a.id,a.tanggal,a.jam_masuk,a.jam_pulang,u.nama,u.nomor_induk,u.kelompok,u.uid
            FROM absensi a JOIN users u ON u.id=a.user_id
            WHERE a.tanggal BETWEEN '$dari' AND '$sampai'
            ORDER BY a.tanggal DESC";
    return $pdo->query($sql)->fetchAll(PDO::FETCH_ASSOC);
}

head(ucfirst($page)); ?>
<nav class="topbar shadow-sm">
  <div class="container py-2 d-flex flex-wrap align-items-center gap-3">
    <span class="fs-5 fw-bold"><i class="bi bi-credit-card-2-front-fill me-2"></i>Absen RFID [BASELINE]</span>
    <div class="nav">
      <a class="nav-link text-white" href="index.php">Dashboard</a>
      <a class="nav-link text-white" href="?page=pengguna">Pengguna</a>
      <a class="nav-link text-white" href="?page=riwayat">Riwayat</a>
    </div>
    <div class="ms-auto"><a href="?logout=1" class="btn btn-sm btn-light">Keluar</a></div>
  </div>
</nav>
<div class="container py-4">
  <div class="warn mb-3"><i class="bi bi-exclamation-triangle"></i> Halaman ini BASELINE penelitian, sengaja tanpa prepared statement / CSRF / rate limit.</div>
  <?php if ($flash): ?><div class="alert alert-success"><?= $flash ?></div><?php endif; ?>

<?php if ($page === 'dashboard'): ?>
  <h4 class="fw-bold mb-3">Absensi Hari Ini <small class="text-muted fs-6"><?= tgl($today) ?></small></h4>
  <div class="card"><div class="table-responsive"><table class="table table-hover align-middle mb-0">
    <thead><tr><th>Nama</th><th>Nomor Induk</th><th>Kelompok</th><th>Masuk</th><th>Pulang</th><th>Status</th></tr></thead>
    <tbody><?= barisHariIni($pdo, $today) ?></tbody></table></div></div>

<?php elseif ($page === 'pengguna'):
  $users = $pdo->query('SELECT * FROM users ORDER BY nama')->fetchAll(PDO::FETCH_ASSOC); ?>
  <h4 class="fw-bold mb-3">Manajemen Pengguna</h4>
  <form method="post" class="card p-3 mb-3 row g-2">
    <input type="hidden" name="aksi" value="simpan_user">
    <div class="col-md-2"><input name="uid" class="form-control" placeholder="UID Kartu"></div>
    <div class="col-md-3"><input name="nama" class="form-control" placeholder="Nama"></div>
    <div class="col-md-2"><input name="nomor_induk" class="form-control" placeholder="Nomor Induk"></div>
    <div class="col-md-2"><input name="kelompok" class="form-control" placeholder="Kelompok"></div>
    <div class="col-md-2"><button class="btn btn-danger w-100">Simpan</button></div>
  </form>
  <div class="card"><div class="table-responsive"><table class="table table-hover align-middle mb-0">
    <thead><tr><th>#</th><th>Nama</th><th>Nomor Induk</th><th>Kelompok</th><th>UID</th><th class="text-end">Aksi</th></tr></thead><tbody>
    <?php foreach ($users as $i => $u): ?>
      <tr><td><?= $i+1 ?></td><td><?= $u['nama'] ?></td><td><?= $u['nomor_induk'] ?></td><td><?= $u['kelompok'] ?></td><td><?= $u['uid'] ?></td>
        <td class="text-end"><form method="post" class="d-inline">
          <input type="hidden" name="aksi" value="hapus_user"><input type="hidden" name="id" value="<?= $u['id'] ?>">
          <button class="btn btn-sm btn-outline-danger">Hapus</button></form></td></tr>
    <?php endforeach; ?>
  </tbody></table></div></div>

<?php elseif ($page === 'riwayat'):
  $rows = ambilRiwayat($pdo, $dari, $sampai); ?>
  <h4 class="fw-bold mb-3">Riwayat Absensi</h4>
  <form class="card p-3 mb-3 row g-2 align-items-end">
    <input type="hidden" name="page" value="riwayat">
    <div class="col-md-4"><label class="form-label small">Dari</label><input name="dari" value="<?= $dari ?>" class="form-control"></div>
    <div class="col-md-4"><label class="form-label small">Sampai</label><input name="sampai" value="<?= $sampai ?>" class="form-control"></div>
    <div class="col-md-4"><button class="btn btn-danger w-100">Filter</button></div>
  </form>
  <div class="card"><div class="table-responsive"><table class="table table-hover align-middle mb-0">
    <thead><tr><th>Tanggal</th><th>Nama</th><th>Nomor Induk</th><th>Kelompok</th><th>Masuk</th><th>Pulang</th></tr></thead><tbody>
    <?php foreach ($rows as $r): ?>
      <tr><td><?= tgl($r['tanggal']) ?></td><td><?= $r['nama'] ?></td><td><?= $r['nomor_induk'] ?></td>
        <td><?= $r['kelompok'] ?></td><td><?= jam($r['jam_masuk']) ?></td><td><?= jam($r['jam_pulang']) ?></td></tr>
    <?php endforeach; ?>
  </tbody></table></div></div>
<?php endif; ?>
</div>
<?php foot(); ?>
