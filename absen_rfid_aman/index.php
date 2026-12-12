<?php
// =====================================================================
//  index.php  (versi hardened) - dashboard admin
//  SQLi        : validasi whitelist + prepared statement native, tanpa bocor error DB
//  Brute force : password_hash, rate limit atomik per-IP & per-akun, delay acak,
//                session_regenerate_id, cookie HttpOnly/SameSite/Secure
//  Tambahan    : CSRF token, CSP dengan nonce, aset lokal (tanpa CDN), CSV injection guard,
//                halaman Log Keamanan sebagai bukti deteksi serangan
// =====================================================================
require __DIR__ . '/config.php';
paksaHttps(false);
mulaiSesiAman();

$NONCE = base64_encode(random_bytes(16));
kirimHeaderAman($NONCE);

function tgl($d) { return $d ? date('d-m-Y', strtotime($d)) : '-'; }
function jam($j) { return $j ? substr($j, 0, 5) : '-'; }
// PREVENTIF CSV/Formula injection: awali sel berbahaya dengan tanda petik
function csvAman($v): string {
    $v = (string)$v;
    return ($v !== '' && strpbrk($v[0], "=+-@\t\r") !== false) ? "'" . $v : $v;
}

function head($title) { global $NONCE; ?>
<!doctype html>
<html lang="id" data-bs-theme="light">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title><?= esc($title) ?> - Absen RFID</title>
<link href="assets/bootstrap.min.css" rel="stylesheet">
<link href="assets/bootstrap-icons.min.css" rel="stylesheet">
<style>
  body{background:#f1f4f9;font-family:'Segoe UI',system-ui,sans-serif}
  .topbar{background:linear-gradient(135deg,#4f46e5,#7c3aed);color:#fff}
  .topbar .nav-link{color:#e0e7ff;border-radius:.6rem;padding:.5rem 1rem}
  .topbar .nav-link:hover,.topbar .nav-link.active{background:rgba(255,255,255,.18);color:#fff}
  .stat{border:0;border-radius:1rem;color:#fff;box-shadow:0 8px 20px rgba(0,0,0,.08)}
  .stat .bi{font-size:2.4rem;opacity:.35}
  .g1{background:linear-gradient(135deg,#6366f1,#8b5cf6)}
  .g2{background:linear-gradient(135deg,#10b981,#34d399)}
  .g3{background:linear-gradient(135deg,#f59e0b,#fbbf24)}
  .g4{background:linear-gradient(135deg,#0ea5e9,#38bdf8)}
  .cardx{border:0;border-radius:1rem;box-shadow:0 4px 16px rgba(0,0,0,.06)}
  .table thead th{background:#f8fafc;font-size:.8rem;text-transform:uppercase;letter-spacing:.04em;color:#64748b}
  .uid{font-family:Consolas,monospace;background:#eef2ff;color:#4338ca;padding:.15rem .5rem;border-radius:.4rem}
  .login-wrap{min-height:100vh;display:grid;place-items:center;background:linear-gradient(135deg,#4f46e5,#7c3aed)}
</style>
</head>
<body>
<?php }
function foot() { global $NONCE; ?>
<script src="assets/bootstrap.bundle.min.js"></script>
</body></html>
<?php }

// ---------- Validasi sesi (idle 30 menit, absolut 8 jam, terikat User-Agent) ----------
function sesiValid(bool $perbaruiAktif): bool {
    if (empty($_SESSION['admin'])) return false;
    $now = time();
    if ($now - (int)($_SESSION['waktu_login'] ?? 0) > 28800) return false;
    if ($now - (int)($_SESSION['aktif_terakhir'] ?? 0) > 1800) return false;
    if (!hash_equals((string)($_SESSION['ua'] ?? ''), hash('sha256', $_SERVER['HTTP_USER_AGENT'] ?? ''))) return false;
    if ($perbaruiAktif) $_SESSION['aktif_terakhir'] = $now;
    return true;
}
function keluar(): void {
    $_SESSION = [];
    $p = session_get_cookie_params();
    setcookie(session_name(), '', ['expires' => time() - 42000, 'path' => $p['path'],
        'secure' => $p['secure'], 'httponly' => true, 'samesite' => 'Strict']);
    session_destroy();
}

$ajax = isset($_GET['ajax']);
$err  = '';

// ---------- LOGOUT (POST + CSRF, bukan GET) ----------
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['logout'])) {
    if (csrfCek()) keluar();
    header('Location: index.php'); exit;
}

// ---------- LOGIN ----------
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['login'])) {
    if (!csrfCek()) {
        $err = 'Formulir kedaluwarsa, muat ulang halaman lalu coba lagi.';
    } else {
        $user = inputTeks($_POST['user'] ?? '', 64);
        $pass = substr((string)($_POST['pass'] ?? ''), 0, 200);   // batasi panjang (cegah DoS hashing)
        $ip   = ipKlien();
        $adalahAdmin = hash_equals(ADMIN_USER, $user);

        // Lapis 1: per IP.  Lapis 2: per akun dari semua IP (brute force terdistribusi).
        $kunciIp   = 'login:ip:' . $ip;
        $kunciAkun = $adalahAdmin ? 'login:akun:admin' : 'login:akun:lain';
        $sisa = rlPakai($pdo, $kunciIp, LOGIN_MAKS_IP, LOGIN_JENDELA, LOGIN_KUNCI_DASAR);
        if ($sisa === 0) $sisa = rlPakai($pdo, $kunciAkun, LOGIN_MAKS_AKUN, 900, 120);

        if ($sisa > 0) {
            $err = "Terlalu banyak percobaan gagal. Coba lagi dalam {$sisa} detik.";
            catatLogSekali($pdo, 'login_terkunci', 'sisa ' . $sisa . 's user=' . $user, 60);
        } else {
            // Selalu jalankan KEDUANYA agar waktu respons tidak membocorkan username
            $okPass = password_verify($pass, ADMIN_PASS_HASH);
            if ($adalahAdmin && $okPass) {
                rlReset($pdo, $kunciIp);
                rlReset($pdo, 'login:akun:admin');
                session_regenerate_id(true);                 // cegah session fixation
                $_SESSION['admin']          = true;
                $_SESSION['waktu_login']    = time();
                $_SESSION['aktif_terakhir'] = time();
                $_SESSION['ua']             = hash('sha256', $_SERVER['HTTP_USER_AGENT'] ?? '');
                unset($_SESSION['csrf']);                    // token baru untuk sesi baru
                catatLog($pdo, 'login_ok', 'user=' . $user);
                header('Location: index.php'); exit;
            }
            usleep(random_int(200000, 400000));              // perlambat tebakan beruntun
            catatLog($pdo, 'login_gagal', 'user=' . $user);
            $err = 'Username atau password salah';
        }
    }
}

// ---------- Belum login ----------
if (!sesiValid(!$ajax)) {
    if ($ajax) { http_response_code(401); exit; }
    head('Login'); ?>
    <div class="login-wrap">
      <form method="post" class="card cardx p-4" style="width:340px" autocomplete="off">
        <?= csrfField() ?>
        <div class="text-center mb-3">
          <i class="bi bi-credit-card-2-front-fill text-primary" style="font-size:3rem"></i>
          <h4 class="fw-bold mb-0">Absen RFID</h4><small class="text-muted">Masuk ke dashboard admin</small>
        </div>
        <?php if ($err): ?><div class="alert alert-danger py-2"><?= esc($err) ?></div><?php endif; ?>
        <input name="user" class="form-control mb-2" placeholder="Username" maxlength="64" required autofocus>
        <input name="pass" type="password" class="form-control mb-3" placeholder="Password" maxlength="200" required>
        <button name="login" value="1" class="btn btn-primary w-100">Masuk</button>
      </form>
    </div>
    <?php foot(); exit;
}

// ---------- DATA HELPER ----------
$today = date('Y-m-d');

function barisHariIni($pdo, $today) {
    $st = $pdo->prepare("SELECT u.nama,u.nomor_induk,u.kelompok,a.jam_masuk,a.jam_pulang
        FROM absensi a JOIN users u ON u.id=a.user_id WHERE a.tanggal=?
        ORDER BY COALESCE(a.jam_pulang,a.jam_masuk) DESC");
    $st->execute([$today]);
    $html = '';
    foreach ($st as $r) {
        $badge = $r['jam_pulang'] ? '<span class="badge text-bg-secondary">Pulang</span>' : '<span class="badge text-bg-success">Hadir</span>';
        $html .= '<tr><td class="fw-semibold">' . esc($r['nama']) . '</td><td>' . esc($r['nomor_induk']) . '</td><td>' . esc($r['kelompok']) .
                 '</td><td>' . jam($r['jam_masuk']) . '</td><td>' . jam($r['jam_pulang']) . '</td><td>' . $badge . '</td></tr>';
    }
    return $html ?: '<tr><td colspan="6" class="text-center text-muted py-4">Belum ada yang absen hari ini</td></tr>';
}
function statistik($pdo, $today) {
    $total = (int)$pdo->query('SELECT COUNT(*) FROM users')->fetchColumn();
    $st = $pdo->prepare('SELECT COUNT(*), SUM(jam_pulang IS NOT NULL) FROM absensi WHERE tanggal=?');
    $st->execute([$today]);
    [$hadir, $pulang] = $st->fetch(PDO::FETCH_NUM);
    return ['total' => $total, 'hadir' => (int)$hadir, 'pulang' => (int)$pulang, 'belum' => max(0, $total - (int)$hadir)];
}

// ---------- AJAX (hanya GET, hanya baca) ----------
if ($ajax) {
    header('Content-Type: application/json; charset=utf-8');
    if (($_GET['ajax'] ?? '') === 'last') {
        echo json_encode($pdo->query('SELECT uid, waktu FROM scan_terakhir WHERE id=1')->fetch() ?: new stdClass);
    } else {
        echo json_encode(['rows' => barisHariIni($pdo, $today)] + statistik($pdo, $today));
    }
    exit;
}

// ---------- Halaman (whitelist) ----------
$HALAMAN = ['dashboard', 'pengguna', 'riwayat', 'keamanan'];
$page = in_array($_GET['page'] ?? 'dashboard', $HALAMAN, true) ? ($_GET['page'] ?? 'dashboard') : 'dashboard';

// ---------- Filter riwayat (divalidasi ketat) ----------
$dari   = inputTanggal($_GET['dari']   ?? '', date('Y-m-01'));
$sampai = inputTanggal($_GET['sampai'] ?? '', $today);
if ($dari > $sampai) [$dari, $sampai] = [$sampai, $dari];
if (strtotime($sampai) - strtotime($dari) > 366 * 86400) $dari = date('Y-m-d', strtotime($sampai . ' -366 days'));
$filterUser = inputId($_GET['uid_filter'] ?? 0);

// ---------- AKSI POST (CRUD) - wajib CSRF ----------
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $aksi  = $_POST['aksi'] ?? '';
    $flash = ['success', 'Berhasil'];
    try {
        if (!csrfCek()) throw new RuntimeException('Token keamanan tidak valid. Muat ulang halaman.');

        if ($aksi === 'simpan_user') {
            $uid = strtoupper(preg_replace('/[^0-9A-Fa-f]/', '', (string)($_POST['uid'] ?? '')));
            if (!uidValid($uid)) throw new RuntimeException('UID harus 8, 14, atau 20 karakter heksadesimal');
            $nama = inputTeks($_POST['nama'] ?? '', 100);
            if ($nama === '') throw new RuntimeException('Nama wajib diisi');
            $ni  = inputTeks($_POST['nomor_induk'] ?? '', 30);
            if ($ni !== '' && !preg_match('/^[\p{L}\p{N} .\/\-]+$/u', $ni)) throw new RuntimeException('Nomor induk mengandung karakter tidak valid');
            $kel = inputTeks($_POST['kelompok'] ?? '', 50);
            $id  = inputId($_POST['id'] ?? 0);
            if ($id > 0) {
                $pdo->prepare('UPDATE users SET uid=?,nama=?,nomor_induk=?,kelompok=? WHERE id=?')->execute([$uid, $nama, $ni, $kel, $id]);
            } else {
                $pdo->prepare('INSERT INTO users (uid,nama,nomor_induk,kelompok) VALUES (?,?,?,?)')->execute([$uid, $nama, $ni, $kel]);
            }
            catatLog($pdo, 'admin_user', ($id > 0 ? 'ubah' : 'tambah') . ' uid=' . $uid);
            $flash = ['success', 'Data pengguna disimpan'];
        } elseif ($aksi === 'hapus_user') {
            $id = inputId($_POST['id'] ?? 0);
            if ($id === 0) throw new RuntimeException('ID tidak valid');
            $pdo->prepare('DELETE FROM users WHERE id=?')->execute([$id]);
            catatLog($pdo, 'admin_hapus', 'user id=' . $id);
            $flash = ['success', 'Pengguna dihapus beserta riwayat absennya'];
        } elseif ($aksi === 'hapus_absen') {
            $id = inputId($_POST['id'] ?? 0);
            if ($id === 0) throw new RuntimeException('ID tidak valid');
            $pdo->prepare('DELETE FROM absensi WHERE id=?')->execute([$id]);
            catatLog($pdo, 'admin_hapus', 'absensi id=' . $id);
            $flash = ['success', 'Catatan absen dihapus'];
        } else {
            throw new RuntimeException('Aksi tidak dikenal');
        }
    } catch (PDOException $e) {
        if ($e->getCode() === '23000') {
            $flash = ['danger', 'UID kartu sudah terdaftar'];
        } else {
            error_log('[absen-rfid] ' . $e->getMessage());
            $flash = ['danger', 'Terjadi kesalahan pada server'];   // detail hanya di log server
        }
    } catch (RuntimeException $e) {
        $flash = ['danger', $e->getMessage()];                       // pesan buatan sendiri, aman ditampilkan
    }
    $_SESSION['flash'] = $flash;
    $q = ['page' => $page];
    if ($page === 'riwayat') $q += ['dari' => $dari, 'sampai' => $sampai, 'uid_filter' => $filterUser];
    header('Location: index.php?' . http_build_query($q));
    exit;
}
$flash = $_SESSION['flash'] ?? null; unset($_SESSION['flash']);

function ambilRiwayat($pdo, $dari, $sampai, $filterUser) {
    $sql = 'SELECT a.id,a.tanggal,a.jam_masuk,a.jam_pulang,u.nama,u.nomor_induk,u.kelompok,u.uid
            FROM absensi a JOIN users u ON u.id=a.user_id WHERE a.tanggal BETWEEN ? AND ?';
    $p = [$dari, $sampai];
    if ($filterUser) { $sql .= ' AND u.id=?'; $p[] = $filterUser; }
    $st = $pdo->prepare($sql . ' ORDER BY a.tanggal DESC, a.jam_masuk DESC LIMIT 5000');
    $st->execute($p);
    return $st->fetchAll();
}
if ($page === 'riwayat' && isset($_GET['export'])) {
    header('Content-Type: text/csv; charset=utf-8');
    header('Content-Disposition: attachment; filename="absensi_' . $dari . '_' . $sampai . '.csv"');
    $o = fopen('php://output', 'w');
    fputcsv($o, ['Tanggal', 'Nama', 'Nomor Induk', 'Kelompok', 'UID', 'Jam Masuk', 'Jam Pulang'], ',', '"', '');
    foreach (ambilRiwayat($pdo, $dari, $sampai, $filterUser) as $r)
        fputcsv($o, [$r['tanggal'], csvAman($r['nama']), csvAman($r['nomor_induk']), csvAman($r['kelompok']),
                     $r['uid'], $r['jam_masuk'], $r['jam_pulang']], ',', '"', '');
    exit;
}

// ---------- TAMPILAN ----------
head(ucfirst($page)); ?>
<nav class="topbar shadow-sm">
  <div class="container py-2 d-flex flex-wrap align-items-center gap-3">
    <span class="fs-5 fw-bold"><i class="bi bi-credit-card-2-front-fill me-2"></i>Absen RFID</span>
    <div class="nav">
      <a class="nav-link <?= $page === 'dashboard' ? 'active' : '' ?>" href="index.php"><i class="bi bi-speedometer2 me-1"></i>Dashboard</a>
      <a class="nav-link <?= $page === 'pengguna' ? 'active' : '' ?>" href="?page=pengguna"><i class="bi bi-people me-1"></i>Pengguna</a>
      <a class="nav-link <?= $page === 'riwayat' ? 'active' : '' ?>" href="?page=riwayat"><i class="bi bi-clock-history me-1"></i>Riwayat</a>
      <a class="nav-link <?= $page === 'keamanan' ? 'active' : '' ?>" href="?page=keamanan"><i class="bi bi-shield-lock me-1"></i>Log Keamanan</a>
    </div>
    <div class="ms-auto d-flex align-items-center gap-3">
      <span id="jam" class="fw-semibold"></span>
      <form method="post" class="d-inline"><?= csrfField() ?>
        <button name="logout" value="1" class="btn btn-sm btn-light"><i class="bi bi-box-arrow-right"></i> Keluar</button></form>
    </div>
  </div>
</nav>

<div class="container py-4">
<?php if ($flash): ?>
  <div class="alert alert-<?= $flash[0] === 'success' ? 'success' : 'danger' ?> alert-dismissible fade show"><?= esc($flash[1]) ?><button class="btn-close" data-bs-dismiss="alert"></button></div>
<?php endif; ?>

<?php if ($page === 'dashboard'): $s = statistik($pdo, $today); ?>
  <h4 class="fw-bold mb-3">Absensi Hari Ini <small class="text-muted fs-6"><?= tgl($today) ?></small></h4>
  <div class="row g-3 mb-4">
    <?php foreach ([['g1', 'people-fill', 'Total Pengguna', 'total'], ['g2', 'check-circle-fill', 'Sudah Hadir', 'hadir'],
                    ['g3', 'hourglass-split', 'Belum Hadir', 'belum'], ['g4', 'box-arrow-right', 'Sudah Pulang', 'pulang']] as [$g, $ic, $lb, $k]): ?>
      <div class="col-6 col-lg-3"><div class="card stat <?= $g ?> p-3"><div class="d-flex justify-content-between align-items-center">
        <div><div class="small opacity-75"><?= $lb ?></div><div class="fs-2 fw-bold" id="s_<?= $k ?>"><?= (int)$s[$k] ?></div></div>
        <i class="bi bi-<?= $ic ?>"></i></div></div></div>
    <?php endforeach; ?>
  </div>
  <div class="card cardx"><div class="card-header bg-white fw-semibold d-flex justify-content-between">
      <span><i class="bi bi-broadcast text-success me-1"></i>Live Absensi</span><small class="text-muted">auto-refresh 3 detik</small></div>
    <div class="table-responsive"><table class="table table-hover align-middle mb-0">
      <thead><tr><th>Nama</th><th>Nomor Induk</th><th>Kelompok</th><th>Masuk</th><th>Pulang</th><th>Status</th></tr></thead>
      <tbody id="tbody"><?= barisHariIni($pdo, $today) ?></tbody></table></div></div>
  <script nonce="<?= $NONCE ?>">
    setInterval(async () => {
      try {
        const r = await fetch('index.php?ajax=live', {credentials: 'same-origin'});
        if (r.status === 401) { location.reload(); return; }   // sesi habis -> kembali ke login
        const d = await r.json();
        document.getElementById('tbody').innerHTML = d.rows;     // sudah di-escape di server
        ['total', 'hadir', 'belum', 'pulang'].forEach(k => document.getElementById('s_' + k).textContent = d[k]);
      } catch (e) {}
    }, 3000);
  </script>

<?php elseif ($page === 'pengguna'): $users = $pdo->query('SELECT * FROM users ORDER BY nama')->fetchAll(); ?>
  <div class="d-flex justify-content-between align-items-center mb-3">
    <h4 class="fw-bold mb-0">Manajemen Pengguna</h4>
    <button class="btn btn-primary" id="btnTambah"><i class="bi bi-plus-lg me-1"></i>Tambah Pengguna</button>
  </div>
  <div class="card cardx"><div class="table-responsive"><table class="table table-hover align-middle mb-0">
    <thead><tr><th>#</th><th>Nama</th><th>Nomor Induk</th><th>Kelompok</th><th>UID Kartu</th><th class="text-end">Aksi</th></tr></thead><tbody>
    <?php foreach ($users as $i => $u): ?>
      <tr><td><?= $i + 1 ?></td><td class="fw-semibold"><?= esc($u['nama']) ?></td><td><?= esc($u['nomor_induk']) ?></td>
        <td><?= esc($u['kelompok']) ?></td><td><span class="uid"><?= esc($u['uid']) ?></span></td>
        <td class="text-end">
          <button class="btn btn-sm btn-outline-primary btn-edit" data-u="<?= esc(json_encode($u)) ?>"><i class="bi bi-pencil"></i></button>
          <form method="post" class="d-inline form-konfirmasi" data-pesan="Hapus pengguna ini beserta riwayat absennya?"><?= csrfField() ?>
            <input type="hidden" name="aksi" value="hapus_user"><input type="hidden" name="id" value="<?= (int)$u['id'] ?>">
            <button class="btn btn-sm btn-outline-danger"><i class="bi bi-trash"></i></button></form></td></tr>
    <?php endforeach; if (!$users): ?><tr><td colspan="6" class="text-center text-muted py-4">Belum ada pengguna</td></tr><?php endif; ?>
  </tbody></table></div></div>

  <div class="modal fade" id="modalUser" tabindex="-1"><div class="modal-dialog"><form method="post" class="modal-content" autocomplete="off"><?= csrfField() ?>
    <div class="modal-header"><h5 class="modal-title" id="judulModal">Tambah Pengguna</h5><button type="button" class="btn-close" data-bs-dismiss="modal"></button></div>
    <div class="modal-body">
      <input type="hidden" name="aksi" value="simpan_user"><input type="hidden" name="id" id="f_id">
      <label class="form-label">UID Kartu</label>
      <div class="input-group mb-1"><input name="uid" id="f_uid" class="form-control" required maxlength="20" pattern="[0-9A-Fa-f]{8}|[0-9A-Fa-f]{14}|[0-9A-Fa-f]{20}" placeholder="Contoh: A1B2C3D4">
        <button type="button" class="btn btn-outline-primary" id="btnUID"><i class="bi bi-upc-scan"></i> Ambil scan terakhir</button></div>
      <div class="form-text mb-3" id="infoUID">Tap kartu pada alat, lalu klik tombol di atas.</div>
      <label class="form-label">Nama</label><input name="nama" id="f_nama" class="form-control mb-3" required maxlength="100">
      <label class="form-label">Nomor Induk (NIM/NIK/NIP)</label><input name="nomor_induk" id="f_ni" class="form-control mb-3" maxlength="30">
      <label class="form-label">Kelompok / Kelas / Divisi</label><input name="kelompok" id="f_kel" class="form-control" maxlength="50">
    </div>
    <div class="modal-footer"><button class="btn btn-primary">Simpan</button></div></form></div></div>
  <script nonce="<?= $NONCE ?>">
    const $ = id => document.getElementById(id);
    function formUser(u) {
      u = u || {};
      $('judulModal').textContent = u.id ? 'Edit Pengguna' : 'Tambah Pengguna';
      $('f_id').value = u.id || ''; $('f_uid').value = u.uid || ''; $('f_nama').value = u.nama || '';
      $('f_ni').value = u.nomor_induk || ''; $('f_kel').value = u.kelompok || '';
      new bootstrap.Modal($('modalUser')).show();
    }
    $('btnTambah').addEventListener('click', () => formUser());
    document.querySelectorAll('.btn-edit').forEach(b => b.addEventListener('click', () => formUser(JSON.parse(b.dataset.u))));
    $('btnUID').addEventListener('click', async () => {
      const r = await fetch('index.php?ajax=last', {credentials: 'same-origin'});
      if (r.status === 401) { location.reload(); return; }
      const d = await r.json();
      if (d && d.uid) { $('f_uid').value = d.uid; $('infoUID').textContent = 'UID terakhir di-tap: ' + d.waktu; }
      else $('infoUID').textContent = 'Belum ada kartu yang di-tap.';
    });
  </script>

<?php elseif ($page === 'riwayat'): $rows = ambilRiwayat($pdo, $dari, $sampai, $filterUser);
  $semua = $pdo->query('SELECT id,nama FROM users ORDER BY nama')->fetchAll(); ?>
  <h4 class="fw-bold mb-3">Riwayat Absensi</h4>
  <form class="card cardx p-3 mb-3"><input type="hidden" name="page" value="riwayat">
    <div class="row g-2 align-items-end">
      <div class="col-md-3"><label class="form-label small">Dari</label><input type="date" name="dari" value="<?= esc($dari) ?>" class="form-control"></div>
      <div class="col-md-3"><label class="form-label small">Sampai</label><input type="date" name="sampai" value="<?= esc($sampai) ?>" class="form-control"></div>
      <div class="col-md-3"><label class="form-label small">Pengguna</label><select name="uid_filter" class="form-select"><option value="0">Semua</option>
        <?php foreach ($semua as $u): ?><option value="<?= (int)$u['id'] ?>" <?= $filterUser === (int)$u['id'] ? 'selected' : '' ?>><?= esc($u['nama']) ?></option><?php endforeach; ?></select></div>
      <div class="col-md-3 d-flex gap-2"><button class="btn btn-primary flex-fill"><i class="bi bi-funnel"></i> Filter</button>
        <button name="export" value="1" class="btn btn-success flex-fill"><i class="bi bi-file-earmark-spreadsheet"></i> CSV</button></div>
    </div></form>
  <div class="card cardx"><div class="table-responsive"><table class="table table-hover align-middle mb-0">
    <thead><tr><th>Tanggal</th><th>Nama</th><th>Nomor Induk</th><th>Kelompok</th><th>Masuk</th><th>Pulang</th><th class="text-end">Aksi</th></tr></thead><tbody>
    <?php foreach ($rows as $r): ?>
      <tr><td><?= tgl($r['tanggal']) ?></td><td class="fw-semibold"><?= esc($r['nama']) ?></td><td><?= esc($r['nomor_induk']) ?></td>
        <td><?= esc($r['kelompok']) ?></td><td><?= jam($r['jam_masuk']) ?></td><td><?= jam($r['jam_pulang']) ?></td>
        <td class="text-end"><form method="post" class="form-konfirmasi" data-pesan="Hapus catatan ini?"><?= csrfField() ?>
          <input type="hidden" name="aksi" value="hapus_absen"><input type="hidden" name="id" value="<?= (int)$r['id'] ?>">
          <button class="btn btn-sm btn-outline-danger"><i class="bi bi-trash"></i></button></form></td></tr>
    <?php endforeach; if (!$rows): ?><tr><td colspan="7" class="text-center text-muted py-4">Tidak ada data pada rentang ini</td></tr><?php endif; ?>
  </tbody></table></div></div>

<?php elseif ($page === 'keamanan'):
  $ringkas = $pdo->prepare('SELECT jenis, COUNT(*) c FROM log_keamanan WHERE waktu >= ? GROUP BY jenis ORDER BY c DESC');
  $ringkas->execute([date('Y-m-d H:i:s', time() - 86400)]);
  $ringkas = $ringkas->fetchAll();
  $logs = $pdo->query('SELECT waktu,jenis,ip,detail FROM log_keamanan ORDER BY id DESC LIMIT 200')->fetchAll(); ?>
  <h4 class="fw-bold mb-3">Log Keamanan <small class="text-muted fs-6">200 kejadian terakhir</small></h4>
  <div class="row g-2 mb-3">
    <?php foreach ($ringkas as $r): ?>
      <div class="col-6 col-md-3"><div class="card cardx p-2 px-3"><div class="small text-muted"><?= esc($r['jenis']) ?> (24 jam)</div><div class="fs-4 fw-bold"><?= (int)$r['c'] ?></div></div></div>
    <?php endforeach; if (!$ringkas): ?><div class="col"><div class="text-muted">Tidak ada kejadian dalam 24 jam terakhir.</div></div><?php endif; ?>
  </div>
  <div class="card cardx"><div class="table-responsive"><table class="table table-sm table-hover align-middle mb-0">
    <thead><tr><th>Waktu</th><th>Jenis</th><th>IP</th><th>Detail</th></tr></thead><tbody>
    <?php foreach ($logs as $l): ?>
      <tr><td class="text-nowrap"><?= esc($l['waktu']) ?></td><td><span class="badge text-bg-secondary"><?= esc($l['jenis']) ?></span></td>
        <td class="text-nowrap"><?= esc($l['ip']) ?></td><td><?= esc($l['detail']) ?></td></tr>
    <?php endforeach; if (!$logs): ?><tr><td colspan="4" class="text-center text-muted py-4">Log kosong</td></tr><?php endif; ?>
  </tbody></table></div></div>
<?php endif; ?>
</div>
<script nonce="<?= $NONCE ?>">
  const tick = () => document.getElementById('jam').textContent = new Date().toLocaleString('id-ID', {weekday:'short', day:'2-digit', month:'short', hour:'2-digit', minute:'2-digit', second:'2-digit'});
  tick(); setInterval(tick, 1000);
  document.querySelectorAll('form.form-konfirmasi').forEach(f =>
    f.addEventListener('submit', e => { if (!confirm(f.dataset.pesan)) e.preventDefault(); }));
</script>
<?php foot(); ?>
