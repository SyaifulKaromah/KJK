<?php
// =====================================================================
//  Salin file ini menjadi secrets.php lalu isi nilai asli.
//  - JANGAN di-commit ke Git, JANGAN dibagikan.
//  - Idealnya taruh DI LUAR htdocs dan ubah path require di config.php.
// =====================================================================

// Akun database dengan hak minimal (dibuat oleh schema.sql), BUKAN root
define('DB_USER', 'rfid_app');
define('DB_PASS', 'GANTI_PASSWORD_DB_KUAT');

// Admin dashboard. Buat hash dengan:
//   php -r "echo password_hash('PasswordKuatMinimal12Karakter', PASSWORD_DEFAULT);"
define('ADMIN_USER', 'admin');
define('ADMIN_PASS_HASH', '$2y$10$GANTI_DENGAN_HASH_ASLI');

// Secret HMAC per perangkat ESP32. Buat dengan:  openssl rand -hex 32
// Nilainya HARUS sama persis dengan DEVICE_SECRET di firmware (secrets.h)
// dan RFID_DEVICE_SECRETS di server_discovery.py.
define('DEVICES', [
    'ESP32-01' => 'GANTI_DENGAN_64_KARAKTER_HEX_ACAK',
]);
