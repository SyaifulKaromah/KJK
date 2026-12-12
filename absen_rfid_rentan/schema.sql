-- =====================================================================
--  Skema database Absensi RFID — VERSI BASELINE (SENGAJA TIDAK AMAN)
--  Dipakai HANYA sebagai titik awal (rumusan masalah) penelitian.
--  Jalankan sebagai root:  mysql -u root -p < schema.sql
-- =====================================================================
CREATE DATABASE IF NOT EXISTS rfid_absen_rentan CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE rfid_absen_rentan;

-- ---------- Tabel admin: password DISIMPAN POLOS (plaintext), bukan hash ----------
-- KERENTANAN: memudahkan dampak lanjutan SQL Injection (dump password langsung terbaca)
-- dan tidak ada apa pun yang mencegah brute force menebak isinya.
CREATE TABLE IF NOT EXISTS admin (
  id        INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  username  VARCHAR(64)  NOT NULL,
  password  VARCHAR(64)  NOT NULL   -- plaintext, bukan password_hash()
) ENGINE=InnoDB;
INSERT INTO admin (username, password) VALUES ('admin', 'admin123');

-- ---------- Tabel inti (sama fungsinya dengan versi aman, tanpa pengaman) ----------
CREATE TABLE IF NOT EXISTS users (
  id           INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  uid          VARCHAR(20)  NOT NULL,
  nama         VARCHAR(100) NOT NULL,
  nomor_induk  VARCHAR(30)  NOT NULL DEFAULT '',
  kelompok     VARCHAR(50)  NOT NULL DEFAULT ''
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS absensi (
  id          INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  user_id     INT UNSIGNED NOT NULL,
  tanggal     DATE NOT NULL,
  jam_masuk   TIME NOT NULL,
  jam_pulang  TIME NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS scan_terakhir (
  id     TINYINT UNSIGNED NOT NULL PRIMARY KEY,
  uid    VARCHAR(20) NULL,
  waktu  DATETIME NULL
) ENGINE=InnoDB;
INSERT IGNORE INTO scan_terakhir (id, uid, waktu) VALUES (1, NULL, NULL);

-- KERENTANAN (least-privilege diabaikan): akun aplikasi diberi hak penuh,
-- bahkan di banyak instalasi "demo" memakai root langsung di config.php.
-- Dampak: bila SQL Injection berhasil, penyerang bisa sampai DROP/GRANT,
-- bukan cuma baca data.
CREATE USER IF NOT EXISTS 'rfid_demo'@'localhost' IDENTIFIED BY 'demo123';
GRANT ALL PRIVILEGES ON rfid_absen_rentan.* TO 'rfid_demo'@'localhost';
FLUSH PRIVILEGES;
