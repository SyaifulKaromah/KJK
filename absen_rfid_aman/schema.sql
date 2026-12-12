-- =====================================================================
--  Skema database Absensi RFID (versi hardened)
--  Jalankan sebagai root:  mysql -u root -p < schema.sql
-- =====================================================================
CREATE DATABASE IF NOT EXISTS rfid_absen CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE rfid_absen;

-- ---------- Tabel inti ----------
CREATE TABLE IF NOT EXISTS users (
  id           INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  uid          VARCHAR(20)  NOT NULL,
  nama         VARCHAR(100) NOT NULL,
  nomor_induk  VARCHAR(30)  NOT NULL DEFAULT '',
  kelompok     VARCHAR(50)  NOT NULL DEFAULT '',
  UNIQUE KEY uq_uid (uid)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS absensi (
  id          INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  user_id     INT UNSIGNED NOT NULL,
  tanggal     DATE NOT NULL,
  jam_masuk   TIME NOT NULL,
  jam_pulang  TIME NULL,
  -- PREVENTIF: satu baris per user per hari, mencegah duplikat saat tap bersamaan (race condition)
  UNIQUE KEY uq_user_tanggal (user_id, tanggal),
  CONSTRAINT fk_absensi_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS scan_terakhir (
  id     TINYINT UNSIGNED NOT NULL PRIMARY KEY,
  uid    VARCHAR(20) NULL,
  waktu  DATETIME NULL
) ENGINE=InnoDB;
INSERT IGNORE INTO scan_terakhir (id, uid, waktu) VALUES (1, NULL, NULL);

-- ---------- Tabel keamanan (BARU) ----------
-- Rate limit atomik (brute force): dipakai login dashboard dan endpoint API
CREATE TABLE IF NOT EXISTS rate_limit (
  kunci         VARCHAR(100) NOT NULL PRIMARY KEY,
  gagal         INT UNSIGNED NOT NULL DEFAULT 0,
  level         TINYINT UNSIGNED NOT NULL DEFAULT 0,
  kunci_sampai  INT UNSIGNED NOT NULL DEFAULT 0,
  terakhir      INT UNSIGNED NOT NULL DEFAULT 0
) ENGINE=InnoDB;

-- Nonce sekali pakai (anti-replay untuk ARP Spoofing / MITM)
CREATE TABLE IF NOT EXISTS nonce_dipakai (
  nonce  CHAR(32) NOT NULL PRIMARY KEY,
  waktu  INT UNSIGNED NOT NULL,
  KEY idx_waktu (waktu)
) ENGINE=InnoDB;

-- Log keamanan (deteksi): login gagal, signature salah, replay, lockout, dll.
CREATE TABLE IF NOT EXISTS log_keamanan (
  id      BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  waktu   DATETIME NOT NULL,
  jenis   VARCHAR(30)  NOT NULL,
  ip      VARCHAR(45)  NOT NULL,
  detail  VARCHAR(255) NOT NULL DEFAULT '',
  KEY idx_waktu (waktu)
) ENGINE=InnoDB;

-- ---------- PREVENTIF SQLi: akun aplikasi dengan hak minimal ----------
-- Ganti password sebelum dijalankan; samakan dengan DB_PASS di secrets.php
CREATE USER IF NOT EXISTS 'rfid_app'@'localhost' IDENTIFIED BY 'GANTI_PASSWORD_DB_KUAT';
GRANT SELECT, INSERT, UPDATE, DELETE ON rfid_absen.* TO 'rfid_app'@'localhost';
FLUSH PRIVILEGES;

-- ---------- MIGRASI bila database lama sudah ada ----------
-- ALTER TABLE absensi ADD UNIQUE KEY uq_user_tanggal (user_id, tanggal);
-- (hapus duplikat dulu bila perintah di atas gagal)
