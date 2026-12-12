/*
  absensi_esp32.ino  (versi hardened)  - REFERENSI, sesuaikan dengan firmware asli Anda.
  Board : ESP32 Dev Module | Library: MFRC522, LiquidCrystal_I2C (ESP32 core bawaan: WiFi, HTTPClient, mbedtls)

  Pertahanan sisi perangkat (anti ARP Spoofing / MITM / replay)
   1. Secret HMAC TIDAK pernah dikirim lewat jaringan; hanya tanda tangan sekali pakai.
   2. Setiap request membawa timestamp + nonce acak 128-bit -> request hasil sadapan tak bisa diputar ulang.
   3. Balasan server wajib bertanda tangan & terikat ke nonce request -> server/balasan palsu ditolak.
   4. HTTPS dengan sertifikat server yang di-pin (setCACert) bila server memakai https.
   5. Discovery server memakai balasan bertanda tangan -> "rogue discovery" ditolak.
   6. Jam disinkronkan dari balasan discovery yang sudah terverifikasi (tanpa perlu internet).
  Catatan preventif produksi: aktifkan Flash Encryption + Secure Boot ESP32 agar secret
  tidak bisa diekstrak dari flash bila perangkat dicuri.
*/
#include <WiFi.h>
#include <WiFiUdp.h>
#include <WiFiClientSecure.h>
#include <HTTPClient.h>
#include <Wire.h>
#include <SPI.h>
#include <MFRC522.h>
#include <LiquidCrystal_I2C.h>
#include <sys/time.h>
#include "mbedtls/md.h"
#include "secrets.h"

#define SS_PIN  5
#define RST_PIN 27

const uint16_t PORT_DISCOVERY = 4210;
const uint16_t PORT_BALASAN   = 4211;
const unsigned long SYNC_ULANG_MS = 30UL * 60UL * 1000UL;

MFRC522 rfid(SS_PIN, RST_PIN);
LiquidCrystal_I2C lcd(0x27, 16, 2);

String serverIp;
uint16_t serverPort = 0;
bool serverHttps = false;
bool serverOk = false;
unsigned long terakhirSync = 0;

// ---------------------------------------------------------------- util
void tampil(const String& a, const String& b = "") {
  lcd.clear();
  lcd.setCursor(0, 0); lcd.print(a.substring(0, 16));
  lcd.setCursor(0, 1); lcd.print(b.substring(0, 16));
}

String hmacSha256(const String& key, const String& msg) {
  uint8_t out[32];
  mbedtls_md_context_t ctx;
  mbedtls_md_init(&ctx);
  mbedtls_md_setup(&ctx, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 1);
  mbedtls_md_hmac_starts(&ctx, (const unsigned char*)key.c_str(), key.length());
  mbedtls_md_hmac_update(&ctx, (const unsigned char*)msg.c_str(), msg.length());
  mbedtls_md_hmac_finish(&ctx, out);
  mbedtls_md_free(&ctx);
  char hex[65];
  for (int i = 0; i < 32; i++) sprintf(hex + i * 2, "%02x", out[i]);
  return String(hex);
}

bool samaKonstan(const String& a, const String& b) {   // perbandingan waktu-konstan
  if (a.length() != b.length()) return false;
  uint8_t d = 0;
  for (size_t i = 0; i < a.length(); i++) d |= (uint8_t)(a[i] ^ b[i]);
  return d == 0;
}

String acak32() {   // 128-bit nonce dari TRNG ESP32
  char buf[33];
  for (int i = 0; i < 4; i++) sprintf(buf + i * 8, "%08x", (unsigned int)esp_random());
  return String(buf);
}

int pisahBar(const String& s, String* out, int maks) {
  int n = 0, mulai = 0;
  while (n < maks) {
    int i = s.indexOf('|', mulai);
    if (i < 0) { out[n++] = s.substring(mulai); break; }
    out[n++] = s.substring(mulai, i);
    mulai = i + 1;
  }
  return n;
}

String bacaUID() {
  String uid = "";
  for (byte i = 0; i < rfid.uid.size; i++) {
    char b[3]; sprintf(b, "%02X", rfid.uid.uidByte[i]); uid += b;
  }
  return uid;
}

// ---------------------------------------------------------------- jaringan
void sambungWifi() {
  tampil("Menyambung WiFi", WIFI_SSID);
  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASS);
  unsigned long t0 = millis();
  while (WiFi.status() != WL_CONNECTED) {
    delay(300);
    if (millis() - t0 > 20000) { tampil("WiFi gagal", "Restart..."); delay(1500); ESP.restart(); }
  }
  serverOk = false;
}

// Cari server lewat UDP; balasan HARUS bertanda tangan HMAC & cocok dengan nonce kita.
bool cariServer() {
  tampil("Cari server...", "");
  WiFiUDP udp;
  udp.begin(PORT_BALASAN);
  for (int coba = 0; coba < 5; coba++) {
    String nonce = acak32();
    String req = String("FIND_RFID_SERVER|") + DEVICE_ID + "|" + nonce;
    udp.beginPacket(WiFi.broadcastIP(), PORT_DISCOVERY);
    udp.print(req);
    udp.endPacket();

    unsigned long t0 = millis();
    while (millis() - t0 < 2000) {
      int n = udp.parsePacket();
      if (n <= 0) { delay(20); continue; }
      if (n > 200) { udp.flush(); continue; }
      char buf[201];
      int len = udp.read(buf, 200); buf[len] = 0;
      String p[6];
      if (pisahBar(String(buf), p, 6) != 6 || p[0] != "RFID_SERVER") continue;

      String payload = nonce + "|" + p[1] + "|" + p[2] + "|" + p[3] + "|" + p[4];
      if (!samaKonstan(hmacSha256(DEVICE_SECRET, payload), p[5])) {
        Serial.println("Discovery: tanda tangan salah (kemungkinan server palsu) - diabaikan");
        continue;
      }
      IPAddress ip;
      unsigned long port = p[2].toInt();
      unsigned long ts = strtoul(p[4].c_str(), nullptr, 10);
      if (!ip.fromString(p[1]) || port == 0 || port > 65535 || ts < 1700000000UL) continue;
      if (p[3] != "http" && p[3] != "https") continue;

      serverIp = p[1]; serverPort = (uint16_t)port; serverHttps = (p[3] == "https");
      struct timeval tv; tv.tv_sec = ts; tv.tv_usec = 0; settimeofday(&tv, nullptr);   // sinkron jam
      serverOk = true; terakhirSync = millis();
      udp.stop();
      tampil("Server ditemukan", serverIp);
      delay(800);
      return true;
    }
  }
  udp.stop();
  tampil("Server tak ada", "Coba lagi...");
  delay(1500);
  return false;
}

// ---------------------------------------------------------------- kirim scan
void prosesScan(const String& uid) {
  if (!serverOk || time(nullptr) < 1700000000UL) { if (!cariServer()) return; }

  String ts    = String((unsigned long)time(nullptr));
  String nonce = acak32();
  String sig   = hmacSha256(DEVICE_SECRET, String(DEVICE_ID) + "|" + uid + "|" + ts + "|" + nonce);
  String body  = "dev=" + String(DEVICE_ID) + "&uid=" + uid + "&ts=" + ts + "&nonce=" + nonce + "&sig=" + sig;

  WiFiClient plain;
  WiFiClientSecure secure;
  HTTPClient http;
  bool mulai;
  if (serverHttps) {
    secure.setCACert(SERVER_CA_PEM);          // pin sertifikat server
    mulai = http.begin(secure, serverIp, serverPort, API_PATH, true);
  } else {
    mulai = http.begin(plain, serverIp, serverPort, API_PATH);
  }
  if (!mulai) { tampil("Gagal mulai", "koneksi"); return; }

  http.setTimeout(6000);
  http.addHeader("Content-Type", "application/x-www-form-urlencoded");
  int kode = http.POST(body);
  String resp = (kode > 0) ? http.getString() : "";
  http.end();

  if (kode <= 0)   { tampil("Server tak respon", ""); serverOk = false; return; }
  if (kode == 429) { tampil("Terlalu sering", "Tunggu sebentar"); return; }
  if (kode != 200) { tampil("Ditolak server", String(kode)); return; }

  // Verifikasi balasan: tanda tangan terikat ke nonce request ini
  String p[4];
  if (pisahBar(resp, p, 4) != 4) { tampil("Respons rusak", ""); return; }
  String isi = p[0] + "|" + p[1] + "|" + p[2];
  if (!samaKonstan(hmacSha256(DEVICE_SECRET, nonce + "|" + isi), p[3])) {
    tampil("RESPONS PALSU!", "Dibatalkan");
    Serial.println("Respons tidak valid - kemungkinan MITM/ARP Spoofing");
    return;
  }
  tampil(p[1], p[2]);
}

// ---------------------------------------------------------------- Arduino
void setup() {
  Serial.begin(115200);
  Wire.begin(21, 22);
  lcd.init(); lcd.backlight();
  SPI.begin(18, 19, 23, SS_PIN);
  rfid.PCD_Init();
  sambungWifi();
  while (!cariServer()) { if (WiFi.status() != WL_CONNECTED) sambungWifi(); }
  tampil("Tempelkan kartu", "");
}

void loop() {
  if (WiFi.status() != WL_CONNECTED) { sambungWifi(); }
  if (!serverOk || millis() - terakhirSync > SYNC_ULANG_MS) {
    if (!cariServer() && !serverOk) return;
    tampil("Tempelkan kartu", "");
  }
  if (!rfid.PICC_IsNewCardPresent() || !rfid.PICC_ReadCardSerial()) return;

  String uid = bacaUID();
  rfid.PICC_HaltA();
  rfid.PCD_StopCrypto1();

  tampil("Memproses...", "");
  prosesScan(uid);
  delay(1800);
  tampil("Tempelkan kartu", "");
}
