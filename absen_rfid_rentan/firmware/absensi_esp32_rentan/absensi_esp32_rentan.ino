/* =====================================================================
 *  absensi_esp32_rentan.ino — VERSI BASELINE (SENGAJA TIDAK AMAN)
 *  Hanya untuk simulasi/penelitian di jaringan lab tertutup.
 *
 *  Kerentanan yang sengaja ditanam:
 *   - HTTP biasa (bukan HTTPS) -> seluruh isi paket bisa dibaca penyerang
 *     yang berhasil ARP Spoofing di jaringan LAN yang sama.
 *   - api_key dikirim POLOS sebagai parameter biasa, statis, tidak pernah
 *     berubah -> sekali disadap, bisa dipakai ulang (replay) tanpa batas
 *     waktu oleh siapa pun yang menangkapnya.
 *   - Tidak ada tanda tangan (HMAC) pada request maupun respons, sehingga
 *     ESP32 tidak bisa membedakan balasan asli dari server palsu (MITM).
 *   - IP server TIDAK di-hardcode, melainkan dicari otomatis lewat UDP
 *     broadcast "FIND_RFID_SERVER" (lihat server_discovery.py). KARENA
 *     balasannya tidak ditandatangani dan tidak diverifikasi di sini,
 *     ESP32 akan MEMPERCAYAI BEGITU SAJA balasan "RFID_SERVER|ip|port"
 *     PERTAMA yang datang -> siapa pun di jaringan yang sama bisa
 *     menjalankan skrip serupa yang membalas lebih cepat dengan IP
 *     palsu ("Rogue Discovery Server") dan membajak seluruh trafik
 *     absensi tanpa perlu ARP Spoofing sama sekali.
 * ===================================================================== */
#include <WiFi.h>
#include <WiFiUdp.h>
#include <HTTPClient.h>
#include <MFRC522.h>

const char* WIFI_SSID = "GANTI_SSID";
const char* WIFI_PASS = "GANTI_PASSWORD";

const uint16_t PORT_DISCOVERY = 4210;
const uint16_t PORT_BALASAN   = 4211;

// KERENTANAN: api_key statis, sama persis dengan API_KEY di config.php,
// dikirim ulang tanpa perubahan di SETIAP request.
const char* API_KEY = "1234";

String serverIp   = "";
uint16_t serverPort = 80;
WiFiUDP udp;

MFRC522 rfid(21, 22); // SS, RST (sesuaikan pin modul RC522 yang dipakai)

// ---------------------------------------------------------------------
// KERENTANAN (Rogue Discovery): broadcast permintaan polos, lalu percaya
// begitu saja balasan PERTAMA yang datang, tanpa device_id, tanpa nonce,
// tanpa tanda tangan, dan tanpa mengecek apakah pengirim benar-benar
// server yang sah. Bandingkan dengan versi hardened (absen_rfid_aman)
// yang memverifikasi HMAC pada tiap balasan sebelum mempercayainya.
// ---------------------------------------------------------------------
bool cariServer() {
    udp.begin(PORT_BALASAN);
    udp.beginPacket(WiFi.broadcastIP(), PORT_DISCOVERY);
    udp.print("FIND_RFID_SERVER");
    udp.endPacket();

    unsigned long mulai = millis();
    char buf[128];
    while (millis() - mulai < 3000) {          // tunggu balasan sampai 3 detik
        int n = udp.parsePacket();
        if (n > 0) {
            int len = udp.read(buf, sizeof(buf) - 1);
            buf[len] = '\0';
            String resp = String(buf);         // format: RFID_SERVER|ip|port
            int p1 = resp.indexOf('|');
            int p2 = resp.indexOf('|', p1 + 1);
            if (resp.startsWith("RFID_SERVER") && p1 > 0 && p2 > p1) {
                serverIp   = resp.substring(p1 + 1, p2);
                serverPort = resp.substring(p2 + 1).toInt();
                Serial.println("Server ditemukan (TIDAK diverifikasi): " + serverIp + ":" + String(serverPort));
                return true;                    // langsung percaya, tanpa verifikasi apa pun
            }
        }
        delay(50);
    }
    return false;
}

String bacaUID() {
    String s = "";
    for (byte i = 0; i < rfid.uid.size; i++) {
        if (rfid.uid.uidByte[i] < 0x10) s += "0";
        s += String(rfid.uid.uidByte[i], HEX);
    }
    s.toUpperCase();
    return s;
}

void setup() {
    Serial.begin(115200);
    SPI.begin();
    rfid.PCD_Init();
    WiFi.begin(WIFI_SSID, WIFI_PASS);
    while (WiFi.status() != WL_CONNECTED) { delay(300); Serial.print("."); }
    Serial.println("\nWiFi tersambung: " + WiFi.localIP().toString());

    while (!cariServer()) {
        Serial.println("Server tidak ditemukan, mencoba lagi...");
        delay(1000);
    }
}

void loop() {
    if (!rfid.PICC_IsNewCardPresent() || !rfid.PICC_ReadCardSerial()) { delay(50); return; }
    String uid = bacaUID();
    Serial.println("UID terbaca: " + uid);

    if (WiFi.status() == WL_CONNECTED && serverIp != "") {
        String url = "http://" + serverIp + ":" + String(serverPort) + "/absen_rfid_rentan/api.php";
        HTTPClient http;
        http.begin(url);                                          // HTTP polos, bukan setCACert/HTTPS
        http.addHeader("Content-Type", "application/x-www-form-urlencoded");

        // KERENTANAN: uid + api_key dikirim sebagai body polos, bisa dibaca
        // siapa pun yang menyadap trafik (mis. lewat ARP Spoofing).
        String body = "uid=" + uid + "&api_key=" + String(API_KEY);
        int kode = http.POST(body);
        String balasan = http.getString();
        Serial.println("Balasan server [" + String(kode) + "]: " + balasan);
        // Tidak ada verifikasi tanda tangan pada balasan -> ESP32 akan
        // mempercayai begitu saja respons apa pun yang diterima, termasuk
        // dari server palsu hasil MITM.
        http.end();
    }

    rfid.PICC_HaltA();
    delay(1500);
}
