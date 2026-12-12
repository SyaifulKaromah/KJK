"""
server_discovery.py  (versi hardened)

Ancaman : "Rogue discovery" - penyerang di LAN membalas lebih cepat dan mengarahkan
          ESP32 ke server palsu (mencuri data / membuat MITM walau tanpa ARP Spoofing).
Mitigasi: balasan DITANDATANGANI HMAC-SHA256 dan terikat ke nonce milik ESP32,
          sehingga hanya server yang memegang secret yang balasannya diterima.
          Balasan juga membawa waktu server (ts) agar ESP32 bisa sinkron jam tanpa internet
          (dibutuhkan untuk anti-replay di api.php).
Preventif: batas ukuran paket, validasi format ketat, hanya melayani IP privat,
          rate limit per sumber, secret dibaca dari environment (bukan hardcode),
          tidak pernah mencetak secret ke log.

Protokol
  ESP32  -> UDP 4210 : FIND_RFID_SERVER|<device_id>|<nonce 32 hex>
  Server -> UDP 4211 : RFID_SERVER|<ip>|<port>|<http/https>|<ts>|<sig>
                       sig = HMAC_SHA256(secret_device, "<nonce>|<ip>|<port>|<scheme>|<ts>")

Menjalankan (Windows PowerShell):
  $env:RFID_DEVICE_SECRETS = "ESP32-01=<64 hex sama dengan secrets.php>"
  $env:RFID_PORT = "443"; $env:RFID_SCHEME = "https"
  python server_discovery.py
"""
import hashlib
import hmac
import ipaddress
import os
import re
import socket
import sys
import time

DISCOVERY_PORT = 4210
ESP32_RESPONSE_PORT = 4211
HTTP_PORT = int(os.environ.get("RFID_PORT", "443"))
SCHEME = os.environ.get("RFID_SCHEME", "https")
MAX_PACKET = 128
MIN_INTERVAL = 1.0          # detik antar permintaan dari IP yang sama

REQ_RE = re.compile(r"^FIND_RFID_SERVER\|([A-Za-z0-9_-]{1,32})\|([0-9a-f]{32})$")


def load_secrets() -> dict:
    raw = os.environ.get("RFID_DEVICE_SECRETS", "")
    secrets = {}
    for item in raw.split(","):
        if "=" in item:
            dev, sec = item.split("=", 1)
            dev, sec = dev.strip(), sec.strip()
            if re.fullmatch(r"[A-Za-z0-9_-]{1,32}", dev) and re.fullmatch(r"[0-9a-fA-F]{64}", sec):
                secrets[dev] = sec
    return secrets


def log(msg: str) -> None:
    print(time.strftime("[%Y-%m-%d %H:%M:%S] ") + msg, flush=True)


def main() -> None:
    if SCHEME not in ("http", "https"):
        sys.exit("RFID_SCHEME harus http atau https")
    secrets = load_secrets()
    if not secrets:
        sys.exit("RFID_DEVICE_SECRETS belum diset / format salah (contoh: ESP32-01=<64 hex>)")

    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", DISCOVERY_PORT))

    log(f"RFID Server Discovery aktif di UDP {DISCOVERY_PORT} ({len(secrets)} perangkat terdaftar)")
    terakhir = {}   # ip -> waktu permintaan terakhir

    while True:
        try:
            data, addr = server.recvfrom(MAX_PACKET + 1)
            src = addr[0]

            if len(data) > MAX_PACKET:
                continue
            # Hanya layani jaringan lokal/privat
            if not ipaddress.ip_address(src).is_private:
                continue
            # Rate limit per sumber (anti flood / amplifikasi)
            now = time.monotonic()
            if now - terakhir.get(src, 0.0) < MIN_INTERVAL:
                continue
            terakhir[src] = now
            if len(terakhir) > 1024:
                terakhir.clear()

            m = REQ_RE.match(data.decode("ascii", errors="ignore").strip())
            if not m:
                continue
            dev, nonce = m.group(1), m.group(2)
            secret = secrets.get(dev)
            if secret is None:
                log(f"Ditolak: perangkat tidak dikenal dari {src}")
                continue

            # Tentukan IP server yang terlihat dari jaringan ESP32
            tmp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                tmp.connect((src, ESP32_RESPONSE_PORT))
                server_ip = tmp.getsockname()[0]
            finally:
                tmp.close()

            ts = int(time.time())
            payload = f"{nonce}|{server_ip}|{HTTP_PORT}|{SCHEME}|{ts}"
            sig = hmac.new(secret.encode(), payload.encode(), hashlib.sha256).hexdigest()
            resp = f"RFID_SERVER|{server_ip}|{HTTP_PORT}|{SCHEME}|{ts}|{sig}"
            server.sendto(resp.encode(), (src, ESP32_RESPONSE_PORT))
            log(f"{dev} ({src}) dilayani -> {server_ip}:{HTTP_PORT} [{SCHEME}]")
        except KeyboardInterrupt:
            log("Dihentikan.")
            break
        except Exception as e:   # satu paket buruk tidak boleh mematikan layanan
            log(f"Error diabaikan: {type(e).__name__}")


if __name__ == "__main__":
    main()
