"""
server_discovery.py — VERSI BASELINE (SENGAJA TIDAK AMAN)

Fungsi: membantu ESP32 menemukan IP server (laptop/XAMPP) secara otomatis
lewat UDP broadcast, supaya IP tidak perlu di-hardcode ulang tiap kali
server pindah jaringan/IP berubah.

KERENTANAN (konsisten dengan skenario ARP Spoofing/MITM di penelitian ini):
  - Permintaan "FIND_RFID_SERVER" tidak dilengkapi device_id/nonce apa pun,
    dan balasannya TIDAK DITANDATANGANI (tanpa HMAC) serta TIDAK membawa
    timestamp -> siapa pun di jaringan yang sama bisa membuat skrip serupa
    yang menjawab LEBIH CEPAT dengan IP palsu ("Rogue Discovery Server"),
    sehingga ESP32 diarahkan ke server tiruan milik penyerang tanpa perlu
    melakukan ARP Spoofing sama sekali.
  - Tidak ada validasi bahwa pengirim berasal dari jaringan privat/lokal
    (tidak ada pengecekan ipaddress.is_private seperti versi hardened).
  - Tidak ada rate limiting -> bisa dibanjiri (flood) request sebanyak apa pun.
  - Secret tidak dipakai sama sekali, sehingga tidak ada cara bagi ESP32 untuk
    memverifikasi keaslian balasan.

Bandingkan dengan server_discovery.py pada paket absen_rfid_aman (versi
hardened) yang menandatangani balasan dengan HMAC-SHA256 per perangkat.
"""
import socket

DISCOVERY_PORT = 4210
ESP32_RESPONSE_PORT = 4211
HTTP_PORT = 80

server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("0.0.0.0", DISCOVERY_PORT))

print("RFID Server Discovery aktif...")
print("Menunggu ESP32...")

while True:
    data, addr = server.recvfrom(1024)

    if data.decode(errors="ignore").strip() == "FIND_RFID_SERVER":

        temp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        temp.connect((addr[0], ESP32_RESPONSE_PORT))

        laptop_ip = temp.getsockname()[0]

        temp.close()

        response = f"RFID_SERVER|{laptop_ip}|{HTTP_PORT}"

        server.sendto(response.encode(), (addr[0], ESP32_RESPONSE_PORT))

        print("ESP32 ditemukan:", addr[0])
        print("IP XAMPP:", laptop_ip)
