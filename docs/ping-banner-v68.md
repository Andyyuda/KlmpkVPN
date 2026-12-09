# v68 — Ping Lewat Tunnel (Anti "Timeout" Palsu), Banner Server di Log, Log Berwarna

## Laporan user (v67)

Konek aman — AKTIF, durasi 4:41, trafik jalan (39,7MB down / 20,8MB up) —
tetapi log banjir `Ping Server (TCP): gagal (timeout 4s)` tiap 5 detik,
PING statik kosong, dan banner SSH server tidak pernah tampil.

## 1. Ping TCP lama memang bisa "timeout" palsu

Ping lama membuka TCP langsung ke `serverIP:port` tanpa protect. Saat VPN
AKTIF, socket itu masuk ke TUN VPN → tun2socks → dibuka **dari VPS** ke
server sendiri (hairpin) — yang sering ditolak firewall/loopback, sementara
trafik asli jalan normal lewat front/bug. Hasilnya: ping gagal terus
padahal tunnel sehat — persis screenshot.

**v68:** auto-ping (mode non-SlowDNS) memakai **SOCKS5 CONNECT lewat
tunnel**: socket ping ke SOCKS lokal (SSH -D 1081 / inbound Xray) dengan
target `1.1.1.1:53` (IPv4 literal, tanpa DNS). Yang diukur = jalur penuh
HP → front → VPS → keluar. Kalau angka ini muncul, tunnel benar-benar
hidup; kalau gagal, memang ada masalah jalur. SlowDNS tetap memakai DNS
RTT ke resolver dnstt. Tombol **PING SEKARANG** juga ikut lewat tunnel
saat VPN berjalan.

**Anti-spam:** auto-ping kini hanya menulis ke log **saat status berubah**
(ok ↔ gagal, plus hasil pertama). Angka terbaru tetap dihitung ke kotak
PING dan rata-rata setiap siklus — log tidak lagi banjir.

## 2. Banner server kini tampil (semua mode)

JSch mengonsumsi banner SSH di dalam library — sama seperti engine HC
(`x/crypto/ssh`, bahkan memalsukan banner client `SSH-2.0-OpenSSH_8.9p1`)
— sehingga tidak pernah tampil. v68 menyelipkan `BannerPeekInputStream`
transparan di socket factory SSH: baris pertama yang diawali `SSH-`
ditangkap, dicatat ke log (`Banner server: SSH-2.0-…`), lalu semua byte
tetap diteruskan utuh ke JSch. Berlaku untuk mode langsung, SSL/SNI,
WS/WSS, dan SlowDNS. HC tidak menampilkan banner bukan karena server tidak
mengirimnya, melainkan karena log HC hanya menampilkan kejadian transport.

## 3. Log berwarna

`txtLog` kini mewarnai tiap baris menurut jenisnya:

| Warna | Baris |
|---|---|
| Merah | gagal, error, Exception, timeout, dihentikan, ditutup |
| Kuning | peringatan — "Bukan 2xx", fallback urutan HC, menolak/ditolak |
| Hijau | sukses — Banner server, 101, AKTIF, SOCKS5 lokal, ping "… ms", ✓ |
| Default | baris netral |

Warna juga dipulihkan saat log lama dimuat ulang (snapshot).

## Efek samping yang dijaga

- Jalur lama tidak diubah: SlowDNS (DNS RTT), urutan HC SSL v67, fallback
  urutan payload→TLS, dan multi-retry upgrade WS tetap sama.
- Banner peek tidak menambah latensi (passthrough penuh, buffer ≤512 byte
  tanpa berhenti menunggu).
- Ping gagal tetap mengubah kotak PING menjadi `—` dan dicatat sekali,
  tidak tiap 5 detik.
