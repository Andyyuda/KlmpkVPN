# v69 — Profil HC SlowDNS Konek (Payload Lewat Tunnel ala HTTP Custom)

## Laporan (v68)

Di APK: profil SlowDNS **1FTunnel aman**, profil **HTTP Custom (slow-\*)**
tidak pernah konek. Di HTTP Custom asli profil yang sama konek mulus
(`DNS lewat terowongan aktif` → `Mesin SOCKS aktif: BadVPN` →
`SSH: Berhasil terhubung` ~10 detik).

## Diagnosis (tes langsung dari sandbox, 2026-12-09)

1. **Delegasi NS tidak ada di resolver publik.** Query ke 8.8.8.8:
   `nsx-jso6f.klmpk.biz.id` → NXDOMAIN, `slow-suwoof.klmpk.biz.id` →
   NXDOMAIN (parent zone di Cloudflare, tidak ada NS delegation untuk
   keduanya). Artinya handshake dnstt hanya mungkin kalau query diantar
   **langsung ke IP server :53** — dan tes `dig @129.212.238.202`
   membuktikan dnstt-server menjawab kedua NS dari situ.
2. **Probe lama mengirim apa-apa.** `probeTunnel()` mode SSH membuka
   stream dan langsung menunggu banner `SSH-`. Instansi `nsx-*` mengarah
   langsung ke sshd → banner datang → probe lolos → 1FT konek. Instansi
   `slow-*` di server di-routing **per path HTTP** (gaya HC: payload dulu)
   → stream mentah tanpa payload tidak dijawab → probe gagal
   (PROBE_BUDGET 18 detik × semua kandidat resolver) → "semua resolver
   tidak respons — tunnel SlowDNS mati".
3. **HTTP Custom asli konek** karena app-nya **mengirim payload lewat
   tunnel sebelum SSH** (payload blok HC `GET / ... Upgrade: websocket`)
   — router server merouting, sshd menjawab, tunnel jalan. Konsisten
   dengan bedah hcdump: payload diproses engine sebelum handshake SSH.

## Perubahan v69

1. **Profil HC: payload dikirim lewat tunnel** — di probe
   (`DnsttEngine.probeTunnel`) dan di koneksi asli (`SshEngine.buildTunnel`).
   Payload config di-expand placeholder dasarnya (`[crlf] [cr] [lf]
   [method] [version] [ua] [host]`); kalau kosong dipakai payload HC
   default `GET / HTTP/1.1 … Upgrade: websocket`. Respons HTTP router
   (101/4xx) ditoleransi — banner `SSH-` dicari di seluruh buffer, karena
   bisa datang setelah respons router. Profil 1FT tidak berubah (raw,
   terbukti jalan).
2. **Urutan resolver baru:** eksplisit → **IP server :53** → DNS operator →
   8.8.8.8. IP server dinaikkan ke depan karena delegasi NXDOMAIN membuat
   resolver rekursif hampir pasti gagal — langsung ke otoritatif adalah
   kandidat paling andal; DNS operator tetap ada untuk kasus :53 server
   diblok carrier.
3. Banner SSH yang datang lewat tunnel kini juga tampil di log (v68 peek).

## Catatan konfigurasi

- Field **Resolver** profil HC boleh dibiarkan kosong (AUTO) — kini
  otomatis mengenkarkan kandidat IP server lebih awal. Kalau blok HC di
  akun mencantumkan DNS eksplisit, isi saja (tetap diprioritaskan).
- Kalau profil HC masih gagal setelah v69, screenshot log APK
  (`dnstt: …`) untuk melihat kandidat mana yang dicoba — penyebab sisa
  yang mungkin: pubkey HC salah salin (64 hex) atau server memblok UDP 53.
