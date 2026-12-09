# v66 — Dual Profil SlowDNS (1FTunnel & HTTP Custom), Satu libdnstt

Satu libdnstt.so (fork automode 10-mode) yang sama kini dipakai untuk **dua
profil SlowDNS** pilihan — persis dua gaya yang keluar dari autoscript
Andyyuda Tunneling:

| | Profil 1: 1FTunnel / VPN Custom | Profil 2: HTTP Custom (HC) |
|---|---|---|
| Nameserver | `ns-*` / `nsx-*.domain` (blok SSH SlowDNS & 1FTunnel) | `slow-*.domain` (blok HC) |
| Public Key | dari blok 1FTunnel | dari blok HC — **beda key!** |
| Resolver | kosong = AUTO (carrier), bisa `8.8.8.8:53` | kosong = AUTO/operator |
| Dipakai oleh | SSH/SSL, SSH WS, VLESS/VMess/Trojan+SlowDNS | sama saja |

Pemilihnya ada di dialog config: buka SlowDNS → **"Gaya SlowDNS"** →
`1FTunnel / VPN Custom` atau `HTTP Custom (slow-*)`. Field yang tampil
mengikuti profil; **profil aktif** yang dikirim ke DnsttEngine. Dengan satu
config user bisa menyimpan kedua profil (1FT + HC) dan pindah hanya dengan
ganti spinner — tidak perlu buat dua config.

Contoh dari akun autoscript (2026-12-09):
- 1FT: NS `nsx-jso6f.klmpk.biz.id`, key `6c97ae…`, DNS `8.8.8.8:53` atau AUTO,
  host SSH `zlkfyr.klmpk.biz.id:22`.
- HC: NS `slow-suwoof.klmpk.biz.id`, key `8926ef…`, resolver AUTO/operator,
  SSH target sama.

## Keputusan penting

- **libdnstt TIDAK diubah** (1 libdns): DnsttEngine menerima NS/pubkey/resolver
  dari `ServerEntry` — layer config kini memilih profil mana yang diisi ke
  field itu. Jalur SSH+SlowDNS lama dan jalur Xray+SlowDNS (dnstt → xray ws
  no-TLS) keduanya otomatis mengikuti profil aktif.
- Urutan resolver tetap gaya NS Tunnel Pro (terbukti di carrier): resolver
  eksplisit → DNS carrier (AUTO/operator untuk HC) → IP server :53 → 8.8.8.8.

## Inject gaya HTTP Custom

`sendPayload` sekarang mengenal placeholder HC: **`[ua]`** (User-Agent Chrome
Android), **`[method]`** (GET), **`[version]`** (HTTP/1.1), plus `[hostname]`
(host koneksi). Payload HC seperti di akun autoscript —
`GET / HTTP/1.1[crlf]Host: [host][crlf]Connection: Upgrade[crlf]User-Agent: [ua][crlf]Upgrade: websocket[crlf][crlf]`
— bisa ditempel mentah ke field Payload (mode SSH WS / SSH) tanpa diedit.

## Yang tidak berubah

Mode v64/v65 semuanya utuh: SSH, SSH SSL/SNI, SSH WS/WSS, SSH via
VLESS/VMess/Trojan WS(+SSL), semua mode Xray, fallback direct, fast-connect,
auto-reconnect. v66 = tambahan, bukan perombakan.
