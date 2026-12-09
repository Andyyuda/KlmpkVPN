# KLMPK VPN

Aplikasi VPN Android untuk jaringan KLMPK — Owner: **Andyyuda**.

Gabungan gaya **1FTunnel** (config manual, payload/bug injek) dan **IDLVPN**
(mesin SSH + V2Ray/Xray + tun2socks), dibuat untuk kebutuhan internal komunitas.

## Fitur

- **Tunnel lengkap**: SSH (payload injek + proxy/bug), SSH SSL/SNI (TLS over
  payload), VMess, VLESS, Trojan, Shadowsocks — semua trafik Android
  dirouting lewat tun2socks [hev-socks5-tunnel](https://github.com/heiher/hev-socks5-tunnel).
- **Dual profil SlowDNS, satu libdnstt** (v66): pilih gaya **1FTunnel / VPN
  Custom** (`ns-*`/`nsx-*`) atau **HTTP Custom** (`slow-*`, pubkey beda) di
  satu config — keduanya jalan di libdnstt fork automode yang sama, SSH dan
  Xray ikut profil aktif. Placeholder payload gaya HC: `[ua] [method]
  [version] [hostname]` + placeholder lama.
- **Urutan HC di mode SSL + upgrade anti-gagal** (v67): SSH SSL/SNI kini
  TLS dulu → payload **di dalam TLS** (ala HTTP Custom; payload polos
  sebelum TLS mematikan koneksi di port 443 CDN → 400 + "Unable to parse
  TLS packet header"), fallback otomatis ke urutan lama. Mode WS mengirim
  ulang upgrade sekali kalau respons pertama bukan 101 — pola "403 lalu
  101" ala HC. Lihat [docs/mode-ssl-hc-v67.md](docs/mode-ssl-hc-v67.md).
- **Ping lewat tunnel + banner server + log berwarna** (v68): auto-ping &
  "PING SEKARANG" memakai SOCKS5 CONNECT lewat tunnel (target 1.1.1.1:53)
  — tidak lagi timeout palsu saat VPN aktif (socket lama masuk TUN lalu
  dihubungkan dari VPS ke server sendiri, sering ditolak firewall);
  auto-ping hanya menulis log saat status berubah (anti-banjir). Banner
  SSH server (`SSH-2.0-…`) kini tampil di log semua mode (peek transparan,
  JSch tidak berubah). Baris log diwarnai: merah gagal/error, kuning
  peringatan, hijau sukses/banner/ping. Lihat
  [docs/ping-banner-v68.md](docs/ping-banner-v68.md).
- **Profil HC SlowDNS konek** (v69): payload dikirim **lewat tunnel** dulu
  di probe & koneksi SSH (ala HTTP Custom — router instansi `slow-*`
  merouting per path HTTP, stream mentah tanpa payload tidak dijawab);
  urutan resolver baru menaruh **IP server :53 di depan** (delegasi NS
  NXDOMAIN di resolver publik — terverifikasi langsung; dnstt-server
  otoritatif menjawab kedua NS). Profil 1FT tidak berubah. Lihat
  [docs/sdns-hc-v69.md](docs/sdns-hc-v69.md).
- **Jalur khusus gaya HTTP Custom** (v65): **SSH WS / SSH WSS** (WebSocket
  upgrade → SSH) dan **SSH via VLESS/VMess/Trojan WS (+SSL)** — SSH menyambung
  lewat SOCKS outbound Xray; jalur SlowDNS lama tidak disentuh.
- **Config manual ala 1FTunnel** (v61): semua field kosong saat baru — host,
  port, user/UUID, password, SNI, payload, proxy IP:port diisi sendiri.
  Placeholder payload didukung: `[host] [port] [user] [pass] [proxy]
  [proxy_port] [crlf] [lf] [cr]`.
- **Import link** (v62): tempel link `vmess://` (base64 JSON — WS/gRPC/XHTTP/TCP,
  TLS atau no-TLS), `vless://` (WS/gRPC/Reality), `trojan://`, `ss://`,
  `ssh://user:pass@host:port` — satu per baris, langsung jadi config.
- **Fix STOP VPN** (v62): fd TUN yang di-detach ke tun2socks kini ditutup saat
  STOP — interface VPN benar-benar putus, ikon kunci hilang dari status bar.
- **Tahan hidup**: wake lock + whitelist battery optimization + restart STICKY
  (tunnel nyala lagi walau proses dibunuh sistem/OEM).
- Banyak config tersimpan, pindah-pindah lewat dropdown. Editor, hapus,
  semuanya di app.

## Cara pakai

Lihat [docs/CARA-PAKAI.txt](docs/CARA-PAKAI.txt) — instalasi, buat config
manual, import link akun provider (contoh akun vmess WS-TLS/WS/gRPC/XHTTP),
dan catatan versi. Mode baru: [docs/mode-hc-v65.md](docs/mode-hc-v65.md) dan
[docs/mode-dual-sdns-v66.md](docs/mode-dual-sdns-v66.md).

## Build

### Otomatis (GitHub Actions)

Setiap push ke `main` (atau klik *Run workflow*) memicu workflow
[Build APK](.github/workflows/build.yml): Gradle 8.7 + JDK 17 →
`assembleRelease` (signed dengan `app/klmpk-keystore.jks`) → APK terbit
sebagai **artifact** `KLMPKVPN-APK`. Tag `v*` juga dibuatkan **Release**.

### Lokal

```bash
./gradlew --no-daemon assembleRelease
# hasil: app/build/outputs/apk/release/app-release.apk
```

Butuh JDK 17; Android SDK 34 diambil otomatis oleh AGP. Natives (`libxray.so`,
`libhev-socks5-tunnel.so`) di-ship prebuilt di `app/src/main/jniLibs/arm64-v8a/`
(tak perlu NDK).

## Struktur

```
app/src/main/java/com/klmpk/vpn/
  MainActivity.kt   UI: config manual, import link, start/stop, log
  TunnelService.kt  VpnService + tun2socks + teardown fd TUN
  SshEngine.kt      SOCKS5 server + SSH (jsch fork mwiede) + payload injek
  XrayEngine.kt     Core Xray: vmess/vless/trojan/ss, ws/grpc/xhttp/tcp, reality
  ConfigStore.kt    Penyimpanan config user (JSON di filesDir)
  Config.kt         Model ServerEntry
  LogBus.kt         Bus log realtime ke layar
scripts/build.sh    Helper build lokal
```

## Catatan keamanan

Repo ini (secara default) dibuat **private** karena berisi keystore tanda
tangan APK (`app/klmpk-keystore.jks` + password di `app/build.gradle`) —
siapa pun yang punya akses repo bisa menandatangani APK sebagai KLMPK VPN.
Kalau mau dibuat publik, pindahkan dulu keystore ke GitHub Secrets dan hapus
dari riwayat git.

## Kredit

- [Xray-core](https://github.com/XTLS/Xray-core) — mesin V2Ray/Xray
- [hev-socks5-tunnel](https://github.com/heiher/hev-socks5-tunnel) — tun2socks
- [jsch fork mwiede](https://github.com/mwiede/jsch) + BouncyCastle — SSH
- 1FTunnel & IDLVPN — inspirasi alur config & tunnel
