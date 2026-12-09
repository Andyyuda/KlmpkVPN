# v65 — Jalur Khusus Gaya HTTP Custom (SSH WS / SSH WSS / SSH via Xray)

Semua mode baru di versi 65 ini **terpisah total dari jalur SlowDNS** — mode
SlowDNS yang sudah jalan (SSH+SlowDNS, VLESS/VMess/Trojan+SlowDNS) **tidak
diubah satu baris pun**. Keduanya bisa dipakai bergantian di app yang sama.

## Mode baru di dropdown "Metode koneksi"

| Mode | Alur koneksi | Isian wajib |
|---|---|---|
| **SSH WS** | TCP (+payload/bug opsional) → WebSocket → SSH | Host, Port 80/8x, user, pass, **Path WS**, Host header |
| **SSH WSS (WS + TLS)** | TCP (+payload opsional) → TLS (SNI) → WebSocket → SSH | + SNI, port 443 |
| **SSH via VLESS WS** | SOCKS Xray (VLESS WS → server) → SSH | Host=SSH server, Port=port SSH (22), user, pass, **UUID Xray**, Path, Host header |
| **SSH via VLESS WS SSL** | Sama, transport TLS | + SNI, port VLESS (443) |
| **SSH via VMess WS / SSL** | Sama dengan VMess | UUID/alterId di UUID Xray + aid |
| **SSH via Trojan WS SSL** | Sama dengan Trojan | password Xray di field UUID Xray |

Yang **tidak berubah**: mode SSH, SSH SSL/SNI, semua mode VMess/VLESS/Trojan/SS,
semua varian SlowDNS, kalibrasi dnstt, fallback direct, fast-connect.

## Cara mengisi (contoh SSH via VLESS WS)

1. Metode koneksi: **SSH via VLESS WS**.
2. Host & Port = **server SSH** yang mau dituju (mis. `1.2.3.4` port `22`) —
   bukan host VLESS. User/Password = akun SSH.
3. **UUID / password Xray** = UUID VLESS dari provider (kosong = pakai username).
4. **WebSocket path** & **Host header** = path/domain dari akun VLESS provider.
5. VLESS-nya TLS? Pakai mode `SSH via VLESS WS SSL` + isi SNI.

## Requirement server-side

### SSH WS / SSH WSS

Server harus menyediakan **endpoint WebSocket yang meneruskan byte mentah ke
sshd** (bukan WS teks). Contoh nginx (WS → 127.0.0.1:22):

```nginx
location /sshws {
    proxy_pass http://127.0.0.1:22;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_read_timeout 3600s;
}
```

- SSH WS  : listen 80 (tanpa TLS), path sesuai config.
- SSH WSS : listen 443 ssl + `proxy_pass` sama; SNI = domain cert.
- Alternatif: `websockify --stripify` / `ws-tunnel` / `websocketd --binary`.

### SSH via Xray

Akun VLESS/VMess/Trojan dari provider harus **diizinkan merouting ke port 22
server SSH** (banyak provider membatasi port). Kalau server Xray milik sendiri,
contoh outbound/destinasi: set `address` akun mengarah ke server dan tambahkan
rule yang meneruskan ke `127.0.0.1:22` (dokodemo-door / freedom + port forward
iptables `22 -> sshd`). Di autoscript KLMPK: pastikan panel VLESS membolehkan
port 22.

## Implementasi teknis (ringkas)

- `SshEngine.buildTunnel()`: branch `viaXray` (SOCKS5 CONNECT ke Xray lokal
  :1082) dan layer `wsHandshake()` (Upgrade + frame binary) — jalur `sdns`
  lama dibiarkan apa adanya.
- `WebSocketSocket`: Socket palsu mapping stream↔frame WS (mask client,
  auto-pong, fragmentasi dirangkai, close frame → EOF) untuk JSch.
- `XrayEngine`: proto `ssh` → outbound dari `XProto`/`XUser` (VLESS/VMess/
  Trojan/SS), target outbound = serverSSH:port.
- `TunnelService`: Xray upstream di port **1082** terpisah dari tun2socks
  (1081); SSH via Xray = Xray start → SshEngine menyambung lewat SOCKS itu.
- Fix bonus: proto `trojan`/`ss` kini benar-benar menyala di XrayEngine
  (sebelumnya jatuh ke SshEngine — mode ada di UI tapi engine tidak jalan).

## Batasan

- Reality/XHTTP/gRPC untuk SSH-via-Xray belum di UI (bisa lewat import
  berikutnya; yang ada sekarang WS & WS SSL).
- WS decoder mengikuti RFC 6455 inti: binary frame + ping/pong + close +
  fragmentasi; deflate extension tidak dipakai (server jangan aktifkan
  `permessage-deflate` untuk endpoint SSH WS).
