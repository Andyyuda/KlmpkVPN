# Bedah HTTP Custom 8.1.5 — Cara Menangani SlowDNS & SSH

> Analisa reverse-engineering untuk referensi pengembangan KlmpkVPN.
> Target: `xyz.easypro.httpcustom` v8.1.5 (versionCode 942).
> Metode: ekstraksi APKM → jadx 1.5 (5 dex, 10.111 kelas) + analisa binary native (`strings`, pemetaan JNI/CGO).
> Tanggal: 2026-12-09.

---

## 1. Ringkasan eksekutif

HTTP Custom **tidak** menulis sendiri client SlowDNS/SSH-nya di Java. Seluruh engine inti dikompilasi
menjadi **satu monolith Go** bernama `libaio.so` (42,8 MB) yang berisi:

| Komponen | Asal | Fungsi |
|---|---|---|
| **dnstt** (David Fifield, bamsoftware) + fork internal | `www.bamsoftware.com/git/dnstt.git` | SlowDNS — 3 carrier: DNS (UDP 53), HTTP, TLS |
| **x/crypto/ssh** (Go) | golang.org/x/crypto/ssh | Client SSH lengkap (banner `SSH-2.0-OpenSSH_8.9p1`) |
| **Xray-core** | github.com/xtls/xray-core | VMess/VLESS/Trojan/SS, ws/grpc/xhttp/httpupgrade/mkcp/finalmask, REALITY |
| **wireguard-go** | Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s, UAPI | tunnel WireGuard |
| **gVisor netstack** | pkg/tcpip/* | TCP/IP userspace |
| **quic-go fork Psiphon-Labs** | github.com/Psiphon-Labs/quic-go | QUIC/HTTP3 |
| **uTLS** | hellochrome_auto, hellofirefox_120, hellosafari_16_0 | Spoof fingerprint TLS |
| **pion/webrtc** | ICE/DTLS/SCTP | (transport eksperimental) |
| **meek + miekg/dns + grpc + hysteria(brutal)** | beragam | utilitas transport/lainnya |

Lapisan Java hanyalah **shell tipis** (gomobile bind) + obfuscator native; badan logika app
diganti dispatcher `szepgyrk.longktebfdic0(<seed>)` yang dijalankan lewat native.

**Implikasi utama untuk KlmpkVPN:** SlowDNS HTTP Custom = **dnstt asli + kalibrasi otomatis**
(bukan fork autoscript), SSH-nya = **Go crypto/ssh dengan keepalive + retry policy + uTLS**,
bukan JSch. Detail di bawah.

---

## 2. Struktur paket & library native

File unduhan berformat **APKM** (bundle): `base.apk` (5 dex) + `split_config.arm64_v8a.apk` (native)
+ `split_config.xhdpi.apk`.

Native libs (arm64-v8a):

| Lib | Ukuran | Isi |
|---|---|---|
| `libaio.so` | 42,8 MB | Monolith Go: dnstt + ssh + xray + wg + netstack + quic + utls (gomobile bind `dev.epro.*`) |
| `libf2c.so` | 16,1 MB | Komponen native tambahan (stripped) |
| `libruntime.so` | 6,9 MB | Runtime obfuscator native (badan logika app) |
| `liblitevpn.so` | 6,8 MB | Core VPN C (tun, "via UDP", base64) |
| `libsqlcipher.so` | 2,3 MB | DB profil terenkripsi (SQLCipher) |
| `libhev-socks5-tunnel.so` | 333 KB | hev-socks5-tunnel (sama seperti yang dipakai KlmpkVPN) |
| `libtun2socks.so` | 204 KB | tun2socks lama (`SocksUdpClient_*`) |
| `libcodec.so` | 107 KB | **Codec config**: `JNI_OnLoad` + `RegisterNatives` dinamis → `HcrNativeCodec.transform(byte[] in, byte[] out, int, long, boolean, int)` |
| `libpolicy.so` | 231 KB | Kebijakan/integritas |

Binding gomobile (Java, `dev.epro.*`): `mobile` (session master), `relay` (SSH),
`slowdns`, `xray` (Controller stats), `session`, `sock5tunnel`, `tun2socks`, `litevpn`.

Namespace CGO di libaio: `proxymobile` (32 ekspor), `proxyrelay` (40), `proxyslowdns` (42),
`proxyxray` (42), `proxysession` (6) — ekspor C dipanggil lewat `RegisterNatives` dari lapisan Java.

---

## 3. SlowDNS — implementasi dnstt + kalibrasi otomatis

### 3.1 Identifikasi

Bukti di `libaio.so` (symbol Go, tidak bisa di-strip dari binary Go):

```
-www.bamsoftware.com/git/dnstt.git/turbotunnel
-www.bamsoftware.com/git/dnstt.git/noise/hcauth
-www.bamsoftware.com/git/dnstt.git/internal/calibration
*turbotunnel.ClientID / QueuePacketConn / RemoteMap / taggedPacket
*slowdns.DNSPacketConn / HTTPPacketConn / TLSPacketConn
github.com/miekg/dns
```

Jadi HTTP Custom memakai **dnstt asli karya David Fifield** (turbotunnel + noise handshake
`Noise_..._BLAKE2s` 25519 + ChaCha20Poly1305, otorisasi pubkey) — basis yang sama dengan
fork dnstt yang dipakai KlmpkVPN — lalu menambahkan lapisan kalibrasi sendiri.

### 3.2 Tiga carrier (bukan hanya UDP 53)

| Carrier | Struct | Arti |
|---|---|---|
| **DNS** | `slowdns.DNSPacketConn` | Query DNS UDP 53 klasik (payload di TXT), seperti dnstt-client `-udp` |
| **HTTP** | `slowdns.HTTPPacketConn` | Query DNS dibawa lewat **HTTP** ke server (carrier alternatif kalau UDP 53 diblok/dibatasi) |
| **TLS** | `slowdns.TLSPacketConn` | DNS over TLS (DoT) ke nameserver |

CGO eksportnya: `new_slowdns_DNSPacketConn`, `new_slowdns_HTTPPacketConn`,
`new_slowdns_TLSPacketConn` — mode dipilih sesuai kondisi jaringan.

### 3.3 Sistem kalibrasi otomatis (kunci keunggulannya)

Struct + string kalibrasi yang ditemukan:

```
*slowdns.calibrationChoice
*slowdns.calibrationQuality
*slowdns.calibrationCacheEntry / calibrationCacheKey
*slowdns.calibrationResponseEvidence
*calibration.Sample
"SlowDNS automatic session: %v"
"calibration largest reply: %d"
"short record calibration did not receive the requested EDNS response tier"
```

Maknanya: sebelum tunnel dipakai, client **menguji beberapa konfigurasi kandidat** (carrier,
ukuran payload per query via tier EDNS, dll.), menyimpan bukti respons (`ResponseEvidence`)
dan kualitas terukur (`Quality`), meng-cache hasilnya (`CacheEntry/Key`), lalu memilih
konfigurasi terbaik (`calibrationChoice`) secara otomatis — `"SlowDNS automatic session"`.

### 3.4 API start (matriks mode session)

Binding `dev.epro.slowdns.Slowdns` (gomobile) mengekspos matriks cara start:

```
start(ns, pubkey, resolver, endpoint, listen, udpTimeout, flag, domain)                    // manual
startWithSocketProtector(..., DestinationObserver, SocketProtector)
startWithDestinationObserver(..., DestinationObserver)
startAutomaticWithSocketProtector(...)          // pilih otomatis
startCalibratedSessionsWithSocketProtector(..., s8, s9, l, z)
startCalibratedLimitedSessionsWithSocketProtector(..., z, l1, l2)
startLimitedSessionsWithSocketProtector(...)    // payload dibatasi
startBondedSessionsWithSocketProtector(...)     // gabung banyak session
startConfiguredWithSocketProtector / startConfiguredSessionsWithSocketProtector  // preset
stop() / stopByListen(listen)                   // stop per-port (multi session!)
isReady(key) / isCalibrationPending(key) / takeStartupTimeout(key, key2)
```

Pelajaran: **multi-session** (bisa beberapa tunnel SlowDNS hidup bersamaan, di-stop
per-listen-port), ada **startup timeout** yang bisa diambil (`takeStartupTimeout` —
default dikalibrasi, bukan hardcode), dan kalibrasi bisa **dipending**
(`isCalibrationPending`) sehingga UI bisa menunggu probe selesai sebelum meneruskan trafik.

### 3.5 Proteksi socket (anti loop VPN)

`SocketProtector.protect(fd)` diimplementasi Java sebagai `VpnService.protect(fd)`
(`proxySocketProtector` → callback ke `CustomVpnService`). Paket DNS keluar 53 dari
proses app dilindungi dari tunnel VPN-nya sendiri — pola yang sama seperti KlmpkVPN
(hanya beda: di HTTP Custom semuanya lewat satu callback Go).

---

## 4. SSH — Go x/crypto/ssh di paket `relay`

### 4.1 Identifikasi

```
SSH-2.0-OpenSSH_8.9p1                       ← banner client (spoof ke OpenSSH 8.9)
ssh-connection, direct-tcpip, direct-streamlocal@openssh.com
curve25519, ML-KEM-768 (post-quantum), rsa-sha2-256/512, ssh-ed25519
chacha20-poly1305@openssh.com
diffie-hellman-group14-sha256, diffie-hellman-group16-sha512
hmac-sha2-256-etm@openssh.com, hmac-sha2-512-etm@openssh.com
ping@openssh.com                            ← keepalive ekstensi OpenSSH
"SSH host key mismatch" / "SSH connection failed"   ← pesan error mereka
ssh: unable to authenticate, attempted methods %v, no supported methods remain
```

Semua ada di `libaio.so` — client SSH-nya **Go x/crypto/ssh modern** (dukungan ML-KEM-768
menunjukkan versi x/crypto terbaru), di dalam paket Go bernama **`relay`**.

### 4.2 API & kontrol

Binding `dev.epro.relay`:

- `Relay.newClientSession(RuntimeHost)` → `ClientSession`
- `ClientSession`: `startConfig(String)`, `stop()`, `localPort()`, `updatePolicy()`,
  `setDestinationObserver()`, `setServerAddressResolver()`, `setRetryHandler()`,
  `reconnectVersion()`, `lastRetryError()`
- `RuntimeHost` (callback Java): `onState`, `onDialing`, `onActive`, `onListening(port)`,
  `onError`, `onRetry(attempt, n)`, `onReconnectLimitReached(n)`,
  `onTrafficRateLimits(up, down)`, `onClientRegion`, `protect(fd)`
- `ServerAddressResolver.lookup(host)` → DNS host server dikerjakan **di sisi Java**
  (bisa diblokir/dialihkan app), hasilnya dikirim balik ke Go.

Konfigurasi session dikirim sebagai **string config** (`startConfig(String)` — JSON/proto
dari lapisan obfuscated) berisi antara lain `host`, `port`, `user`, `mode`, dan field
`keep_alive` (protobuf `varint,4,opt,name=keep_alive`) — **keepalive dikonfigurasi
ekspresit**, bukan default.

### 4.3 Reconnect & rate-limit (fitur komersial)

```
"max_reconnect_attempts must be zero or greater"
onReconnectLimitReached(n) / updatePolicy() / reconnectVersion() / reconnectRecoveredVersion()
onTrafficRateLimits(up, down)
```

Client punya **policy reconnect** yang bisa di-update runtime (server bisa mengubah
batas), versi reconnect untuk recover mulus, dan **rate limit per-direction dari
server** — ini mesin billing/kuota mereka.

### 4.4 Payload / bug / SSL

Semua diproses **di Go sebelum handshake SSH**:

```
GET / HTTP/1.1            ← payload httpupgrade/fronting
Connection: Upgrade
CONNECT %s HTTP/1.1       ← payload proxy/CONNECT
HTTP/1.1 407 Proxy Authentication Required   ← respons proxy dihandle
uTLS: hellochrome_auto / hellofirefox_120 / hellosafari_16_0 / helloios_13...
"MITM freedom RAW TLS", "Domain Fronting certificate"
```

Artinya mode SSH:
- **SSH langsung** → TCP ke server.
- **SSH + payload** → kirim payload kustom (dari config user, verbatim) dulu, lalu SSH.
- **SSH SSL** → TLS wrap dengan **fingerprint browser palsu (uTLS)** — bukan JSch
  biasa; ini yang membuat koneksi SSL-nya lolos DPI/perangkat yang membedakan
  fingerprint TLS aplikasi vs browser.

### 4.5 Tun & routing

- `liblitevpn.so` (C) → interface tun; `libhev-socks5-tunnel.so` / `libtun2socks.so`
  → forwarding SOCKS; di dalam libaio juga ada **gVisor netstack** (`pkg/tcpip/...`)
  sebagai TCP/IP userspace alternatif.
- Xray-core di-embed untuk mode vmess/vless/trojan/ss: JNI
  `Java_dev_epro_xray_Controller_queryStats / queryAllOutboundTrafficStats`; transport
  yang didukung mencakup `ws, grpc, xhttp, httpupgrade, mkcp (header-dns/utp/wireguard,
  salamander), h2, finalmask (xdns)`, security `tls, reality, fakedns`.

---

## 5. Obfuscasi & penyimpanan data

- Lapisan Java app hampir semua **shell**: badan method diganti
  `szepgyrk.longktebfdic0(<seed>)` + native state-machine (`private static native int
  xxxxx(Object[])`) — string & flow dieksekusi lewat native, sehingga grep Java tidak
  menemukan logika. Pemanggilan engine tetap terlihat lewat binding `dev.epro.*`.
- `libcodec.so` (107 KB): `JNI_OnLoad` + `RegisterNatives` → `HcrNativeCodec.transform`
  (transform stream byte — codec/obfuscasi data konfigurasi/koneksi).
- Database profil pakai **SQLCipher** (terenkripsi). Untuk membaca config user yang
  tersimpan (payload, bug, kredensial), alat yang relevan:
  https://github.com/kralonur/multi-vpn-decryptor-rs — mendukung format config banyak
  app tunneling. Untuk analisa arsitektur di dokumen ini decryptor tidak dibutuhkan
  (arsitektur terbaca dari binding + binary Go), tapi berguna kalau ingin membedah
  isi config terenkripsi.

---

## 6. Pelajaran untuk KlmpkVPN

| # | Praktik HTTP Custom | Status KlmpkVPN | Rekomendasi |
|---|---|---|---|
| 1 | dnstt asli + **kalibrasi otomatis** carrier/payload (EDNS tier, cache, evidence) | Fork dnstt + probe banner manual + auto resolver | Tambah kalibrasi: ukur respons terbesar per resolver/mode sebelum pakai; cache hasil per jaringan |
| 2 | 3 carrier SlowDNS: DNS/HTTP/TLS | Hanya DNS (UDP 53) | Carrier HTTP/TLS sebagai fallback saat UDP 53 diblokir |
| 3 | **Multi-session SlowDNS** (stop per-port, bonded sessions) | Satu session | Multi-session opsional untuk gabung bandwidth |
| 4 | SSH = Go crypto/ssh modern (chacha20, curve25519, **ML-KEM-768**, keepalive `ping@openssh.com`) | JSch (cipher lama) | Pertimbangkan pindah ke libssh2/Go crypto-ssh binding; minimal aktifkan keepalive agresif |
| 5 | **Retry policy + reconnect version** (recover tanpa putus, batas dari server) | Retry loop sederhana | Tambah reconnect bertahap + backoff + batas yang bisa diubah |
| 6 | **uTLS fingerprint** (chrome/firefox/safari) untuk mode SSL | TLS Java standar | Utamakan utls-ala browser di mode SSL (atau konst SNI+ALPN yang wajar) |
| 7 | Payload/CONNECT/407 diproses di engine sebelum SSH ✓ (400 tidak memutus) | Sudah sama (v64: lanjut on 4xx) ✓ | Sudah sejalan |
| 8 | Semua engine dalam 1 binary Go + JNI | Banyak binary kecil (dnstt, hev, xray) | Tidak wajib diubah; pola HTTP Custom mempermudah sinkronisasi versi |
| 9 | `ServerAddressResolver.lookup` di Java → app bisa memilih DNS sendiri | Resolver di engine | Pola bagus untuk fallback DNS per-jaringan |

## 7. Bukti (cuplikan string asli libaio.so)

<details>
<summary>Daftar bukti utama (klik untuk buka)</summary>

```
_cgoexp_*_new_slowdns_DNSPacketConn / HTTPPacketConn / TLSPacketConn
_cgoexp_*_proxyslowdns__Start / _StartAutomaticWithSocketProtector
_cgoexp_*_proxyslowdns__StartCalibratedSessionsWithSocketProtector
_cgoexp_*_proxyslowdns__StartBondedSessionsWithSocketProtector
_cgoexp_*_proxyslowdns__StartLimitedSessionsWithSocketProtector
_cgoexp_*_proxyslowdns__StartConfiguredSessionsWithSocketProtector
_cgoexp_*_proxyslowdns__TakeStartupTimeout / _StopByListen
-www.bamsoftware.com/git/dnstt.git/turbotunnel
-www.bamsoftware.com/git/dnstt.git/noise/hcauth
-www.bamsoftware.com/git/dnstt.git/internal/calibration
*slowdns.calibrationChoice / calibrationQuality / calibrationCacheEntry
*slowdns.calibrationResponseEvidence / calibration.Sample
"SlowDNS automatic session: %v"
"calibration largest reply: %d"
"short record calibration did not receive the requested EDNS response tier"
github.com/miekg/dns.(*A).unpack  (parser DNS)
SSH-2.0-OpenSSH_8.9p1
chacha20-poly1305@openssh.com, diffie-hellman-group14-sha256
diffie-hellman-group16-sha512, hmac-sha2-256-etm@openssh.com
ping@openssh.com, direct-tcpip, direct-streamlocal@openssh.com
"SSH host key mismatch", "SSH connection failed"
"max_reconnect_attempts must be zero or greater"
Java_dev_epro_xray_Controller_queryStats / queryAllOutboundTrafficStats
Java_dev_epro_relay_ClientSession_startConfig / updatePolicy / localPort
Java_dev_epro_relay_Relay$proxyRuntimeHost_onTrafficRateLimits / onReconnectLimitReached
github.com/xtls/xray-core/...  transport/internet/finalmask/xdns
Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s (wireguard-go)
pkg/tcpip/* (gVisor netstack)
github.com/Psiphon-Labs/quic-go (fork QUIC Psiphon)
hellochrome_auto, hellofirefox_120, hellosafari_16_0 (uTLS)
GET / HTTP/1.1 + Connection: Upgrade + CONNECT %s HTTP/1.1
HTTP/1.1 407 Proxy Authentication Required
```
</details>

---

*Analisa ini dilakukan untuk keperluan interoperabilitas & riset internal KlmpkVPN.
Seluruh bukti berasal dari binary yang disediakan sendiri oleh pemilik repo.*
