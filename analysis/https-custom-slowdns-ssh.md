# Carrier SlowDNS HC vs 1FT — Kenapa Tetap Bisa Konek Bareng (1 libdns)

> Sumber bukti: bedah [Andyyuda/hcdump](https://github.com/Andyyuda/hcdump)
> (HTTP Custom 8.1.5, `libaio.so` + binding `dev.epro.slowdns`), perilaku
> 1FTunnel, dan format akun autoscript Andyyuda Tunneling.
> Konteks implementasi: v66 dual profil SlowDNS di KlmpkVPN
> (`docs/mode-dual-sdns-v66.md`).

## Pertanyaan

"Carrier-nya HC sama 1FT beda — mana bisa konek nanti?" Kekhawatirannya:
kalau satu app memakai satu libdnstt untuk dua gaya SlowDNS (1FTunnel dan
HTTP Custom), dan kedua gaya "carrier-nya beda", apakah koneksinya jadi
rusak? Jawabannya: **tidak ada yang bentrok**, karena yang membedakan kedua
gaya bukan identitas tunnel-nya, melainkan pilihan jalur pengantar paket
DNS-nya. Dua hal yang sering disebut "carrier" itu beda lapis dan tidak
pernah dicampur:

| Lapis | Isi | Ditentukan siapa |
|---|---|---|
| **Identitas tunnel** | domain NS (`ns-*`/`nsx-*` atau `slow-*`) + public key | autoscript di VPS (dnstt-server) |
| **Jalur pengantar** (yang sering disebut "carrier") | resolver + cara bawa paket: UDP 53, HTTP, DoT | app client per koneksi |

Resolver hanyalah kurir UDP 53: dia menerima query DNS untuk domain NS lalu
meneruskannya ke server otoritatif (dnstt-server di VPS). Resolver tidak
bisa membaca isi tunnel (payload di record, terenkripsi Noise
ChaCha20Poly1305, diotorisasi pubkey). Jadi resolver mana pun yang lolos di
jaringan — DNS operator, 8.8.8.8, atau IP server langsung — mengantar
tunnel **yang sama dengan benar**. "AUTO" di HC dan "AUTO" di 1FTunnel
maknanya sama: pakai DNS jaringan/operator dulu.

## Bukti 1 — API HTTP Custom sendiri: parameter identik dengan dnstt-client

Binding gomobile HC (`dev.epro.slowdns.Slowdns`, dibedah di hcdump
`jadx-api/Slowdns.java`) punya tanda tangan start:

```java
start(ns, pubkey, resolver, endpoint, listen, udpTimeout, flag, domain)
startAutomaticWithSocketProtector(ns, pubkey, resolver, …)        // mode AUTO
startBondedSessionsWithSocketProtector(…, str7, str8, j2, …)      // banyak session digabung
stop() / stopByListen(listen)                                     // stop per-port lokal
isReady(key) / isCalibrationPending(key)
```

Artinya HC **tidak mengganti identitas tunnel** saat mode AUTO — 8 parameter
pertamanya sama persis dengan `dnstt-client -udp RESOLVER -pubkey HEX
DOMAIN 127.0.0.1:PORT` gaya 1FTunnel: NS domain, public key, resolver.
Yang AUTO di HC adalah **cara mengantar** paketnya: di dalam `libaio.so`
ada tiga carrier (`slowdns.DNSPacketConn` UDP 53, `slowdns.HTTPPacketConn`
DNS-over-HTTP, `slowdns.TLSPacketConn` DNS-over-TLS — CGO eksport
`new_slowdns_DNSPacketConn` dll.) plus kalibrasi otomatis yang menguji tier
EDNS dan memilih konfigurasi terbaik (`calibrationChoice`,
`"SlowDNS automatic session: %v"`). Jadi beda "carrier HC vs 1FT" yang
utama hanyalah: HC punya 3 jalur pengantar + kalibrasi, 1FTunnel klasik
pakai UDP 53 dengan daftar kandidat resolver. Identitas dan protokol
tunnelnya (dnstt, turbotunnel + noise) **satu dan sama**.

## Bukti 2 — HC sendiri menjalankan beberapa tunnel bersamaan di satu .so

`stopByListen(listen)` dan varian `startBondedSessions…` membuktikan
`libaio.so` yang sama menampung **beberapa session SlowDNS hidup bersamaan**
— masing-masing dengan NS/pubkey/resolver/port lokal sendiri, bahkan bisa
di-bond jadi satu. Itulah pola "dua SlowDNS, satu library": bukan berbagi
state, melainkan **instance terpisah dengan parameter terpisah**. KlmpkVPN
v66 memakai pola yang sama dengan satu `libdnstt.so`: profil 1FT dan profil
HC adalah dua set parameter lengkap; yang aktif hanya satu per koneksi, dan
kalau suatu saat mau dua-duanya hidup, cukup dua proses dnstt-client dengan
port lokal berbeda — tidak ada state bersama yang bisa saling merusak.

## Bukti 3 — format akun autoscript memang dirancang untuk jaringan yang sama

Satu akun autoscript Andyyuda mengeluarkan **dua blok untuk server yang
sama** (contoh akun 2026-12-09):

| Blok | NS domain | Public key | Jalur |
|---|---|---|---|
| SSH SlowDNS / 1FTunnel | `ns-suwoof` / `nsx-jso6f.klmpk.biz.id` | `6c97ae…` | tunnel 53/UDP |
| HTTP Custom | `slow-suwoof.klmpk.biz.id` | `8926ef…` | tunnel 53/UDP |

Kedua blok tunnelnya **53/UDP ke VPS yang sama** — hanya NS domain dan
key-nya beda (dua instance dnstt-server). Provider tidak akan menyediakan
dua blok untuk SIM/jaringan berbeda kalau keduanya tidak dimaksudkan jalan
dari jaringan yang sama; dua app (1FTunnel dan HC) memang dipakai bergantian
di satu HP pada carrier yang sama.

## Kenapa v66 tetap aman

1. **Tidak ada campuran parameter.** Ganti posisi spinner "Gaya SlowDNS"
   menukar tiga field sekaligus (NS, pubkey, resolver) sebagai satu paket
   di `toServerEntry` — tidak akan pernah ada "resolver HC + NS 1FT" yang
   bisa bikin handshake gagal.
2. **Logika resolver identik untuk kedua profil.** Kosong = AUTO: DNS
   operator/carrier dulu → IP server :53 → 8.8.8.8 (urutan yang terbukti
   jalan, sama dengan makna AUTO di HC maupun 1FTunnel). Field eksplisit
   per profil tetap tersedia, jadi kalau suatu carrier lebih cocok diatur
   manual, tiap profil menyimpan pengaturannya sendiri.
3. **Yang bisa membuat satu gaya gagal adalah filter carrier, bukan
   keberadaan profil lain** — misal query TXT difilter (sudah ditangani
   fork automode 10 record: vx/rx/aaaa/ns/cname/mx/srv/null/a/txt), UDP 53
   ke resolver publik diblok (pakai AUTO/operator), atau rate limit per
   domain NS (provider menyediakan domain alternatif `slow-*` untuk itu —
   justru gunanya ada dua profil).
4. Jalur HC lanjutan (DNS-over-HTTP / DNS-over-TLS ala
   `HTTPPacketConn`/`TLSPacketConn`) adalah opsi masa depan jika ada
   carrier yang memblokir UDP 53 total; bukti implementasinya sudah
   terdokumentasi di hcdump, tetapi untuk autoscript KLMPK kedua blok
   resminya 53/UDP, jadi jalur UDP 53 (yang dipakai libdnstt sekarang)
   sudah menutup kedua gaya.

## Kesimpulan

"Carrier beda" antara HC dan 1FTunnel bukan penghalang konek bareng karena
keduanya berbagi arsitektur dnstt yang sama; yang berbeda hanya pilihan
resolver dan (di HC) jalur pengantar dengan kalibrasi otomatis. Satu
libdnstt melayani kedua gaya sebagaimana satu `libaio.so` HC melayani multi
session: instance terpisah, parameter terpisah, identitas tunnel ditentukan
NS + pubkey dari autoscript. Di v66 profil aktif ditukar utuh sebagai satu
paket, jadi tidak ada kombinasi parameter yang bisa salah pasang.
