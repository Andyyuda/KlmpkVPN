# v67 — Urutan HC di Mode SSL (TLS dulu, payload di dalam TLS) + Upgrade Anti-Gagal

## Gejala yang dilaporkan (log v64)

```
Koneksi via proxy 104.18.17.214:443 + payload kustom
Mengirim payload (153 byte)…
Respons bug/proxy: HTTP/1.1 400 Bad Request
Bukan 2xx — lanjut TLS tetap…
TLS wrap ke zlkfyr.klmpk.biz.id:443 (SNI: zlkfyr.klmpk.biz.id)…
SSH engine error: javax.net.ssl.SSLException: Unable to parse TLS packet header
```

Sementara di HTTP Custom koneksi ke server yang sama jalan, dengan log
"403 … lalu 101 … jalan".

## Akar masalah: urutan lapisan, bukan kode status

Mode **SSH SSL/SNI** lama mengirim payload **polos (plaintext) SEBELUM TLS**.
Port 443 CDN seperti Cloudflare hanya menerima TLS — payload plaintext
membuat front membalas **400** dan **menutup koneksi**; TLS wrap berikutnya
membaca stream yang sudah mati → `Unable to parse TLS packet header`.
Server tidak pernah sampai menukar banner SSH.

HTTP Custom tidak pernah melakukan itu. Di mode SSL-nya (bukti bedah
[hcdump](https://github.com/Andyyuda/hcdump)): **handshake TLS dulu**
(SNI + fingerprint browser uTLS), baru payload dikirim **DI DALAM TLS**,
lalu stream SSH. Status 4xx di log HC pun tidak menggagalkan apa pun — HC
melanjutkan, karena front yang menolak request pertama (403) bisa saja
menerima request berikutnya di koneksi yang sama, lalu upgrade berikutnya
dijawab **101 Switching Protocols** — itulah pola "403 lalu 101, jalan"
yang terlihat di log HC.

## Perubahan v67 (SshEngine)

1. **Mode SSH SSL/SNI dengan payload kini memakai urutan HC dulu**:
   TCP → TLS (SNI) → payload di dalam TLS → baca respons (4xx diabaikan,
   ala HC) → handshake SSH. Kalau urutan HC gagal sebelum SSH (front
   ternyata bukan TLS sungguhan), otomatis **fallback ke urutan lama**
   (payload → TLS) sehingga config yang sudah jalan tidak rusak.
2. **Mode SSH WS/WSS: upgrade dikirim maksimal 2×** — kalau respons
   pertama bukan 101 (mis. 403 dari probe/front), request dikirim ulang di
   koneksi yang sama, persis pola "403 lalu 101" HC.
3. `rawPin` (PushbackInputStream) kini juga dipakai di mode SSL: byte yang
   terlanjur terbaca saat membaca respons payload **di dalam TLS** tidak
   hilang dari stream SSH (sebelumnya hanya mode non-SSL yang memakai,
   dan byte sisa pra-TLS dibuang saat TLS wrap).

## Kenapa banner server tidak muncul di HC

Banner SSH (`SSH-2.0-…`) ditukar **di dalam engine Go HC**
(`x/crypto/ssh`, banner client bahkan dipalsukan jadi
`SSH-2.0-OpenSSH_8.9p1`): library mengonsumsi banner untuk handshake dan
tidak pernah menampilkannya — log HC hanya menampilkan kejadian transport
(status HTTP, kalibrasi, "connected"). Server **tetap** mengirim banner;
HC saja yang tidak menampilkannya. KlmpkVPN sengaja menampilkan banner
(probe SlowDNS dan handshake SSH) supaya ketahuan tunnel hidup sampai sshd.

## Panduan mode untuk server autoscript (blok akun)

| Front di akun | Mode yang tepat di KlmpkVPN |
|---|---|
| Port SSH SSL WS 443 (CDN/TLS) | **SSH WSS** atau SSH SSL/SNI (v67 otomatis urutan HC) |
| Port SSH WS 80/8080/… | SSH WS |
| SlowDNS 53/UDP | SSH + SlowDNS (profil 1FT atau HC) |

Mode lama lainnya tidak berubah.
