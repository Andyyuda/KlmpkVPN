KLMPK VPN

Owner: Andyyuda
Terima kasih kepada IDLVPN sebagai source awal.

CARA PAKAI
1. Isi akun SSH di halaman utama dengan format Host:Port@Username:Password
2. Buka menu "Profil Manual (Payload/SNI)", pilih mode lalu isi sendiri Host, Port, Proxy, Payload, dan SNI
3. Tekan Simpan, lalu tekan START

MODE YANG DIDUKUNG
- SSH Direct        : langsung ke server SSH tanpa payload
- SSH Payload       : injeksi payload HTTP (bug host) — isi Host, Port, Proxy, Payload
- SSH SSL           : SSH lewat TLS ke port SSL — isi Host, Port SSL, SNI (opsional)
- SSH SSL + Payload : TLS lalu payload — gabungan dua di atas

CATATAN
- SlowDNS belum didukung di versi ini (field tersimpan di config, diabaikan)
- Android 5.0+ (API 21), disarankan Android 10+
