# KlmpkVPN (SSH Edition)

Klien tunnel Android sederhana mode SSH dengan payload injection, SSL, dan SNI —
gaya HTTP Custom: isi akun, isi profil, tekan START.

```
Owner   : Andyyuda
Base    : sing-box engine (libcore) + JSch
License : GPL-3.0
```

## CARA PAKAI

1. Isi akun SSH di halaman utama dengan format `Host:Port@Username:Password`
2. Buka menu **"Profil Manual (Payload/SNI)"**, pilih mode lalu isi sendiri
   Host, Port, Proxy, Payload, dan SNI
3. Tekan **Simpan**, lalu tekan **START**

Mode: **Direct**, **Payload (inject)**, **SSL**, **SSL + Payload**.
SlowDNS belum didukung di versi ini.

## Format config JSON

Config dapat di-impor/ekspor dari menu **Config** dengan format klasik:

```json
{
  "Version": "59",
  "ReleaseNotes": "...",
  "Servers": [ { "ServerIP": "", "ServerPort": "", "Payload": "", "SNI": "", ... } ]
}
```

## Build

Butuh JDK 17, Android SDK (platform 35, build-tools 35, NDK 25.0.8775105), Go 1.26.x:

```bash
./run lib core                          # bangun libcore.aar (engine sing-box)
./gradlew --no-daemon app:assembleRelease
# hasil: app/build/outputs/apk/release/*.apk
```

CI GitHub Actions: setiap push branch `main` membangun APK (artifact
`KlmpkVPN-APK`), setiap push tag `v*` otomatis membuat **GitHub Release**.

## Kredit

- [MatsuriDayo / NekoBoxForAndroid](https://github.com/MatsuriDayo) — engine & basis
- [sing-box](https://github.com/SagerNet/sing-box) — core
- [JSch (mwiede fork)](https://github.com/mwiede/jsch) — SSH client
- IDLVPN — source awal (per pemilik project)
