package com.klmpk.vpn

import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

object LogBus {
    private val lines = ArrayDeque<String>()

    @Volatile
    var listener: ((String) -> Unit)? = null

    // Pesan operasional bertele-tele — TIDAK ditampilkan di log UI biar tampilan
    // simple seperti app VPN pada umumnya (banner VPS + status penting saja).
    // Yang tampil: banner server, Mode, Menghubungkan, AKTIF/Terhubung, Ping,
    // DISCONNECT/STOP, sambung-ulang, dan semua pesan gagal/error.
    private val HIDDEN = listOf(
        "xray: ",                      // output binary xray (banyak & teknis)
        "dnstt: ",                     // output binary dnstt + mencoba resolver
        "dnstt-client(fork automode)", // detail kandidat resolver
        "dnstt probe",                 // detail probing tunnel
        "SlowDNS siap",                // redundant — AKTIF ✓ muncul kemudian
        "SlowDNS: paket UDP 53",       // teknis (carrier blokir UDP, retry)
        "SOCKS5 lokal",
        "SOCKS conn",
        "SOCKS upstream",
        "DNS relay",
        "Gagal buka channel",
        "TUN fd=",
        "tun2socks",
        "Fast connect:",
        "WakeLock",
        "SSH terhubung (",             // redundant — AKTIF ✓ yang tampil
        "SSH via SlowDNS tunnel",
        "SSH via Xray (",
        "SSH engine berhenti",
        "Urutan HC",
        "Koneksi via proxy",
        "Mengirim payload",
        "CONNECT ke ",
        "Respons bug/proxy",
        "Respons WS:",
        "Bukan 101",
        "Bukan 2xx",
        "Front tidak membalas",
        "TLS wrap",
        "WebSocket Upgrade",
        "Layer WebSocket",
        "Mode efektif",
        "Akun: "
    )

    @Synchronized
    fun post(msg: String) {
        if (HIDDEN.any { msg.startsWith(it) }) return
        val ts = SimpleDateFormat("HH:mm:ss", Locale.US).format(Date())
        val line = "[$ts] $msg"
        lines.addLast(line)
        while (lines.size > 300) lines.removeFirst()
        listener?.invoke(line)
    }

    @Synchronized
    fun snapshot(): String = lines.joinToString("\n")

    @Synchronized
    fun clear() {
        lines.clear()
    }
}
