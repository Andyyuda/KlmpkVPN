package com.klmpk.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket

/**
 * SlowDNS transport (dnstt-client, https://www.bamsoftware.com/software/dnstt/).
 * Binari: jniLibs/arm64-v8a/libdnstt.so (cross-compile Go, GOOS=android).
 *
 * Dipanggil:
 *   dnstt-client -udp RESOLVER -pubkey HEX DOMAIN 127.0.0.1:PORT
 * Semua koneksi TCP yang diterima di 127.0.0.1:PORT diteruskan lewat
 * tunnel DNS (UDP 53 ke resolver) ke dnstt-server di VPS. Di sisi server
 * (autoscript KLMPK) stream dirouting:
 *   - domain ns-*   → sshd (mode SSH SlowDNS)
 *   - domain nsx-*  → xray-route per path (/vmess /vless /trojan → injector)
 *
 * Resolver kosong = AUTO: pakai DNS server jaringan aktif (dipanggil sebelum
 * VPN naik, jadi masih jaringan asli), fallback 8.8.8.8:53.
 */
class DnsttEngine(private val ctx: Context, private val entry: ServerEntry) {

    companion object {
        // Port lokal tempat dnstt-client menerima koneksi TCP.
        const val PORT = 7505
        const val FALLBACK_RESOLVER = "8.8.8.8:53"
    }

    private var process: Process? = null

    @Volatile
    var ready = false
        private set

    fun start(): Boolean {
        val bin = File(ctx.applicationInfo.nativeLibraryDir, "libdnstt.so")
        if (!bin.exists()) {
            LogBus.post("libdnstt.so tidak ditemukan di ${ctx.applicationInfo.nativeLibraryDir}")
            return false
        }
        val ns = entry.sdnsNs.trim()
        val pub = entry.sdnsPub.trim()
        if (ns.isEmpty() || pub.isEmpty()) {
            LogBus.post("SlowDNS: Nameserver dan Public Key wajib diisi")
            return false
        }
        val res = resolveResolver()
        val listen = "127.0.0.1:$PORT"
        LogBus.post("dnstt-client: NS=$ns resolver=$res listen=$listen")
        val pb = ProcessBuilder(
            bin.absolutePath,
            "-udp", res,
            "-pubkey", pub,
            ns,
            listen
        ).redirectErrorStream(true)
        val p = try {
            pb.start()
        } catch (t: Throwable) {
            LogBus.post("Gagal menjalankan dnstt-client: ${t.message}")
            return false
        }
        process = p
        Thread {
            try {
                p.inputStream.bufferedReader().useLines { lines ->
                    lines.forEach { line -> if (line.isNotBlank()) LogBus.post("dnstt: $line") }
                }
            } catch (_: Exception) {
            }
        }.start()
        // tunnel DNS butuh beberapa detik handshake pertama (MTU 1232)
        for (i in 1..48) {
            if (isPortOpen("127.0.0.1", PORT)) {
                ready = true
                LogBus.post("SlowDNS siap (tunnel TCP 127.0.0.1:$PORT ↔ NS $ns)")
                return true
            }
            Thread.sleep(250)
        }
        LogBus.post("dnstt-client tidak siap dalam 12 detik")
        return false
    }

    fun stop() {
        try { process?.destroy() } catch (_: Exception) {}
        try { process?.destroyForcibly() } catch (_: Exception) {}
        process = null
        ready = false
    }

    private fun resolveResolver(): String {
        val r = entry.sdnsRes.trim()
        // Kosong ATAU 8.8.8.8 (default lama) → AUTO: pakai DNS carrier (pola
        // 1FTunnel "otomatis") — RTT lebih kecil ke NS dan tidak kena
        // rate-limit Google Public DNS yang membenci pola query dnstt.
        if (r.isNotEmpty() && r != "8.8.8.8" && r != "8.8.8.8:53")
            return if (r.contains(":")) r else "$r:53"
        return try {
            val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            for (n in cm.allNetworks) {
                val lp: LinkProperties = cm.getLinkProperties(n) ?: continue
                val dns = lp.dnsServers.firstOrNull() ?: continue
                val host = dns.hostAddress ?: continue
                val picked = if (host.contains(":")) "[$host]:53" else "$host:53"
                LogBus.post("SlowDNS resolver AUTO → DNS carrier $picked")
                return picked
            }
            LogBus.post("SlowDNS resolver AUTO tidak ketemu → fallback $FALLBACK_RESOLVER")
            FALLBACK_RESOLVER
        } catch (_: Throwable) {
            FALLBACK_RESOLVER
        }
    }

    private fun isPortOpen(host: String, port: Int): Boolean = try {
        Socket().use { s ->
            s.connect(InetSocketAddress(host, port), 500)
            true
        }
    } catch (e: Exception) {
        false
    }
}
