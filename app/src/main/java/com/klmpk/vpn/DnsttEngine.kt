package com.klmpk.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException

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
 * Penting (hasil tes end-to-end):
 * - Port lokal 127.0.0.1:PORT ter-bind SEJAK CLIENT START — jadi "port
 *   terbuka" BUKAN bukti tunnel hidup. Kesiapan diuji lewat probe nyata:
 *   banner SSH (mode ssh) atau respons HTTP ws (mode xray).
 * - Delegasi NS di DNS publik sering "lame" (NS domain tanpa A record) —
 *   resolver publik/carrier tidak bisa meneruskan query. Kandidat resolver
 *   pertama yang paling andal adalah IP SERVER langsung :53 (tempat
 *   dnstt-server listen), persis perilaku inject SlowDNS pada umumnya.
 * - Kalau SEMUA kandidat gagal → start() return false → TunnelService
 *   otomatis fallback koneksi DIRECT (ala 1FTunnel yang mengabaikan
 *   SlowDNS dan konek langsung ke server).
 */
class DnsttEngine(private val ctx: Context, private val entry: ServerEntry) {

    companion object {
        // Port lokal tempat dnstt-client menerima koneksi TCP.
        const val PORT = 7505
        const val FALLBACK_RESOLVER = "8.8.8.8:53"

        // Batas waktu tiap tahap per kandidat resolver.
        private const val BIND_WAIT_MS = 3000L
        // Banner/respons pertama lewat tunnel DNS butuh ~4s di sandbox (setup
        // sesi noise + stream pertama). Beri longgar 10s — di carrier yang
        // lebih lambat angka ini bisa naik 2x.
        private const val PROBE_BUDGET_MS = 10000L
    }

    private var process: Process? = null

    @Volatile
    private var cancelled = false

    @Volatile
    var ready = false
        private set

    // Resolver yang benar-benar terpasang (dipakai ping DNS RTT di UI).
    @Volatile
    var resolverAddr: String = ""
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
        val candidates = buildList {
            val r = entry.sdnsRes.trim()
            if (r.isNotEmpty()) add(if (r.contains(":")) r else "$r:53")
            if (entry.serverIP.isNotBlank()) add("${entry.serverIP}:53")
            addAll(deviceDnsCandidates())
            add(FALLBACK_RESOLVER)
        }.distinct()
        LogBus.post("dnstt-client: NS=$ns pubkey=${pub.take(12)}… kandidat resolver=$candidates")

        for (res in candidates) {
            if (cancelled) return false
            LogBus.post("dnstt: mencoba resolver $res …")
            if (runCandidate(bin, ns, pub, res)) {
                resolverAddr = res
                ready = true
                LogBus.post("SlowDNS siap ✓ (resolver $res, tunnel TCP 127.0.0.1:$PORT ↔ NS $ns)")
                return true
            }
            killCurrent()
        }
        LogBus.post("dnstt: semua resolver tidak respons — tunnel SlowDNS mati.")
        return false
    }

    /** Jalankan dnstt-client dengan satu resolver, tunggu bind + probe nyata. */
    private fun runCandidate(bin: File, ns: String, pub: String, res: String): Boolean {
        val pb = ProcessBuilder(
            bin.absolutePath,
            "-udp", res,
            "-pubkey", pub,
            ns,
            "127.0.0.1:$PORT"
        ).redirectErrorStream(true)
        val p = try {
            pb.start()
        } catch (t: Throwable) {
            LogBus.post("dnstt: gagal jalan dengan resolver $res — ${t.message}")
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
        // Listener lokal ter-bind hampir instan.
        var bound = false
        var waited = 0L
        while (waited < BIND_WAIT_MS) {
            if (isPortOpen("127.0.0.1", PORT)) { bound = true; break }
            if (cancelled) return false
            Thread.sleep(200)
            waited += 200
        }
        if (!bound) return false
        // Probe nyata: data HARUS bolak-balik lewat tunnel DNS.
        return probeTunnel()
    }

    /**
     * Probe lewat tunnel (satu koneksi TCP ke listener dnstt):
     *  - mode SSH: tunggu banner "SSH-" dari sshd di sisi server.
     *  - mode lain (route xray per path): kirim request ws kecil, tunggu
     *    balasan "HTTP/" — response 101/400 sama-sama membuktikan tunnel
     *    dan routing hidup. Socket probe ditutup begitu selesai, koneksi
     *    asli engine membuka stream baru sendiri.
     */
    private fun probeTunnel(): Boolean {
        val t0 = android.os.SystemClock.elapsedRealtime()
        return try {
            Socket().use { s ->
                s.tcpNoDelay = true
                s.connect(InetSocketAddress("127.0.0.1", PORT), 3000)
                s.soTimeout = 1000
                if (entry.proto == "ssh") {
                    val head = ByteArray(16)
                    var n = 0
                    while (n < 4 && android.os.SystemClock.elapsedRealtime() - t0 < PROBE_BUDGET_MS) {
                        try {
                            val r = s.getInputStream().read(head, n, head.size - n)
                            if (r < 0) break
                            n += r
                        } catch (_: SocketTimeoutException) {
                        }
                    }
                    val banner = String(head, 0, n, Charsets.ISO_8859_1)
                    if (banner.startsWith("SSH-")) {
                        LogBus.post("dnstt probe: tunnel hidup — banner ${banner.trim().take(30)}")
                        true
                    } else false
                } else {
                    val path = entry.v2Path.ifEmpty { "/" }
                    val host = entry.v2Host.ifEmpty { entry.serverIP }
                    val req = "GET $path HTTP/1.1\r\nHost: $host\r\n" +
                        "Upgrade: websocket\r\nConnection: Upgrade\r\n" +
                        "Sec-WebSocket-Key: a2xtcGtwcm9iZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
                    s.getOutputStream().write(req.toByteArray(Charsets.ISO_8859_1))
                    s.getOutputStream().flush()
                    val buf = ByteArray(64)
                    var n = 0
                    while (n < 5 && android.os.SystemClock.elapsedRealtime() - t0 < PROBE_BUDGET_MS) {
                        try {
                            val r = s.getInputStream().read(buf, n, buf.size - n)
                            if (r < 0) break
                            n += r
                        } catch (_: SocketTimeoutException) {
                        }
                    }
                    val resp = String(buf, 0, n, Charsets.ISO_8859_1)
                    if (resp.contains("HTTP/1")) {
                        LogBus.post("dnstt probe: tunnel hidup — ${resp.take(30).trim()}")
                        true
                    } else false
                }
            }
        } catch (t: Throwable) {
            false
        }
    }

    private fun killCurrent() {
        try { process?.destroy() } catch (_: Exception) {}
        try { process?.destroyForcibly() } catch (_: Exception) {}
        process = null
        try { Thread.sleep(400) } catch (_: InterruptedException) {}
    }

    fun stop() {
        cancelled = true
        ready = false
        killCurrent()
    }

    /** Kandidat resolver dari DNS jaringan aktif (ala 1FTunnel), maks 2. */
    private fun deviceDnsCandidates(): List<String> {
        val out = mutableListOf<String>()
        return try {
            val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            for (n in cm.allNetworks) {
                val lp: LinkProperties = cm.getLinkProperties(n) ?: continue
                for (dns in lp.dnsServers) {
                    val host = dns.hostAddress ?: continue
                    out.add(if (host.contains(":")) "[$host]:53" else "$host:53")
                    if (out.size >= 2) break
                }
                if (out.size >= 2) break
            }
            out
        } catch (_: Throwable) {
            emptyList()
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
