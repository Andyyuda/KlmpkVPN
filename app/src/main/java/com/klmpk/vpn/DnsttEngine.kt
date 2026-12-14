package com.klmpk.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException

/**
 * SlowDNS transport (dnstt-client, https://www.bamsoftware.com/software/dnstt/).
 * Binary: jniLibs/arm64-v8a/libdnstt.so (fork automode server autoscript
 * KLMPK — satu-satunya lineage yang cocok dengan server kita; binary 1FT
 * lineage upstream dnstt terbukti tidak kompatibel dan tidak dijalankan lagi).
 *
 * Dipanggil (DUA sesi paralel untuk dual-tunnel):
 *   dnstt-client -udp RESOLVER -pubkey HEX [-first-mode MODE] DOMAIN 127.0.0.1:PORT
 *
 * Listener binary = RAW relay: semua koneksi TCP diteruskan lewat tunnel DNS
 * ke dnstt-server; sisi server (autoscript KLMPK) merouting per domain NS:
 *   - domain ns-*   → sshd (mode SSH SlowDNS)
 *   - domain nsx-*  → xray-route per path (/vmess /vless /trojan → injector)
 *
 * DUAL-TUNNEL (sejak v87): dua proses dnstt-client (127.0.0.1:7505 +
 * 127.0.0.1:7506) berjalan serentak = dua sesi DNS terpisah ke server.
 * Keduanya di-probe paralel; kalau dua-duanya hidup, xray membagi koneksi
 * baru bergantian ke kedua tunnel (routing balancer) → bandwidth agregat
 * dua tunnel. Speedtest membuka banyak koneksi sekaligus → hasil naik
 * mendekati penjumlahan kapasitas kedua tunnel. Satu koneksi TCP tunggal
 * tetap memakai kapasitas satu tunnel — itu batas fisika DNS tunnel per
 * sesi (payload per respons DNS × laju query).
 *
 * Kesiapan diuji probe nyata: banner SSH (mode ssh) atau respons ws
 * (mode xray) lewat tunnel. Mode sukses terakhir disimpan (prefs) sebagai
 * -first-mode. Kalau SEMUA kandidat resolver gagal → start() false →
 * TunnelService fallback koneksi DIRECT.
 */
class DnsttEngine(private val ctx: Context, private val entry: ServerEntry) {

    companion object {
        // Port tunnel utama & tunnel kedua (dual-tunnel).
        const val PORT = 7505
        const val PORT2 = 7506
        const val FALLBACK_RESOLVER = "8.8.8.8:53"

        // Mode record kustom fork dnstt (server autoscript KLMPK = fork
        // multi-mode; bukan upstream TXT-only).
        val MODE_NAMES = listOf(
            "vx", "rx", "aaaa", "ns", "cname", "mx", "srv", "null", "a", "txt"
        )

        // Batas waktu tiap tahap per kandidat resolver.
        private const val BIND_WAIT_MS = 3000L
        // Binary fork memutar mode (vx→…→txt) sampai handshake ok — vx
        // menang <1 dtk di sandbox, di carrier bisa butuh beberapa mode.
        private const val PROBE_BUDGET_MS = 18000L

        // Port tunnel yang menang — SshEngine/XrayEngine membaca ini.
        // (Di companion: pola @Volatile yang sudah terbukti compile di CI.)
        @Volatile
        var activePort: Int = PORT

        // true = dua tunnel hidup → xray memakai balancer dua outbound.
        @Volatile
        var dualTunnel: Boolean = false
    }

    private val prefs by lazy {
        ctx.getSharedPreferences("klmpk_vpn_settings", Context.MODE_PRIVATE)
    }

    // Mode yang terakhir sukses handshake → -first-mode koneksi berikutnya
    // (persis mekanisme lastGoodMode NS Tunnel Pro).
    @Volatile
    private var goodMode: String = ""

    // Proses tunnel utama (activePort) & tunnel kedua (dual).
    private var process: Process? = null
    private var process2: Process? = null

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
        val dir = ctx.applicationInfo.nativeLibraryDir
        val bin = File(dir, "libdnstt.so")
        if (!bin.exists()) {
            LogBus.post("Binary dnstt tidak ditemukan di $dir")
            return false
        }
        val ns = entry.sdnsNs.trim()
        val pub = entry.sdnsPub.trim()
        if (ns.isEmpty() || pub.isEmpty()) {
            LogBus.post("SlowDNS: Nameserver dan Public Key wajib diisi")
            return false
        }
        // Mode sukses terakhir (prefs) → -first-mode. Binary fork tetap
        // mencoba mode lain kalau mode pertama gagal.
        goodMode = prefs.getString("sdns_last_good_mode", "")?.trim()?.lowercase().orEmpty()
        if (goodMode !in MODE_NAMES) goodMode = ""

        // last_good_resolver (ala IDLVPN yang teman pakai): resolver yang
        // terakhir sukses handshake di-cache dan dicoba PALING PERTAMA pada
        // konek berikutnya — konek jadi cepat & normal tanpa mampir ke
        // kandidat yang jalan buntu.
        val lastGoodRes = prefs.getString("sdns_last_good_resolver", "")?.trim().orEmpty()

        // Urutan resolver: cache last-good → eksplisit → DNS carrier → IP
        // server :53 → 8.8.8.8. Resolver DOMAIN diselesaikan ke IP lewat DNS
        // Android dulu ('Resolve the device DNS before calling resolver()'
        // ala 1FTunnel) — binary Go di Android tak punya /etc/resolv.conf.
        val rawCandidates = buildList {
            if (lastGoodRes.isNotEmpty()) add(lastGoodRes)
            val r = entry.sdnsRes.trim()
            if (r.isNotEmpty()) add(if (r.contains(":")) r else "$r:53")
            addAll(deviceDnsCandidates())
            if (entry.serverIP.isNotBlank()) add("${entry.serverIP}:53")
            add(FALLBACK_RESOLVER)
        }.distinct()
        val candidates = rawCandidates.flatMap { expandResolver(it) }.distinct()
        LogBus.post("SlowDNS: kandidat resolver=$candidates")
        if (lastGoodRes.isNotEmpty()) {
            LogBus.post("SlowDNS: last_good_resolver aktif — $lastGoodRes dicoba pertama")
        }
        LogBus.post(
            "dnstt-client(fork automode): NS=$ns pubkey=${pub.take(12)}… " +
                "first-mode=${goodMode.ifEmpty { "auto" }} kandidat resolver=$candidates"
        )

        // Sabar ala IDLVPN ('Menunggu sesi DNS Core…'): tangga resolver
        // dicoba dua putaran — banyak kegagalan cuma sesaat (radio/DNS
        // ponsel pulih beberapa detik kemudian).
        for (pass in 0..1) {
            for (res in candidates) {
                if (cancelled) return false
                LogBus.post("dnstt: mencoba resolver $res …")
                if (runResolver(bin, ns, pub, res)) {
                    // resolverAddr dalam bentuk IP kalau berhasil di-resolve
                    // (dipakai ping DNS RTT di UI); domain tetap dipakai bila
                    // DNS ponsel mati — ping via tunnel tetap jalan.
                    resolverAddr = expandResolver(res).firstOrNull() ?: res
                    ready = true
                    // Simpan resolver sukses → konek berikutnya langsung dari
                    // cache (mekanisme last_good_resolver ala IDLVPN).
                    try {
                        prefs.edit().putString("sdns_last_good_resolver", res).apply()
                    } catch (_: Exception) {
                    }
                    LogBus.post(
                        "SlowDNS siap ✓ (engine fork, resolver $res, mode ${goodMode.ifEmpty { "auto" }}, " +
                            (if (dualTunnel)
                                "DUAL-TUNNEL 127.0.0.1:$PORT + 127.0.0.1:$PORT2 (balancer xray)"
                            else
                                "tunnel TCP 127.0.0.1:$activePort") +
                            " ↔ NS $ns)"
                    )
                    return true
                }
                killBoth()
            }
            if (pass == 0 && !cancelled) {
                LogBus.post("SlowDNS: sesi DNS Core belum hidup — menunggu, coba ulang…")
                try {
                    Thread.sleep(1500)
                } catch (_: InterruptedException) {
                    return false
                }
            }
        }
        LogBus.post("dnstt: semua resolver tidak respons — tunnel SlowDNS mati.")
        return false
    }

    /**
     * DUAL-TUNNEL per resolver: dua proses dnstt-client (port utama +
     * port kedua) berjalan serentak dengan resolver yang sama, lalu dua
     * probe dijalankan PARALEL (total waktu konek tidak bertambah). Hasil:
     *   2 lolos → dualTunnel=true (balancer xray, bandwidth agregat)
     *   1 lolos → tunnel tunggal di port yang lolos
     *   0 lolos → resolver berikutnya
     */
    private fun runResolver(bin: File, ns: String, pub: String, res: String): Boolean {
        val p1 = startDnstt(bin, ns, pub, res, PORT)
        val p2 = startDnstt(bin, ns, pub, res, PORT2)
        val ok1 = java.util.concurrent.atomic.AtomicBoolean(false)
        val ok2 = java.util.concurrent.atomic.AtomicBoolean(false)
        val t1 = Thread {
            ok1.set(p1 != null && bindWait(PORT) && probeTunnel(PROBE_BUDGET_MS, PORT))
        }
        val t2 = Thread {
            ok2.set(p2 != null && bindWait(PORT2) && probeTunnel(PROBE_BUDGET_MS, PORT2))
        }
        t1.start()
        t2.start()
        try { t1.join() } catch (_: InterruptedException) {}
        try { t2.join() } catch (_: InterruptedException) {}
        if (cancelled) return false
        return when {
            ok1.get() && ok2.get() -> {
                process = p1
                process2 = p2
                activePort = PORT
                dualTunnel = true
                LogBus.post(
                    "SlowDNS: DUAL-TUNNEL AKTIF ✓ (2 sesi DNS paralel :$PORT + :$PORT2 — " +
                        "xray balancer membagi koneksi baru; bandwidth agregat)"
                )
                true
            }
            ok1.get() -> {
                process = p1
                try { p2?.destroy() } catch (_: Exception) {}
                try { p2?.destroyForcibly() } catch (_: Exception) {}
                activePort = PORT
                dualTunnel = false
                LogBus.post("SlowDNS: tunnel tunggal aktif ✓ (:$PORT)")
                true
            }
            ok2.get() -> {
                process = p2
                try { p1?.destroy() } catch (_: Exception) {}
                try { p1?.destroyForcibly() } catch (_: Exception) {}
                activePort = PORT2
                dualTunnel = false
                LogBus.post("SlowDNS: tunnel tunggal aktif ✓ (:$PORT2)")
                true
            }
            else -> false
        }
    }

    /** Jalankan satu proses dnstt-client (listener RAW di 127.0.0.1:port). */
    private fun startDnstt(bin: File, ns: String, pub: String, res: String, port: Int): Process? {
        val args = mutableListOf(
            bin.absolutePath,
            "-udp", res,
            "-pubkey", pub
        )
        if (goodMode.isNotEmpty()) {
            args.add("-first-mode")
            args.add(goodMode)
        }
        args.add(ns)
        args.add("127.0.0.1:$port")
        val pb = ProcessBuilder(args).redirectErrorStream(true)
        val p = try {
            pb.start()
        } catch (t: Throwable) {
            LogBus.post("dnstt: gagal jalan dengan resolver $res — ${t.message}")
            return null
        }
        Thread {
            try {
                // Fork lama mencetak "slowdns mode X: handshake ok" + noise
                // stream; prefix "dnstt: " difilter LogBus (log UI tetap
                // bersih ala NS Tunnel Pro).
                val okRegexOld = Regex("slowdns mode (${MODE_NAMES.joinToString("|")}): handshake ok")
                p.inputStream.bufferedReader().useLines { lines ->
                    lines.forEach { line ->
                        if (line.isBlank()) return@forEach
                        if (line.contains("begin stream ") ||
                            line.contains("end stream ") ||
                            line.contains("connection reset by peer")
                        ) return@forEach
                        LogBus.post("dnstt: $line")
                        val m = okRegexOld.find(line)
                        if (m != null) {
                            goodMode = m.groupValues[1].lowercase()
                            try {
                                prefs.edit().putString("sdns_last_good_mode", goodMode).apply()
                            } catch (_: Exception) {
                            }
                        } else if (line.contains("operation not permitted") ||
                            line.contains("sendto:")
                        ) {
                            LogBus.post(
                                "SlowDNS: paket UDP 53 diblokir carrier " +
                                    "(operation not permitted) — mencoba resolver lain…"
                            )
                        }
                    }
                }
            } catch (_: Exception) {
            }
        }.start()
        return p
    }

    /** Tunggu listener lokal ter-bind (hampir instan). */
    private fun bindWait(port: Int): Boolean {
        var waited = 0L
        while (waited < BIND_WAIT_MS) {
            if (isPortOpen("127.0.0.1", port)) return true
            if (cancelled) return false
            Thread.sleep(200)
            waited += 200
        }
        return false
    }

    /**
     * Probe lewat tunnel (satu koneksi TCP ke listener dnstt, kontrak RAW):
     *  - mode SSH: tunggu banner "SSH-" dari sshd di sisi server.
     *  - mode lain (route xray per path): kirim request ws kecil, tunggu
     *    balasan "HTTP/" — response 101/400 sama-sama membuktikan tunnel
     *    dan routing hidup. Socket probe ditutup begitu selesai, koneksi
     *    asli engine membuka stream baru sendiri.
     */
    private fun probeTunnel(budgetMs: Long, port: Int): Boolean {
        val t0 = android.os.SystemClock.elapsedRealtime()
        return try {
            Socket().use { s ->
                s.tcpNoDelay = true
                s.connect(InetSocketAddress("127.0.0.1", port), 3000)
                s.soTimeout = 1000
                if (entry.proto == "ssh") {
                    val head = ByteArray(16)
                    var n = 0
                    while (n < 4 && android.os.SystemClock.elapsedRealtime() - t0 < budgetMs) {
                        if (cancelled) return false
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
                    while (n < 5 && android.os.SystemClock.elapsedRealtime() - t0 < budgetMs) {
                        if (cancelled) return false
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

    /**
     * Ala 1FTunnel ('Resolve the device DNS before calling resolver()'):
     * resolver DOMAIN diselesaikan ke IP lewat DNS Android sebelum diberikan
     * ke binary (Go di Android tak punya /etc/resolv.conf). IP-literal dan
     * IPv6 bracketed dilewati. Gagal resolve → candidate asli diteruskan.
     */
    private fun expandResolver(c: String): List<String> {
        val hostPart = c.substringBeforeLast(":")
        val portPart = c.substringAfterLast(":", "53")
        if (hostPart.startsWith("[") ||
            hostPart.matches(Regex("\\d+\\.\\d+\\.\\d+\\.\\d+"))
        ) return listOf(c)
        val wrap = { h: String -> if (h.contains(":")) "[$h]:$portPart" else "$h:$portPart" }
        return try {
            val ips = InetAddress.getAllByName(hostPart)
                .take(2)
                .mapNotNull { dns -> dns.hostAddress?.takeIf { it.isNotEmpty() } }
            if (ips.isNotEmpty()) {
                // Simpan IP yang sukses → saat DNS ponsel mati, kandidat
                // tetap terbangun dari cache (HostCache).
                HostCache.save(hostPart, ips.first())
                ips.map(wrap)
            } else {
                listOf(wrap(HostCache.resolve(hostPart)))
            }
        } catch (_: Throwable) {
            // DNS ponsel mati → pakai IP yang pernah sukses di-resolve.
            listOf(wrap(HostCache.resolve(hostPart)))
        }
    }

    private fun killBoth() {
        for (p in listOf(process, process2)) {
            try { p?.destroy() } catch (_: Exception) {}
            try { p?.destroyForcibly() } catch (_: Exception) {}
        }
        process = null
        process2 = null
        try { Thread.sleep(400) } catch (_: InterruptedException) {}
    }

    fun stop() {
        cancelled = true
        ready = false
        dualTunnel = false
        killBoth()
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
