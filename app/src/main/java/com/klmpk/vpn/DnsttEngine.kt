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
 * Penting (hasil bedah tuntas APK NS Tunnel Pro + 1FTunnel + tes end-to-end):
 * - DUA binary engine di jniLibs: libdnstt1ft.so (fork generasi baru
 *   1FTunnel v0.7.23 — parameter KCP besar compiled-in, listener SOCKS5,
 *   dipakai untuk mode SSH: sumber kecepatan ~21 Mbps) dan libdnstt.so
 *   (fork automode lama — listener raw relay, fallback + jalur xray-sdns).
 * - Probe readiness mengikuti kontrak listener masing-masing: SOCKS5
 *   (greeting + CONNECT + banner) untuk binary 1FT, raw (banner langsung)
 *   untuk fork lama. Probe mismatch = binary bagus dibuang (bug v81).
 * - Urutan resolver mengikuti NS Tunnel Pro (terbukti jalan di carrier
 *   user): DNS jaringan/carrier dulu → IP server langsung :53 → 8.8.8.8.
 *   Resolver eksplisit (field Resolver) tetap paling atas kalau diisi.
 * - Mode sukses terakhir disimpan (prefs) dan dipakai sebagai -first-mode
 *   pada binary lama. Binary 1FT tidak menerima flag mode (negosiasi
 *   internal).
 * - Kalau SEMUA kandidat gagal → start() return false → TunnelService
 *   otomatis fallback koneksi DIRECT.
 */
class DnsttEngine(private val ctx: Context, private val entry: ServerEntry) {

    companion object {
        // Port lokal tempat dnstt-client menerima koneksi TCP.
        const val PORT = 7505
        const val FALLBACK_RESOLVER = "8.8.8.8:53"

        // Listener engine yang sedang AKTIF:
        //  false = raw relay (fork lama): koneksi TCP diteruskan telanjang,
        //          server routing per domain NS (ns-* → sshd, nsx-* → xray).
        //  true  = SOCKS5 (binary 1FT, turunan upstream dnstt-client):
        //          target koneksi ditentukan lewat handshake CONNECT;
        //          server autoscript tetap routing per domain NS (target
        //          diabaikan — request ke IP server sendiri = aman untuk
        //          kedua model routing).
        // SshEngine membaca ini untuk tahu harus SOCKS-connect atau tidak.
        @Volatile
        var socksListener: Boolean = false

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
    }

    private val prefs by lazy {
        ctx.getSharedPreferences("klmpk_vpn_settings", Context.MODE_PRIVATE)
    }

    // Mode yang terakhir sukses handshake → -first-mode koneksi berikutnya
    // (persis mekanisme lastGoodMode NS Tunnel Pro).
    @Volatile
    private var goodMode: String = ""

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
        val dir = ctx.applicationInfo.nativeLibraryDir
        val bin1ft = File(dir, "libdnstt1ft.so")
        val binOld = File(dir, "libdnstt.so")
        if (!bin1ft.exists() && !binOld.exists()) {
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

        // Urutan resolver ala NS Tunnel Pro (terbukti jalan di carrier):
        // resolver eksplisit → DNS carrier/jaringan → IP server :53 → 8.8.8.8.
        val candidates = buildList {
            val r = entry.sdnsRes.trim()
            if (r.isNotEmpty()) add(if (r.contains(":")) r else "$r:53")
            addAll(deviceDnsCandidates())
            if (entry.serverIP.isNotBlank()) add("${entry.serverIP}:53")
            add(FALLBACK_RESOLVER)
        }.distinct()
        LogBus.post(
            "dnstt-client(fork automode): NS=$ns pubkey=${pub.take(12)}… " +
                "first-mode=${goodMode.ifEmpty { "auto" }} kandidat resolver=$candidates"
        )

        for (res in candidates) {
            if (cancelled) return false
            LogBus.post("dnstt: mencoba resolver $res …")
            if (runCandidate(ns, pub, res)) {
                resolverAddr = res
                ready = true
                LogBus.post(
                    "SlowDNS siap ✓ (engine ${if (socksListener) "1FT/SOCKS5" else "fork/raw"}, " +
                        "resolver $res, mode ${goodMode.ifEmpty { "auto" }}, " +
                        "tunnel TCP 127.0.0.1:$PORT ↔ NS $ns)"
                )
                return true
            }
            killCurrent()
        }
        LogBus.post("dnstt: semua resolver tidak respons — tunnel SlowDNS mati.")
        return false
    }

    /**
     * Jalankan dnstt-client dengan satu resolver, tunggu bind + probe nyata.
     *
     * Hasil bongkar 1FTunnel v0.7.23: binary fork generasi baru mereka
     * (libdnstt1ft.so, NDK r28c) menyetel parameter KCP besar di dalam
     * binary — inilah sumber kecepatan mereka (~21 Mbps). Listener-nya
     * SOCKS5 (turunan upstream dnstt-client), jadi probe dan koneksi
     * HARUS lewat handshake SOCKS5; probe raw membuat binary ini selalu
     * dianggap gagal (bug v81) dan jatuh ke binary lama yang lambat.
     * Semua proto dipakai (SSH: socks5Connect di SshEngine; Xray: chain
     * dialerProxy → outbound socks ala 1FTunnel di XrayEngine). Binary
     * lama (listener raw) tetap fallback bila binary 1FT gagal kesiapan.
     */
    private fun runCandidate(ns: String, pub: String, res: String): Boolean {
        val dir = ctx.applicationInfo.nativeLibraryDir
        val bin1ft = File(dir, "libdnstt1ft.so")
        val binOld = File(dir, "libdnstt.so")
        if (bin1ft.exists()) {
            if (runDnstt(bin1ft, ns, pub, res, passFirstMode = false, socks = true)) return true
            if (cancelled) return false
            LogBus.post("SlowDNS: binary 1FT gagal di resolver $res — fallback binary lama (raw)…")
            killCurrent()
        }
        if (binOld.exists()) {
            if (runDnstt(binOld, ns, pub, res, passFirstMode = goodMode.isNotEmpty(), socks = false)) return true
            if (cancelled) return false
            killCurrent()
        }
        return false
    }

    private fun runDnstt(
        bin: File,
        ns: String,
        pub: String,
        res: String,
        passFirstMode: Boolean,
        socks: Boolean
    ): Boolean {
        socksListener = false
        val args = mutableListOf(
            bin.absolutePath,
            "-udp", res,
            "-pubkey", pub
        )
        if (passFirstMode) {
            args.add("-first-mode")
            args.add(goodMode)
        }
        args.add(ns)
        args.add("127.0.0.1:$PORT")
        val pb = ProcessBuilder(args).redirectErrorStream(true)
        val p = try {
            pb.start()
        } catch (t: Throwable) {
            LogBus.post("dnstt: gagal jalan dengan resolver $res — ${t.message}")
            return false
        }
        process = p
        Thread {
            try {
                // Dua format output: fork lama ("slowdns mode X: handshake ok")
                // dan fork baru ala 1FTunnel ("SlowDNS selected X.").
                val okRegexOld = Regex("slowdns mode (${MODE_NAMES.joinToString("|")}): handshake ok")
                val okRegex1ft = Regex("SlowDNS selected ([A-Z0-9]+)\\.")
                p.inputStream.bufferedReader().useLines { lines ->
                    lines.forEach { line ->
                        if (line.isBlank()) return@forEach
                        // Noise stream (difilter ala NS Tunnel Pro): begin/end
                        // stream + "connection reset by peer" berasal dari
                        // koneksi probe/tes milik app sendiri yang dibuka lalu
                        // ditutup setelah banner terbaca — bukan error jaringan.
                        if (line.contains("begin stream ") ||
                            line.contains("end stream ") ||
                            line.contains("connection reset by peer")
                        ) return@forEach
                        LogBus.post("dnstt: $line")
                        val m = okRegexOld.find(line) ?: okRegex1ft.find(line)
                        if (m != null) {
                            // Mode baru hanya disimpan bila dikenal fork lama
                            // (dipakai sebagai -first-mode di fallback).
                            val v = m.groupValues[1].lowercase()
                            if (v in MODE_NAMES) {
                                goodMode = v
                                try {
                                    prefs.edit().putString("sdns_last_good_mode", goodMode).apply()
                                } catch (_: Exception) {
                                }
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
        // Kesiapan engine (ala 1FTunnel — konek cepat, probe seminimal mungkin):
        //  - binary 1FT: proses hidup + listener SOCKS5 menjawab greeting &
        //    CONNECT (reply dikirim client dnstt sendiri — TIDAK bergantung
        //    semantik dial target di sisi server). Probe ws/banner v83 terlalu
        //    berat dan false-negative → app diam-diam jatuh ke binary lama
        //    yang lambat (keluhan "masih sama").
        //  - fork lama: probe raw penuh (banner/HTTP) seperti sebelumnya.
        return if (socks) {
            val alive = try { p.isAlive } catch (_: Exception) { false }
            if (cancelled) return false
            if (!alive) return false
            val ok = probeSocksReply()
            if (ok) {
                socksListener = true
                LogBus.post(
                    "SlowDNS: engine 1FT/SOCKS5 aktif ✓ (listener 127.0.0.1:$PORT — " +
                        "SSH/xray menyambung lewat SOCKS5)"
                )
            }
            ok
        } else {
            val ok = probeTunnel(false)
            if (ok) socksListener = false
            ok
        }
    }

    /**
     * Handshake SOCKS5 minimal ke listener binary 1FT: greeting + CONNECT.
     * Reply CONNECT dikirim client dnstt sendiri — membuktikan listener
     * hidup dan stream tunnel terbuka, tanpa tergantung semantik dial
     * target di sisi server (yang membuat probe ws/banner false-negative).
     */
    private fun probeSocksReply(): Boolean {
        return try {
            Socket().use { s ->
                s.tcpNoDelay = true
                s.connect(InetSocketAddress("127.0.0.1", PORT), 3000)
                s.soTimeout = 1000
                val inp = s.getInputStream()
                val out = s.getOutputStream()
                out.write(byteArrayOf(0x05, 0x01, 0x00))
                out.flush()
                val greet = ByteArray(2)
                readFully(inp, greet)
                if (greet[0].toInt() != 0x05 || greet[1].toInt() != 0x00) return false
                val hb = entry.serverIP.toByteArray(Charsets.US_ASCII)
                out.write(
                    byteArrayOf(0x05, 0x01, 0x00, 0x03, hb.size.toByte()) + hb +
                        byteArrayOf(
                            ((entry.connectPort shr 8) and 0xFF).toByte(),
                            (entry.connectPort and 0xFF).toByte()
                        )
                )
                out.flush()
                val t0 = android.os.SystemClock.elapsedRealtime()
                val head = ByteArray(4)
                var n = 0
                while (n < 4 && android.os.SystemClock.elapsedRealtime() - t0 < PROBE_BUDGET_MS) {
                    if (cancelled) return false
                    try {
                        val r = inp.read(head, n, head.size - n)
                        if (r < 0) break
                        n += r
                    } catch (_: SocketTimeoutException) {
                    }
                }
                n >= 4 && head[1].toInt() == 0x00
            }
        } catch (_: Throwable) {
            false
        }
    }

    /**
     * Probe lewat tunnel (satu koneksi TCP ke listener dnstt):
     *  - listener SOCKS5 (binary 1FT): greeting + CONNECT dulu, baru baca.
     *  - mode SSH: tunggu banner "SSH-" dari sshd di sisi server.
     *  - mode lain (route xray per path): kirim request ws kecil, tunggu
     *    balasan "HTTP/" — response 101/400 sama-sama membuktikan tunnel
     *    dan routing hidup. Socket probe ditutup begitu selesai, koneksi
     *    asli engine membuka stream baru sendiri.
     */
    private fun probeTunnel(socks: Boolean): Boolean {
        val t0 = android.os.SystemClock.elapsedRealtime()
        return try {
            Socket().use { s ->
                s.tcpNoDelay = true
                s.connect(InetSocketAddress("127.0.0.1", PORT), 3000)
                s.soTimeout = 1000
                if (socks) {
                    val inp = s.getInputStream()
                    val out = s.getOutputStream()
                    out.write(byteArrayOf(0x05, 0x01, 0x00))
                    out.flush()
                    val greet = ByteArray(2)
                    readFully(inp, greet)
                    if (greet[0].toInt() != 0x05 || greet[1].toInt() != 0x00) return false
                    val hb = entry.serverIP.toByteArray(Charsets.US_ASCII)
                    out.write(
                        byteArrayOf(0x05, 0x01, 0x00, 0x03, hb.size.toByte()) + hb +
                            byteArrayOf(
                                ((entry.connectPort shr 8) and 0xFF).toByte(),
                                (entry.connectPort and 0xFF).toByte()
                            )
                    )
                    out.flush()
                    val head = ByteArray(4)
                    readFully(inp, head)
                    if (head[1].toInt() != 0x00) return false
                    val rest: Int = when (head[3].toInt()) {
                        0x01 -> 6   // IPv4 + port
                        0x04 -> 18  // IPv6 + port
                        else -> {
                            val l = inp.read()
                            if (l < 0) return false
                            l + 2
                        }
                    }
                    readFully(inp, ByteArray(rest))
                }
                if (entry.proto == "ssh") {
                    val head = ByteArray(16)
                    var n = 0
                    while (n < 4 && android.os.SystemClock.elapsedRealtime() - t0 < PROBE_BUDGET_MS) {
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
                    while (n < 5 && android.os.SystemClock.elapsedRealtime() - t0 < PROBE_BUDGET_MS) {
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

    private fun readFully(input: java.io.InputStream, buf: ByteArray) {
        var off = 0
        while (off < buf.size) {
            val n = input.read(buf, off, buf.size - off)
            if (n < 0) throw java.io.EOFException("stream EOF")
            off += n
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
        socksListener = false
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
