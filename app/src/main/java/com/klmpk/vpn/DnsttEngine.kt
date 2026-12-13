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
 * Penting (hasil bedah tuntas APK NS Tunnel Pro + tes end-to-end):
 * - Binari yang dipakai sekarang adalah FORK dnstt-client automode (10 mode
 *   record: vx/rx/aaaa/ns/cname/mx/srv/null/a/txt) — bukan dnstt upstream
 *   yang TXT-only. Server autoscript KLMPK TERBUKTI menerima mode kustom
 *   (tes sandbox: "slowdns mode vx: handshake ok" <1 dtk). Client TXT-only
 *   bengong di carrier yang memfilter query TXT — inilah penyebab utama.
 * - Port lokal 127.0.0.1:PORT ter-bind SEJAK CLIENT START — kesiapan diuji
 *   lewat probe nyata: banner SSH (mode ssh) atau respons HTTP ws (xray).
 * - Urutan resolver mengikuti NS Tunnel Pro (terbukti jalan di carrier
 *   user): DNS jaringan/carrier dulu → IP server langsung :53 → 8.8.8.8.
 *   Resolver eksplisit (field Resolver) tetap paling atas kalau diisi.
 * - Mode sukses terakhir disimpan (prefs) dan dipakai sebagai -first-mode
 *   pada konek berikutnya, persis lastGoodMode NS Tunnel Pro.
 * - Kalau SEMUA kandidat gagal → start() return false → TunnelService
 *   otomatis fallback koneksi DIRECT.
 */
class DnsttEngine(private val ctx: Context, private val entry: ServerEntry) {

    companion object {
        // Port lokal tempat dnstt-client menerima koneksi TCP.
        const val PORT = 7505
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
                    "SlowDNS siap ✓ (resolver $res, mode ${goodMode.ifEmpty { "auto" }}, " +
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
     * binary dan automode-nya negosiasi sendiri — app 1FT hanya mem-pass
     * `-udp` dan `-pubkey` (flag -wnd/-interval/-mtu TIDAK ADA di binary
     * manapun; tuning eksternal mustahil). Binary lama kita (fork automode)
     * jadi fallback bila binary baru gagal di resolver itu.
     */
    private fun runCandidate(ns: String, pub: String, res: String): Boolean {
        val dir = ctx.applicationInfo.nativeLibraryDir
        val bin1ft = File(dir, "libdnstt1ft.so")
        val binOld = File(dir, "libdnstt.so")
        if (bin1ft.exists()) {
            if (runDnstt(bin1ft, ns, pub, res, passFirstMode = false)) return true
            if (cancelled) return false
            killCurrent()
        }
        if (binOld.exists()) {
            if (runDnstt(binOld, ns, pub, res, passFirstMode = goodMode.isNotEmpty())) return true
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
        passFirstMode: Boolean
    ): Boolean {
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
