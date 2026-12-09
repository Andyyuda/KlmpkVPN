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
        // Mode sukses terakhir (prefs) → -first-mode. Binary fork tetap
        // mencoba mode lain kalau mode pertama gagal.
        goodMode = prefs.getString("sdns_last_good_mode", "")?.trim()?.lowercase().orEmpty()
        if (goodMode !in MODE_NAMES) goodMode = ""

        // Urutan resolver (v69): resolver eksplisit → IP server :53 →
        // DNS carrier/jaringan → 8.8.8.8. IP server dinaikkan ke depan
        // karena delegasi NSSlowDNS di resolver publik sering tidak ada
        // (NXDOMAIN terverifikasi untuk kedua NS autoscript) — dnstt-server
        // di IP server otoritatif untuk NS-nya sendiri, jadi kandidat paling
        // andal; DNS operator tetap dicoba kalau :53 server diblok carrier.
        val candidates = buildList {
            val r = entry.sdnsRes.trim()
            if (r.isNotEmpty()) add(if (r.contains(":")) r else "$r:53")
            if (entry.serverIP.isNotBlank()) add("${entry.serverIP}:53")
            addAll(deviceDnsCandidates())
            add(FALLBACK_RESOLVER)
        }.distinct()
        LogBus.post(
            "dnstt-client(fork automode): NS=$ns pubkey=${pub.take(12)}… " +
                "first-mode=${goodMode.ifEmpty { "auto" }} kandidat resolver=$candidates"
        )

        for (res in candidates) {
            if (cancelled) return false
            LogBus.post("dnstt: mencoba resolver $res …")
            if (runCandidate(bin, ns, pub, res)) {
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

    /** Jalankan dnstt-client fork dengan satu resolver, tunggu bind + probe nyata. */
    private fun runCandidate(bin: File, ns: String, pub: String, res: String): Boolean {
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
                val okRegex = Regex("slowdns mode (${MODE_NAMES.joinToString("|")}): handshake ok")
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
                        val m = okRegex.find(line)
                        if (m != null) {
                            goodMode = m.groupValues[1]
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
     * Payload lewat tunnel untuk profil HC (v69): payload config dengan
     * placeholder dasar di-expand, atau payload HC default bila kosong —
     * sama logikanya dengan SshEngine supaya probe dan koneksi asli
     * memakai byte yang identik.
     */
    private fun hcPayload(): String {
        val ua = "Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 (KHTML, like Gecko) " +
            "Chrome/124.0.0.0 Mobile Safari/537.36"
        val raw = entry.payload.trim()
        val base = if (raw.isNotEmpty()) raw else
            "GET / HTTP/1.1[crlf]Host: [host][crlf]Connection: Upgrade[crlf]" +
                "User-Agent: [ua][crlf]Upgrade: websocket[crlf][crlf]"
        return base
            .replace("[crlf]", "\r\n").replace("[CRLF]", "\r\n")
            .replace("[cr]", "\r").replace("[lf]", "\n")
            .replace("[method]", "GET").replace("[version]", "HTTP/1.1")
            .replace("[ua]", ua).replace("[UA]", ua)
            .replace("[host]", entry.serverIP).replace("[HOST]", entry.serverIP)
            .replace("[hostname]", entry.serverIP)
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
                    // Profil HC (v69): payload dikirim lewat tunnel DULU ala
                    // HTTP Custom — router server instansi slow-* merouting
                    // stream per path HTTP, stream mentah tanpa payload tidak
                    // dijawab sehingga probe lama selalu gagal di semua
                    // resolver (laporan: profil HC tidak konek, 1FT aman).
                    // Banner bisa datang SETELAH respons HTTP router
                    // (101/4xx) — cari "SSH-" di seluruh buffer, bukan hanya
                    // di awal stream.
                    val pay = if (entry.sdnsHc) hcPayload() else ""
                    if (pay.isNotEmpty()) {
                        s.getOutputStream().apply {
                            write(pay.toByteArray(Charsets.ISO_8859_1))
                            flush()
                        }
                    }
                    val head = ByteArray(512)
                    var n = 0
                    while (n < head.size && android.os.SystemClock.elapsedRealtime() - t0 < PROBE_BUDGET_MS) {
                        if (n >= 4 && String(head, 0, n, Charsets.ISO_8859_1).contains("SSH-")) break
                        try {
                            val r = s.getInputStream().read(head, n, head.size - n)
                            if (r < 0) break
                            n += r
                        } catch (_: SocketTimeoutException) {
                        }
                    }
                    val data = String(head, 0, n, Charsets.ISO_8859_1)
                    val idx = data.indexOf("SSH-")
                    if (idx >= 0) {
                        val banner = data.substring(idx).lineSequence().firstOrNull() ?: ""
                        LogBus.post(
                            "dnstt probe: tunnel hidup — banner ${banner.trim().take(30)}" +
                                if (pay.isNotEmpty()) " (payload lewat tunnel, gaya HC)" else ""
                        )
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
