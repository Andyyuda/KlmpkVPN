package com.klmpk.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException

/**
 * SlowDNS transport (dnstt-client fork kcp-go + uTLS, build sama dengan
 * yang dipakai 1FTunnel).
 * Binari: jniLibs/arm64-v8a/libdnstt.so.
 *
 * Dipanggil:
 *   dnstt-client -udp RESOLVER -pubkey HEX -type TYPE DOMAIN 127.0.0.1:PORT
 * Semua koneksi TCP yang diterima di 127.0.0.1:PORT diteruskan lewat
 * tunnel DNS (UDP 53 ke resolver) ke dnstt-server di VPS.
 *
 * Pola 1FTunnel: record type DNS dicoba satu per satu (1F → AAAA → NULL →
 * TXT) sampai server benar-benar membalas. Kalau type salah, handshake DNS
 * tidak pernah selesai dan semua koneksi lewat tunnel menggantung — itu
 * penyebab lama "konek tapi bengong". Probe: buka TCP ke listener lokal,
 * tunggu byte balikan (banner sshd / HTTP dari upstream). Proses mati di
 * tengah jalan → restart otomatis dengan type terpilih.
 *
 * v67: output binary dibaca (filter → log) supaya alasan exit terlihat,
 * cek port lewat /proc/net/tcp (tanpa konek-putus yang bisa memicu panic),
 * zombie dnstt dari sesi lama dimatikan sebelum start, dan reconnect punya
 * batas attempt dengan reset hanya kalau proses stabil ≥15 detik.
 */
class DnsttEngine(private val ctx: Context, private val entry: ServerEntry) {

    companion object {
        // Port lokal tempat dnstt-client menerima koneksi TCP.
        const val PORT = 7505
        const val FALLBACK_RESOLVER = "8.8.8.8:53"

        // Resolver yang akhirnya terpilih (dipakai juga untuk DNS direct
        // relay di SshEngine biar konsisten: DNS carrier, bukan 8.8.8.8).
        @Volatile
        var chosenResolver: String? = null

        // Urutan mencoba = urutan UI 1FTunnel (1F / AAAA / NULL / TXT).
        private val TYPES = listOf("1F", "AAAA", "NULL", "TXT")
        private const val PROBE_MS = 12000L
        private const val RESTART_MAX = 5

        private val LOG_KEYWORDS = listOf(
            "panic", "fatal", "error", "failed", "refused", "bind",
            "exit", "lookup", "resolve", "mtu", "utls", "noise", "timeout"
        )
    }

    private var process: Process? = null
    private var chosenType: String = ""

    @Volatile
    var ready = false
        private set

    // Flag STOP: begitu true, probing 4 record type langsung dibatalkan —
    // tombol STOP harus bisa menghentikan fase "menghubungkan" kapan saja,
    // tanpa menunggu sweep type selesai (4 × 12 detik probe).
    @Volatile
    private var stopped = false

    // Semua proses dnstt yang sedang jalan (probing + utama + reconnect) —
    // STOP mematikan semuanya sekaligus, bukan hanya proses utama.
    private val inflight = java.util.Collections.synchronizedList(ArrayList<Process>())

    // Socket probe aktif — ditutup paksa saat STOP supaya read probe (maks 8s)
    // langsung gagal dan fase probing selesai seketika.
    @Volatile
    private var probeSocket: Socket? = null

    // Ring buffer log dnstt — dimuat ulang ke LogBus saat proses mati supaya
    // penyebabnya (panic dsb.) kelihatan.
    private val logRing = ArrayDeque<String>()
    private val ringLock = Any()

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
        killStale()
        waitPortFree(3000)
        val res = resolveResolver()
        LogBus.post("dnstt-client: NS=$ns resolver=$res listen=127.0.0.1:$PORT")

        for (type in TYPES) {
            if (stopped) return false
            val p = launch(bin.absolutePath, res, ns, pub, type) ?: continue
            val ok = probe(p, type)
            if (stopped) return false
            if (ok) {
                chosenType = type
                process = p
                ready = true
                watch(p, bin.absolutePath, res, ns, pub, type)
                LogBus.post("SlowDNS memilih $type — tunnel TCP 127.0.0.1:$PORT ↔ NS $ns")
                return true
            }
            kill(p)
            LogBus.post("SlowDNS $type gagal — mencoba tipe berikutnya…")
        }
        if (stopped) return false
        LogBus.post("SlowDNS gagal: tidak ada record type yang dibalas server " +
            "(${TYPES.joinToString("/")}). Cek resolver carrier, NS domain dan public key.")
        return false
    }

    private fun launch(binPath: String, res: String, ns: String, pub: String, type: String): Process? {
        val pr = try {
            ProcessBuilder(
                binPath,
                "-udp", res,
                "-pubkey", pub,
                "-type", type,
                ns,
                "127.0.0.1:$PORT"
            ).redirectErrorStream(true).start()
        } catch (t: Throwable) {
            LogBus.post("Gagal menjalankan dnstt-client ($type): ${t.message}")
            return null
        }
        inflight.add(pr)
        // BACA output binary — tanpa ini kita buta soal alasan exit, dan
        // pipe penuh bisa membekukan proses. Baris penting → LogBus.
        Thread({
            try {
                pr.inputStream.bufferedReader().forEachLine { line ->
                    remember(line)
                    if (interesting(line)) LogBus.post("[dnstt] ${line.take(160)}")
                }
            } catch (_: Throwable) {
            }
        }, "dnstt-log").start()
        return pr
    }

    private fun remember(line: String) {
        synchronized(ringLock) {
            logRing.addLast(line)
            while (logRing.size > 30) logRing.removeFirst()
        }
    }

    private fun interesting(line: String): Boolean {
        val l = line.lowercase()
        return LOG_KEYWORDS.any { l.contains(it) }
    }

    private fun dumpTail(reason: String) {
        val lines = synchronized(ringLock) { logRing.toList() }
        val key = lines.filter { l ->
            val low = l.lowercase()
            low.contains("panic") || low.contains("fatal") || low.contains("error")
        }.takeLast(3)
        val tail = lines.takeLast(3)
        (key + tail).distinct().takeLast(5).forEach {
            LogBus.post("[dnstt] $reason ▸ ${it.take(160)}")
        }
    }

    /**
     * Probe per type: tunggu listener lokal hidup (via /proc, tanpa socket),
     * lalu buka SATU koneksi lewat tunnel dan tunggu balasan dari arah
     * server. Byte (banner/HTTP) atau EOF = type jalan. Timeout tanpa
     * balasan = type salah / tunnel mati → coba berikutnya. Tutup rapi.
     */
    private fun probe(p: Process, type: String): Boolean {
        val deadline = System.currentTimeMillis() + PROBE_MS
        while (System.currentTimeMillis() < deadline) {
            if (stopped) return false
            if (!p.isAlive) {
                LogBus.post("dnstt $type: binary keluar (exit ${exitOf(p)})")
                dumpTail("exit $type")
                return false
            }
            if (portListening(PORT)) break
            Thread.sleep(200)
        }
        if (stopped) return false
        if (!p.isAlive) return false
        return try {
            Socket().use { s ->
                probeSocket = s
                s.connect(InetSocketAddress("127.0.0.1", PORT), 3000)
                s.soTimeout = 8000
                val input = s.getInputStream()
                // 1) tunggu banner (sshd kirim banner tanpa diminta)
                var ok = readSomething(input)
                // 2) kalau upstream nunggu input (xray-route/injector), kirim
                //    HTTP GET — xray-route balas 400/error ws dengan cepat.
                if (!ok && !stopped) {
                    s.getOutputStream().write("GET / HTTP/1.0\r\nHost: probe\r\n\r\n".toByteArray())
                    s.getOutputStream().flush()
                    ok = readSomething(input)
                }
                // tutup rapi: half-close, beri kesempatan server menutup dulu
                try { s.shutdownOutput() } catch (_: Throwable) {}
                try { s.soTimeout = 1000; input.read() } catch (_: Throwable) {}
                ok
            }
        } catch (_: SocketTimeoutException) {
            false
        } catch (_: Exception) {
            false
        } finally {
            probeSocket = null
        }
    }

    private fun readSomething(input: java.io.InputStream): Boolean = try {
        input.read()
        true // b >= 0 = data, b == -1 = EOF — dua-duanya tanda server hidup
    } catch (_: SocketTimeoutException) {
        false
    }

    /**
     * Pola 1FTunnel "Reconnecting": kalau proses dnstt mati di tengah sesi,
     * jalankan ulang dengan type terpilih. Batas RESTART_MAX; attempt di-reset
     * hanya kalau proses stabil ≥15 detik — kalau mati-mati terus, berhenti
     * dengan pesan jelas (bukan loop tanpa ujung).
     */
    private fun watch(p: Process, binPath: String, res: String, ns: String, pub: String, type: String) {
        Thread {
            var attempt = 0
            var cur = p
            var launchedAt = System.currentTimeMillis()
            while (ready) {
                try { Thread.sleep(3000) } catch (_: InterruptedException) { return@Thread }
                if (!ready) break
                if (cur.isAlive) {
                    if (attempt > 0 && System.currentTimeMillis() - launchedAt >= 15000) attempt = 0
                    continue
                }
                attempt++
                if (attempt > RESTART_MAX) {
                    dumpTail("mati ${RESTART_MAX}×")
                    LogBus.post("SlowDNS berhenti $RESTART_MAX× — STOP lalu START ulang. " +
                        "Lihat baris [dnstt] di atas untuk penyebabnya.")
                    return@Thread
                }
                LogBus.post("SlowDNS engine keluar (exit ${exitOf(cur)}) — reconnect #$attempt…")
                dumpTail("exit")
                awaitGone(cur)
                val np = launch(binPath, res, ns, pub, type) ?: continue
                cur = np
                launchedAt = System.currentTimeMillis()
                if (portListening(PORT)) {
                    process = np
                    LogBus.post("SlowDNS reconnect #$attempt OK (type $type)")
                } else {
                    kill(np)
                    LogBus.post("SlowDNS reconnect belum berhasil — coba lagi…")
                }
            }
        }.start()
    }

    /** Tunggu proses lama benar-benar mati + port 7505 bebas sebelum relaunch. */
    private fun awaitGone(p: Process) {
        var waited = 0
        while (p.isAlive && waited < 2000) {
            try { Thread.sleep(100) } catch (_: InterruptedException) { return }
            waited += 100
        }
        try { p.destroyForcibly() } catch (_: Throwable) {}
        waited = 0
        while (portListening(PORT) && waited < 3000) {
            try { Thread.sleep(200) } catch (_: InterruptedException) { return }
            waited += 200
        }
        if (portListening(PORT)) {
            killStale()
            waitPortFree(2000)
        }
    }

    fun stop() {
        stopped = true
        ready = false
        try { probeSocket?.close() } catch (_: Exception) {}
        // Matikan SEMUA proses yang masih jalan (probing + utama + reconnect)
        // supaya STOP tidak menunggu probing/reconnect selesai.
        val snapshot = synchronized(inflight) { inflight.toList() }
        for (pr in snapshot) {
            try { pr.destroy() } catch (_: Exception) {}
            try { pr.destroyForcibly() } catch (_: Exception) {}
        }
        synchronized(inflight) { inflight.clear() }
        try { process?.destroy() } catch (_: Exception) {}
        try { process?.destroyForcibly() } catch (_: Exception) {}
        process = null
    }

    private fun kill(p: Process) {
        try { p.destroy() } catch (_: Exception) {}
        try { p.destroyForcibly() } catch (_: Exception) {}
        inflight.remove(p)
    }

    private fun exitOf(p: Process): String = try {
        p.exitValue().toString()
    } catch (_: Throwable) {
        "?"
    }

    /**
     * Cek listener lewat /proc/net/tcp (dan tcp6) — TIDAK membuka koneksi.
     * Konek-putus kecil ke port 7505 berulang-ulang diduga memicu panic di
     * binary (kematian tiap ~3 detik di v66), jadi jangan dipakai di sini.
     */
    private fun portListening(port: Int): Boolean {
        val hexPort = String.format("%04X", port)
        for (f in listOf("/proc/net/tcp", "/proc/net/tcp6")) {
            try {
                val lines = File(f).readLines()
                for (line in lines.drop(1)) {
                    val cols = line.trim().split(Regex("\\s+"))
                    if (cols.size > 3 && cols[1].endsWith(":$hexPort") && cols[3] == "0A") return true
                }
            } catch (_: Throwable) {
            }
        }
        return false
    }

    /** Matikan proses dnstt zombie dari sesi/app sebelumnya (UID sama). */
    private fun killStale() {
        try {
            val dirs = File("/proc").listFiles { f -> f.name.matches(Regex("\\d+")) } ?: return
            for (d in dirs) {
                val cmd = try {
                    d.resolve("cmdline").readBytes().toString(Charsets.ISO_8859_1)
                } catch (_: Exception) {
                    continue
                }
                if (!cmd.contains("libdnstt.so")) continue
                val pid = d.name.toIntOrNull() ?: continue
                if (pid == android.os.Process.myPid()) continue
                try {
                    android.os.Process.killProcess(pid)
                    LogBus.post("dnstt zombie pid=$pid dimatikan")
                } catch (_: Throwable) {
                }
            }
        } catch (_: Throwable) {
        }
    }

    private fun waitPortFree(maxMs: Long) {
        var waited = 0
        while (portListening(PORT) && waited < maxMs) {
            try { Thread.sleep(200) } catch (_: InterruptedException) { return }
            waited += 200
        }
    }

    private fun resolveResolver(): String {
        val r = entry.sdnsRes.trim()
        // Kosong ATAU 8.8.8.8 (default lama) → AUTO: pakai DNS carrier (pola
        // 1FTunnel "otomatis") — RTT lebih kecil ke NS dan tidak kena
        // rate-limit Google Public DNS yang membenci pola query dnstt.
        if (r.isNotEmpty() && r != "8.8.8.8" && r != "8.8.8.8:53") {
            val pick = if (r.contains(":")) r else "$r:53"
            chosenResolver = pick
            LogBus.post("SlowDNS resolver manual → $pick")
            return pick
        }
        return try {
            val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            for (n in cm.allNetworks) {
                val lp: LinkProperties = cm.getLinkProperties(n) ?: continue
                val dns = lp.dnsServers.firstOrNull() ?: continue
                val host = dns.hostAddress ?: continue
                val picked = if (host.contains(":")) "[$host]:53" else "$host:53"
                chosenResolver = picked
                LogBus.post("SlowDNS resolver AUTO → DNS carrier $picked")
                return picked
            }
            chosenResolver = FALLBACK_RESOLVER
            LogBus.post("SlowDNS resolver AUTO tidak ketemu → fallback $FALLBACK_RESOLVER")
            FALLBACK_RESOLVER
        } catch (t: Throwable) {
            chosenResolver = FALLBACK_RESOLVER
            LogBus.post("SlowDNS resolver AUTO gagal (${t.javaClass.simpleName}) → fallback $FALLBACK_RESOLVER")
            FALLBACK_RESOLVER
        }
    }
}
