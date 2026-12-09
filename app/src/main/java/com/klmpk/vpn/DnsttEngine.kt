package com.klmpk.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.atomic.AtomicReference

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
 * v69 — KALIBRASI ALA HTTP CUSTOM (hasil bedah hcdump + simulasi):
 * HC sebelum konek menguji beberapa kandidat lalu memilih yang tercepat
 * ("SlowDNS automatic session") dan meng-cache hasilnya. Kami meniru pola
 * itu dengan skala kecil:
 *   1. Kandidat resolver: resolver manual (kalau diisi) → DNS carrier
 *      (AUTO) → DIRECT ke IP server:53 (cara "direct ke IP server" pada
 *      blok VPN Custom/HC — penting karena domain NS sering TIDAK
 *      terdelegasi ke rekursi publik, terbukti via dig: NXDOMAIN) →
 *      8.8.8.8 sebagai joran terakhir.
 *   2. Per kandidat, 4 record type (1F/AAAA/NULL/TXT) diuji BERSAMAAN
 *      (race di port 7505-7508) — yang pertama membalas menang; sisanya
 *      dimatikan. Menang → diluncurkan ulang di port utama 7505.
 *   3. Kombinasi pemenang (resolver+type) di-cache per domain NS; konek
 *      berikutnya langsung pakai cache (kalibrasi ulang hanya kalau gagal).
 *
 * Pola 1FTunnel dipertahankan: record type dicoba sampai server benar-benar
 * membalas — kalau type salah, handshake DNS tidak pernah selesai dan semua
 * koneksi lewat tunnel menggantung ("konek tapi bengong"). Probe: buka TCP
 * ke listener lokal, tunggu byte balikan (banner sshd / HTTP dari upstream).
 *
 * v67 (tetap berlaku): output binary dibaca (filter → log), cek port lewat
 * /proc/net/tcp tanpa konek-putus berulang, zombie dimatikan sebelum start,
 * reconnect berbatas dengan reset kalau proses stabil ≥15 detik.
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

        // Urutan record type = urutan UI 1FTunnel (1F / AAAA / NULL / TXT).
        private val TYPES = listOf("1F", "AAAA", "NULL", "TXT")
        private const val PROBE_MS = 12000L
        private const val RACE_MS = 12000L
        private const val RESTART_MAX = 5

        private val LOG_KEYWORDS = listOf(
            "panic", "fatal", "error", "failed", "refused", "bind",
            "exit", "lookup", "resolve", "mtu", "utls", "noise", "timeout"
        )
    }

    /** Satu kandidat resolver untuk kalibrasi. */
    private data class Cand(val label: String, val addr: String)

    private var process: Process? = null
    private var chosenType: String = ""

    @Volatile
    var ready = false
        private set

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
        val cands = resolverCandidates()
        LogBus.post("SlowDNS kalibrasi ala HC — kandidat resolver: " +
            cands.joinToString(" → ") { it.label })

        // 1) Kalibrasi tersimpan (konek cepat, ala cache HC).
        val cached = readCache(ns)
        if (cached != null) {
            LogBus.post("SlowDNS pakai kalibrasi tersimpan: ${cached.first.label} + type ${cached.second}")
            val p = launch(bin.absolutePath, cached.first.addr, ns, pub, cached.second, PORT)
            if (p != null && probe(p, PORT)) {
                adopt(p, bin.absolutePath, cached.first.addr, ns, pub, cached.second)
                return true
            }
            kill(p ?: return false)
            clearCache(ns)
            LogBus.post("Kalibrasi tersimpan tidak berlaku lagi — kalibrasi ulang…")
            killStale()
            waitPortFree(2000)
        }

        // 2) Kalibrasi penuh: sweep kandidat resolver, race 4 type per kandidat.
        for (cand in cands) {
            LogBus.post("Kalibrasi ${cand.label}: menguji 4 record type bersamaan…")
            val win = raceCandidate(bin.absolutePath, cand.addr, ns, pub)
            if (win == null) {
                LogBus.post("Kalibrasi ${cand.label}: tidak ada type yang dibalas server — kandidat berikutnya")
                killStale()
                waitPortFree(1000)
                continue
            }
            LogBus.post("Pemenang sementara: ${cand.label} + type $win — finalisasi di port $PORT…")
            chosenResolver = cand.addr
            chosenType = win
            val p = launch(bin.absolutePath, cand.addr, ns, pub, win, PORT) ?: continue
            if (probe(p, PORT)) {
                adopt(p, bin.absolutePath, cand.addr, ns, pub, win)
                writeCache(ns, cand, win)
                return true
            }
            kill(p)
        }

        LogBus.post(
            "SlowDNS GAGAL: tidak ada kombinasi resolver+type yang dibalas server. " +
                "Kemungkinan: (1) server SlowDNS VPS mati — jalankan installer HC/SlowDNS " +
                "di VPS, (2) Public Key salah (kunci unik per VPS — salin dari blok akun), " +
                "(3) carrier memblokir UDP 53. Baris [dnstt] di atas = penyebab detail."
        )
        return false
    }

    private fun adopt(
        p: Process, binPath: String, res: String, ns: String, pub: String, type: String
    ) {
        chosenResolver = res
        chosenType = type
        process = p
        ready = true
        watch(p, binPath, res, ns, pub, type)
        LogBus.post("SlowDNS AKTIF ✓ resolver ${chosenResolver} + type $type — " +
            "tunnel TCP 127.0.0.1:$PORT ↔ NS $ns")
    }

    // ---------- Kandidat resolver (ala HC: carrier, direct, publik) ----------

    private fun resolverCandidates(): List<Cand> {
        val list = mutableListOf<Cand>()
        val r = entry.sdnsRes.trim()
        if (r.isNotEmpty() && r != "8.8.8.8" && r != "8.8.8.8:53") {
            val a = if (r.contains(":")) r else "$r:53"
            list.add(Cand("manual $a", a))
        } else {
            carrierDns()?.let { list.add(Cand("carrier $it", it)) }
        }
        // DIRECT ke IP server:53 — blok akun menyebutnya "direct ke IP server"
        // (VPN Custom) dan HC AUTO memakai jalur yang sama. Query tunnel dikirim
        // PERSIS ke dnstt-server VPS tanpa rekursi — berfungsi walau domain NS
        // tidak terdelegasi ke DNS publik.
        directServerAddr()?.let { list.add(Cand("direct $it", it)) }
        list.add(Cand("publik 8.8.8.8", FALLBACK_RESOLVER))
        return list.distinctBy { it.addr }
    }

    private fun carrierDns(): String? {
        return try {
            val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            var found: String? = null
            for (n in cm.allNetworks) {
                val lp: LinkProperties = cm.getLinkProperties(n) ?: continue
                val dns = lp.dnsServers.firstOrNull() ?: continue
                val host = dns.hostAddress ?: continue
                if (host.startsWith("127.") || host.startsWith("10.0.2.")) continue
                found = if (host.contains(":")) "[$host]:53" else "$host:53"
                break
            }
            found
        } catch (_: Throwable) {
            null
        }
    }

    private fun directServerAddr(): String? {
        return try {
            val h = entry.serverIP.trim()
            if (h.isEmpty()) null
            else {
                val ip = java.net.InetAddress.getByName(h).hostAddress
                if (ip.isNullOrEmpty()) null else "$ip:53"
            }
        } catch (_: Throwable) {
            null
        }
    }

    // ---------- Kalibrasi: race 4 record type pada port 7505..7508 ----------

    private fun raceCandidate(binPath: String, res: String, ns: String, pub: String): String? {
        val winner = AtomicReference<String?>(null)
        val procs = TYPES.mapIndexed { i, t ->
            val p = launch(binPath, res, ns, pub, t, PORT + i) ?: return@mapIndexed null
            Thread {
                if (probe(p, PORT + i)) winner.compareAndSet(null, t)
            }.also { it.start() }
            p
        }.filterNotNull()
        val deadline = System.currentTimeMillis() + RACE_MS
        while (winner.get() == null && System.currentTimeMillis() < deadline) {
            if (procs.all { !it.isAlive } && winner.get() == null) break
            Thread.sleep(200)
        }
        val w = winner.get()
        procs.forEach { kill(it) }
        // Beri waktu port 7505-7508 lepas sebelum kalibrasi kandidat berikutnya.
        if (w == null) {
            Thread.sleep(400)
            killStale()
        }
        return w
    }

    private fun launch(binPath: String, res: String, ns: String, pub: String, type: String, port: Int): Process? {
        val pr = try {
            ProcessBuilder(
                binPath,
                "-udp", res,
                "-pubkey", pub,
                "-type", type,
                ns,
                "127.0.0.1:$port"
            ).redirectErrorStream(true).start()
        } catch (t: Throwable) {
            LogBus.post("Gagal menjalankan dnstt-client ($type): ${t.message}")
            return null
        }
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

    // ---------- Cache kalibrasi per domain NS ----------

    private fun prefs() = ctx.getSharedPreferences("klmpk_state", Context.MODE_PRIVATE)

    private fun cacheKey(ns: String) = "sdns_cal_" + ns.replace(".", "_")

    private fun readCache(ns: String): Pair<Cand, String>? {
        val v = prefs().getString(cacheKey(ns), null) ?: return null
        // format: resolver|type
        val i = v.lastIndexOf('|')
        if (i <= 0) return null
        val res = v.substring(0, i)
        val type = v.substring(i + 1)
        if (type !in TYPES || res.isEmpty()) return null
        return Pair(Cand("cache $res", res), type)
    }

    private fun writeCache(ns: String, cand: Cand, type: String) {
        prefs().edit().putString(cacheKey(ns), "${cand.addr}|$type").apply()
        LogBus.post("Kalibrasi tersimpan untuk $ns (konek berikutnya lebih cepat)")
    }

    private fun clearCache(ns: String) {
        prefs().edit().remove(cacheKey(ns)).apply()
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
     * Probe: tunggu listener lokal hidup (via /proc, tanpa socket), lalu buka
     * SATU koneksi lewat tunnel dan tunggu balasan dari arah server. Byte
     * (banner/HTTP) atau EOF = type jalan. Timeout tanpa balasan = type salah
     * / tunnel mati. Tutup rapi.
     */
    private fun probe(p: Process, port: Int): Boolean {
        val deadline = System.currentTimeMillis() + PROBE_MS
        while (System.currentTimeMillis() < deadline) {
            if (!p.isAlive) {
                dumpTail("exit")
                return false
            }
            if (portListening(port)) break
            Thread.sleep(200)
        }
        if (!p.isAlive) return false
        return try {
            Socket().use { s ->
                s.connect(InetSocketAddress("127.0.0.1", port), 3000)
                s.soTimeout = 8000
                val input = s.getInputStream()
                // 1) tunggu banner (sshd kirim banner tanpa diminta)
                var ok = readSomething(input)
                // 2) kalau upstream nunggu input (xray-route/injector), kirim
                //    HTTP GET — xray-route balas 400/error ws dengan cepat.
                if (!ok) {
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
     * jalankan ulang dengan resolver+type terpilih. Batas RESTART_MAX; attempt
     * di-reset hanya kalau proses stabil ≥15 detik — kalau mati-mati terus,
     * berhenti dengan pesan jelas (bukan loop tanpa ujung).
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
                val np = launch(binPath, res, ns, pub, type, PORT) ?: continue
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

    /** Tunggu proses lama benar-benar mati + port bebas sebelum relaunch. */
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
        ready = false
        try { process?.destroy() } catch (_: Exception) {}
        try { process?.destroyForcibly() } catch (_: Exception) {}
        process = null
    }

    private fun kill(p: Process) {
        try { p.destroy() } catch (_: Exception) {}
        try { p.destroyForcibly() } catch (_: Exception) {}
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
}
