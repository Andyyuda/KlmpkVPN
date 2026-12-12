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
 * v72 — urutan kandidat diubah: DIRECT ke IP server DICOGA PALING AWAL
 * (menang walau glue record Cloudflare untuk domain NS belum ada — kasus
 * nyata: delegasi NS untuk domain slow- dan ns- ada di Cloudflare tapi
 * A record ns-* hilang, rekursi publik buntu → carrier/8.8.8/DoH gagal
 * 22 detik sia-sia).
 * Pesan gagal diperjelas: PUB_SSH (domain ns-*) vs PUB_HC (domain slow-*),
 * plus hint A record ns-*.
 *
 * v71 — type "1F" (label UI 1FTunnel) ternyata BUKAN nilai valid flag
 * -type fork (validasi nama standar miekg: TXT/NULL/AAAA/CNAME dst.) →
 * satu kontestan race mati instan "unsupported DNS record type" sejak
 * v68 (di log v69 tersembunyi karena tak lolos filter keyword). Sekarang
 * 4 type = nama standar, dan "unsupported" tampil di log.
 *
 * v70 — PERBAIKAN DARI LOG LAPANGAN (22:04 HP user):
 *   - Kandidat direct rusak: DNS64 carrier mensintesis IPv6 (64:ff9b::…)
 *     lalu kode menempel ":53" tanpa kurung → dnstt "too many colons",
 *     kandidat langsung mati tanpa diuji. Sekarang: semua IP server
 *     dicoba (IPv4 dulu), literal IPv6 dibungkus kurung [..]:53.
 *   - 12 detik terlalu pendek untuk rekursi seluler (RTT DNS + Cloudflare
 *     → VPS) — kandidat carrier & 8.8.8.8 timeout sebelum handshake
 *     selesai. Naik ke 22 detik (mirip AUTO HC ~30 detik).
 *   - Fallback baru anti-blokir carrier: DoH (query tunnel diangkut via
 *     HTTPS, tidak bisa di-shaping/hijack UDP 53). Terverifikasi di
 *     sandbox: DoH Cloudflare, DoH Google, DoT → banner SSH ✓.
 *
 * v69 — KALIBRASI ALA HTTP CUSTOM (hasil bedah hcdump + simulasi):
 * HC sebelum konek menguji beberapa kandidat lalu memilih yang tercepat
 * ("SlowDNS automatic session") dan meng-cache hasilnya. Kami meniru pola
 * itu dengan skala kecil:
 *   1. Kandidat resolver: manual → DNS carrier (2 server) → DIRECT ke
 *      IP server:53 (semua IP, v4 dulu) → 8.8.8.8 → DoH Cloudflare →
 *      DoH Google.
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

        // Urutan record type: nama standar miekg/dns — flag -type fork
        // memvalidasi via StringToType. "1F" (label UI 1FTunnel) BUKAN nama
        // type valid → error "unsupported DNS record type", proses mati
        // instan (log lapangan v69/v70); ganti dengan CNAME.
        private val TYPES = listOf("TXT", "NULL", "AAAA", "CNAME")
        private const val PROBE_MS = 22000L
        private const val RACE_MS = 22000L
        private const val RESTART_MAX = 5

        private val LOG_KEYWORDS = listOf(
            "panic", "fatal", "error", "failed", "refused", "bind",
            "exit", "lookup", "resolve", "mtu", "utls", "noise", "timeout",
            "unsupported"
        )
    }

    /** Satu kandidat resolver untuk kalibrasi. mode = "udp" atau "doh". */
    private data class Cand(val label: String, val addr: String, val mode: String = "udp")

    private var process: Process? = null
    private var chosenType: String = ""

    @Volatile
    var ready = false
        private set

    // Flag STOP: begitu true, kalibrasi/probe/reconnect langsung dibatalkan —
    // tombol STOP harus selalu bisa menghentikan fase "menghubungkan" tanpa
    // menunggu sweep kandidat resolver selesai (bisa menit-menit).
    @Volatile
    private var stopped = false

    // Semua proses dnstt yang sedang jalan (kalibrasi + utama) — STOP mematikan
    // semuanya sekaligus, bukan hanya proses utama.
    private val inflight = java.util.Collections.synchronizedList(ArrayList<Process>())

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
        // Autoscript KLMPK memisahkan dua domain: ns-* + PUB_SSH untuk klien
        // SSH/APK (dilayani engine), slow-* + PUB_HC khusus aplikasi HC
        // (binary vendor menolak klien lain dengan "HC release authentication
        // failed"). Di VPS yang sudah pasang hc-router (modul fix-slowdns-hc.sh)
        // domain slow-* + PUB_HC juga berfungsi untuk APK — router memilah
        // sesi HC (marker caama) ke vendor dan sesi fork ke dnstt-server
        // vanilla berkunci sama. Tanpa router, pakai ns-* + PUB_SSH.
        if (ns.startsWith("slow-")) {
            LogBus.post(
                "Info: domain NS \"$ns\" = domain HC. Di VPS dengan hc-router " +
                    "(fix-slowdns-hc.sh) jalur ini jalan untuk APK. Di VPS tanpa " +
                    "router server vendor menolak (gate HC) — pakai domain ns-* " +
                    "+ PUB_SSH di sana."
            )
        }
        killStale()
        waitPortFree(3000)
        if (stopped) return false
        val cands = resolverCandidates()
        LogBus.post("SlowDNS kalibrasi ala HC — kandidat resolver: " +
            cands.joinToString(" → ") { it.label })

        // 1) Kalibrasi tersimpan (konek cepat, ala cache HC).
        val cached = readCache(ns)
        if (cached != null) {
            LogBus.post("SlowDNS pakai kalibrasi tersimpan: ${cached.first.label} + type ${cached.second}")
            val p = launch(bin.absolutePath, cached.first.addr, cached.first.mode, ns, pub, cached.second, PORT)
            if (p != null && probe(p, PORT)) {
                adopt(p, bin.absolutePath, cached.first, ns, pub, cached.second)
                return true
            }
            kill(p ?: return false)
            if (stopped) return false
            clearCache(ns)
            LogBus.post("Kalibrasi tersimpan tidak berlaku lagi — kalibrasi ulang…")
            killStale()
            waitPortFree(2000)
        }

        // 2) Kalibrasi penuh: sweep kandidat resolver, race 4 type per kandidat.
        for (cand in cands) {
            if (stopped) return false
            LogBus.post("Kalibrasi ${cand.label}: menguji 4 record type bersamaan…")
            val win = raceCandidate(bin.absolutePath, cand, ns, pub)
            if (stopped) return false
            if (win == null) {
                LogBus.post("Kalibrasi ${cand.label}: tidak ada type yang dibalas server — kandidat berikutnya")
                killStale()
                waitPortFree(1000)
                continue
            }
            LogBus.post("Pemenang sementara: ${cand.label} + type $win — finalisasi di port $PORT…")
            chosenType = win
            val p = launch(bin.absolutePath, cand.addr, cand.mode, ns, pub, win, PORT) ?: continue
            if (probe(p, PORT)) {
                adopt(p, bin.absolutePath, cand, ns, pub, win)
                writeCache(ns, cand, win)
                return true
            }
            kill(p)
            if (stopped) return false
        }

        if (stopped) return false
        LogBus.post(
            "SlowDNS GAGAL: tidak ada kombinasi resolver+type yang dibalas server. " +
                "Kemungkinan: (1) server SlowDNS VPS mati — jalankan installer HC/SlowDNS " +
                "di VPS, (2) Public Key salah (kunci unik per VPS — untuk klien SSH/APK " +
                "pakai PUB_SSH milik domain ns-*, BUKAN PUB_HC milik domain slow-*), " +
                "(3) carrier memblokir UDP 53, (4) glue record Cloudflare belum ada — " +
                "tambahkan A record: ns-<nama>.<domain> → IP VPS. Baris [dnstt] di atas " +
                "= penyebab detail."
        )
        return false
    }

    private fun adopt(
        p: Process, binPath: String, cand: Cand, ns: String, pub: String, type: String
    ) {
        chosenType = type
        // SshEngine.dnsDirect memakai chosenResolver untuk relay DNS — hanya
        // alamat UDP yang valid di situ; URL DoH akan merusak parse host:port.
        if (cand.mode == "udp") chosenResolver = cand.addr
        process = p
        ready = true
        watch(p, binPath, cand, ns, pub, type)
        LogBus.post("SlowDNS AKTIF ✓ ${cand.label} + type $type — " +
            "tunnel TCP 127.0.0.1:$PORT ↔ NS $ns")
    }

    // ---------- Kandidat resolver (ala HC: carrier, direct, publik, DoH) ----------

    private fun resolverCandidates(): List<Cand> {
        val list = mutableListOf<Cand>()
        // DIRECT ke IP server:53 — DICOGA PALING AWAL: query tunnel dikirim
        // PERSIS ke dnstt-server VPS tanpa rekursi, jadi tetap berfungsi walau
        // glue record Cloudflare untuk domain NS belum ada (kejadian nyata di
        // VPS klmpk: delegasi NS ada, A record ns-* tidak — rekursi publik
        // buntu, kandidat carrier/8.8.8/DoH gagal 22 detik sia-sia). Semua IP
        // dicoba (IPv4 dulu); literal IPv6 WAJIB dibungkus kurung — tanpa itu
        // dnstt error "too many colons" (kejadian di HP dengan DNS64 carrier).
        directServerAddr().forEach { list.add(Cand("direct $it", it)) }
        val r = entry.sdnsRes.trim()
        if (r.isNotEmpty() && r != "8.8.8.8" && r != "8.8.8.8:53") {
            val a = if (r.contains(":")) r else "$r:53"
            list.add(Cand("manual $a", a))
        } else {
            carrierDns().forEach { list.add(Cand("carrier $it", it)) }
        }
        list.add(Cand("publik 8.8.8.8", FALLBACK_RESOLVER))
        // DoH: query tunnel diangkut lewat HTTPS — kebal hijack/shaping UDP 53.
        list.add(Cand("doh cloudflare", "https://cloudflare-dns.com/dns-query", "doh"))
        list.add(Cand("doh google", "https://8.8.8.8/dns-query", "doh"))
        return list.distinctBy { it.addr }
    }

    private fun carrierDns(): List<String> {
        return try {
            val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val found = mutableListOf<String>()
            for (n in cm.allNetworks) {
                val lp: LinkProperties = cm.getLinkProperties(n) ?: continue
                for (dns in lp.dnsServers) {
                    val host = dns.hostAddress ?: continue
                    if (host.startsWith("127.") || host.startsWith("10.0.2.")) continue
                    val a = if (host.contains(":")) "[$host]:53" else "$host:53"
                    if (a !in found) found.add(a)
                    if (found.size >= 2) return found
                }
            }
            found
        } catch (_: Throwable) {
            emptyList()
        }
    }

    private fun directServerAddr(): List<String> {
        return try {
            val h = entry.serverIP.trim()
            if (h.isEmpty()) emptyList()
            else {
                val addrs = java.net.InetAddress.getAllByName(h)
                // IPv4 dulu (jalur paling langsung), IPv6/NAT64 belakangan.
                val v4 = addrs.filter { it.address.size == 4 }
                    .mapNotNull { it.hostAddress?.let { x -> "$x:53" } }
                val v6 = addrs.filter { it.address.size == 16 }
                    .mapNotNull { it.hostAddress?.let { x -> "[$x]:53" } }
                v4 + v6
            }
        } catch (_: Throwable) {
            emptyList()
        }
    }

    // ---------- Kalibrasi: race 4 record type pada port 7505..7508 ----------

    private fun raceCandidate(binPath: String, cand: Cand, ns: String, pub: String): String? {
        val winner = AtomicReference<String?>(null)
        val procs = TYPES.mapIndexed { i, t ->
            val p = launch(binPath, cand.addr, cand.mode, ns, pub, t, PORT + i) ?: return@mapIndexed null
            Thread {
                if (probe(p, PORT + i)) winner.compareAndSet(null, t)
            }.also { it.start() }
            p
        }.filterNotNull()
        val deadline = System.currentTimeMillis() + RACE_MS
        while (winner.get() == null && System.currentTimeMillis() < deadline) {
            if (stopped) break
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

    private fun launch(
        binPath: String, res: String, mode: String, ns: String, pub: String, type: String, port: Int
    ): Process? {
        val transport: List<String> = if (mode == "doh") listOf("-doh", res) else listOf("-udp", res)
        val pr = try {
            ProcessBuilder(
                binPath, *transport.toTypedArray(),
                "-pubkey", pub,
                "-type", type,
                ns,
                "127.0.0.1:$port"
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

    // ---------- Cache kalibrasi per domain NS ----------

    private fun prefs() = ctx.getSharedPreferences("klmpk_state", Context.MODE_PRIVATE)

    private fun cacheKey(ns: String) = "sdns_cal_" + ns.replace(".", "_")

    private fun readCache(ns: String): Pair<Cand, String>? {
        val v = prefs().getString(cacheKey(ns), null) ?: return null
        // format baru: mode|resolver|type (doh|https://…|TXT); lama: resolver|type → udp
        val parts = v.split('|')
        val (mode, res, type) = when {
            parts.size >= 3 && (parts[0] == "udp" || parts[0] == "doh") ->
                Triple(parts[0], v.substring(v.indexOf('|') + 1, v.lastIndexOf('|')), parts.last())
            parts.size == 2 -> Triple("udp", parts[0], parts[1])
            else -> return null
        }
        if (type !in TYPES || res.isEmpty()) return null
        return Pair(Cand("cache $res", res, mode), type)
    }

    private fun writeCache(ns: String, cand: Cand, type: String) {
        prefs().edit().putString(cacheKey(ns), "${cand.mode}|${cand.addr}|$type").apply()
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
            if (stopped) return false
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
                s.soTimeout = 10000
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
    private fun watch(p: Process, binPath: String, cand: Cand, ns: String, pub: String, type: String) {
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
                val np = launch(binPath, cand.addr, cand.mode, ns, pub, type, PORT) ?: continue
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
        stopped = true
        ready = false
        // Matikan SEMUA proses yang masih jalan (kalibrasi + utama) supaya STOP
        // tidak menunggu loop reconnect/kalibrasi selesai.
        val snapshot = synchronized(inflight) { inflight.toList() }
        for (p in snapshot) {
            try { p.destroy() } catch (_: Exception) {}
            try { p.destroyForcibly() } catch (_: Exception) {}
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
}
