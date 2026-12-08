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
 */
class DnsttEngine(private val ctx: Context, private val entry: ServerEntry) {

    companion object {
        // Port lokal tempat dnstt-client menerima koneksi TCP.
        const val PORT = 7505
        const val FALLBACK_RESOLVER = "8.8.8.8:53"

        // Urutan mencoba = urutan UI 1FTunnel (1F / AAAA / NULL / TXT).
        private val TYPES = listOf("1F", "AAAA", "NULL", "TXT")
        private const val PROBE_MS = 12000L
        private const val RESTART_MAX = 5
    }

    private var process: Process? = null
    private var chosenType: String = ""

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
        LogBus.post("dnstt-client: NS=$ns resolver=$res listen=127.0.0.1:$PORT")

        for (type in TYPES) {
            val p = launch(bin.absolutePath, res, ns, pub, type)
            if (p == null) continue
            if (probe(p, type)) {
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
        LogBus.post("SlowDNS gagal: tidak ada record type yang dibalas server " +
            "(${TYPES.joinToString("/")}). Cek resolver carrier, NS domain dan public key.")
        return false
    }

    private fun launch(binPath: String, res: String, ns: String, pub: String, type: String): Process? {
        return try {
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
            null
        }
    }

    /**
     * Probe per type: tunggu listener lokal hidup, lalu buka TCP lewat tunnel
     * dan tunggu balasan dari arah server. Byte (banner/HTTP) atau EOF = type
     * jalan. Timeout tanpa balasan = type salah / tunnel mati → coba berikut.
     */
    private fun probe(p: Process, type: String): Boolean {
        val deadline = System.currentTimeMillis() + PROBE_MS
        while (System.currentTimeMillis() < deadline) {
            if (!p.isAlive) {
                LogBus.post("dnstt $type: binary keluar (exit ${try { p.exitValue() } catch (_: Throwable) { "?" }})")
                return false
            }
            if (isPortOpen("127.0.0.1", PORT)) break
            Thread.sleep(200)
        }
        if (!p.isAlive) return false
        return try {
            Socket().use { s ->
                s.connect(InetSocketAddress("127.0.0.1", PORT), 3000)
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
     * Pola 1FTunnel "Reconnecting": kalau proses dnstt mati di tengah sesi
     * (DNS carrier sempat mati dsb.), jalankan ulang dengan type terpilih.
     */
    private fun watch(p: Process, binPath: String, res: String, ns: String, pub: String, type: String) {
        Thread {
            var attempt = 0
            var cur = p
            while (ready) {
                try { Thread.sleep(3000) } catch (_: InterruptedException) { return@Thread }
                if (cur.isAlive) continue
                attempt++
                if (attempt > RESTART_MAX) {
                    LogBus.post("SlowDNS berhenti $RESTART_MAX× — berhenti mencoba. Tekan STOP lalu START ulang.")
                    return@Thread
                }
                LogBus.post("SlowDNS engine keluar — reconnect #$attempt (type $type)…")
                val np = launch(binPath, res, ns, pub, type) ?: continue
                cur = np
                if (probeShort(np)) {
                    process = np
                    attempt = 0
                    LogBus.post("SlowDNS reconnect OK (type $type)")
                } else {
                    kill(np)
                    LogBus.post("SlowDNS reconnect belum berhasil — coba lagi…")
                }
            }
        }.start()
    }

    private fun probeShort(p: Process): Boolean {
        val deadline = System.currentTimeMillis() + 8000
        while (System.currentTimeMillis() < deadline) {
            if (!p.isAlive) return false
            if (isPortOpen("127.0.0.1", PORT)) return true
            Thread.sleep(200)
        }
        return p.isAlive && isPortOpen("127.0.0.1", PORT)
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
