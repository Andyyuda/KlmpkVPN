package com.klmpk.vpn

import com.jcraft.jsch.ChannelDirectTCPIP
import com.jcraft.jsch.JSch
import com.jcraft.jsch.Session
import com.jcraft.jsch.SocketFactory
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.io.PipedInputStream
import java.io.PipedOutputStream
import java.io.PushbackInputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * Engine mode SSH:
 * - koneksi SSH (OpenSSH :22 atau stunnel :443 bila isSSL)
 * - server SOCKS5 lokal untuk hev-socks5-tunnel (TCP CONNECT)
 * - relai UDP: DNS (UDP :53) diforward sebagai DNS-over-TCP lewat SSH
 */
class SshEngine(private val entry: ServerEntry, private val socksPort: Int) {

    private class SocksTarget(val cmd: Int, val host: String, val port: Int)

    @Volatile
    var ready = false
        private set

    private val running = AtomicBoolean(false)
    private var session: Session? = null
    private var tcpServer: ServerSocket? = null
    private var udpSocket: DatagramSocket? = null
    private var udpReplyPort = 0

    // Cache jawaban DNS (query → jawaban, TTL 120s) — query berulang
    // dijawab lokal tanpa membuka channel SSH baru.
    private val dnsCache =
        java.util.concurrent.ConcurrentHashMap<List<Byte>, Pair<Long, ByteArray>>()
    private val dnsCacheTtlMs = 120_000L

    fun start() {
        running.set(true)
        Thread({
            try {
                runLoop()
            } catch (t: Throwable) {
                if (running.get()) {
                    LogBus.post("SSH engine error: ${t.message ?: t.javaClass.simpleName}")
                    TunnelService.notifyEngineDead()
                }
            }
        }, "ssh-engine").start()
    }

    fun awaitReady(timeoutMs: Long): Boolean {
        val t0 = System.currentTimeMillis()
        while (!ready && System.currentTimeMillis() - t0 < timeoutMs && running.get()) {
            Thread.sleep(200)
        }
        return ready
    }

    fun stop() {
        running.set(false)
        ready = false
        try { tcpServer?.close() } catch (_: Exception) {}
        try { udpSocket?.close() } catch (_: Exception) {}
        try { session?.disconnect() } catch (_: Exception) {}
        session = null
    }

    private fun runLoop() {
        val s = connect()
        session = s

        val tcp = ServerSocket()
        tcp.bind(InetSocketAddress("127.0.0.1", socksPort))
        tcp.reuseAddress = true
        tcpServer = tcp

        val udp = DatagramSocket(InetSocketAddress("127.0.0.1", 0))
        udpSocket = udp
        udpReplyPort = udp.localPort

        LogBus.post("SSH terhubung (${entry.user}@${entry.serverIP}:${entry.connectPort}${if (entry.isSSL) " via TLS/stunnel" else ""})")
        LogBus.post("SOCKS5 lokal: TCP :$socksPort • UDP relay :$udpReplyPort")
        ready = true

        Thread({ udpRelayLoop(s, udp) }, "ssh-udp-relay").start()

        while (running.get()) {
            val client = try {
                tcp.accept()
            } catch (t: Throwable) {
                break
            }
            Thread({
                try {
                    handleClient(client, s)
                } catch (t: Throwable) {
                    LogBus.post("SOCKS conn: ${t.message ?: t.javaClass.simpleName}")
                    try { client.close() } catch (_: Exception) {}
                }
            }, "socks-conn").start()
        }
        LogBus.post("SSH engine berhenti menerima koneksi.")
        // SOCKS mati saat TUN masih naik = bengong diam-diam. Jangan biarkan:
        // minta service sambung ulang (kecuali user memang meminta stop).
        if (running.get()) TunnelService.notifyEngineDead()
    }

    private fun connect(): Session {
        val jsch = JSch()
        val s = jsch.getSession(entry.user, entry.serverIP, entry.connectPort)
        s.setPassword(entry.pass)
        s.setConfig("StrictHostKeyChecking", "no")
        s.setConfig("PreferredAuthentications", "password,keyboard-interactive")
        s.setServerAliveInterval(15000)
        s.setServerAliveCountMax(6)
        s.setTimeout(0)
        s.setSocketFactory(tunnelFactory())
        LogBus.post("Menghubungkan SSH ${entry.serverIP}:${entry.connectPort}…")
        s.connect(20000)
        return s
    }

    // ---------- SOCKS5 ----------

    private fun handleClient(sock: Socket, session: Session) {
        sock.tcpNoDelay = true
        val input = sock.getInputStream()
        val output = sock.getOutputStream()
        val target = socksHandshake(sock, input, output)
        when (target.cmd) {
            1 -> handleConnect(sock, input, output, session, target)
            3 -> handleUdpAssociate(sock, input, output)
            else -> {
                reply(output, ok = false)
                sock.close()
            }
        }
    }

    private fun socksHandshake(sock: Socket, input: InputStream, output: OutputStream): SocksTarget {
        val ver = input.read()
        if (ver != 5) throw IOException("bukan SOCKS5")
        val n = input.read()
        if (n > 0) {
            val m = ByteArray(n)
            readFully(input, m)
        }
        output.write(byteArrayOf(5, 0))
        output.flush()

        val b = ByteArray(4)
        readFully(input, b)
        val cmd = b[1].toInt() and 0xFF
        val atyp = b[3].toInt() and 0xFF
        var host = ""
        when (atyp) {
            1 -> {
                val a = ByteArray(4)
                readFully(input, a)
                host = InetAddress.getByAddress(a).hostAddress ?: ""
            }
            3 -> {
                val l = input.read()
                if (l <= 0) throw IOException("hostname kosong")
                val a = ByteArray(l)
                readFully(input, a)
                host = String(a)
            }
            4 -> {
                val a = ByteArray(16)
                readFully(input, a)
                host = InetAddress.getByAddress(a).hostAddress ?: ""
            }
            else -> throw IOException("atyp tidak didukung: $atyp")
        }
        val p = ByteArray(2)
        readFully(input, p)
        val port = ((p[0].toInt() and 0xFF) shl 8) or (p[1].toInt() and 0xFF)
        return SocksTarget(cmd, host, port)
    }

    private fun reply(output: OutputStream, ok: Boolean, port: Int = 0) {
        val rep: Byte = if (ok) 0 else 5
        output.write(
            byteArrayOf(5, rep, 0, 1, 0, 0, 0, 0,
                ((port shr 8) and 0xFF).toByte(), (port and 0xFF).toByte())
        )
        output.flush()
    }

    private fun handleConnect(
        sock: Socket,
        input: InputStream,
        output: OutputStream,
        session: Session,
        target: SocksTarget
    ) {
        val ch = session.openChannel("direct-tcpip") as ChannelDirectTCPIP
        ch.setHost(target.host)
        ch.setPort(target.port)
        ch.setOrgIPAddress("127.0.0.1")
        ch.setOrgPort(sock.port)

        val clientToRemote = PipedOutputStream()
        val remoteIn = PipedInputStream(clientToRemote, 131072)
        val remoteOut = PipedOutputStream()
        val remoteToClient = PipedInputStream(remoteOut, 131072)
        ch.setInputStream(remoteIn)
        ch.setOutputStream(remoteOut)

        try {
            // Timeout buka channel ala 1FTunnel (2s di sana) — lama 15s
            // membuat browsing pertama terasa "lelet". 4s masih aman untuk
            // SSH di jaringan seluler; SlowDNS diberi lebih longgar.
            ch.connect(if (entry.sdns) 12000 else 4000)
        } catch (t: Throwable) {
            LogBus.post("Gagal buka channel ke ${target.host}:${target.port} — ${t.message}")
            reply(output, ok = false)
            sock.close()
            return
        }
        reply(output, ok = true)

        val up = Thread({
            try {
                input.copyTo(clientToRemote, 16384)
            } catch (_: Exception) {
            }
            try { clientToRemote.close() } catch (_: Exception) {}
        }, "socks-up")
        val down = Thread({
            try {
                remoteToClient.copyTo(output, 16384)
            } catch (_: Exception) {
            }
            try { sock.shutdownOutput() } catch (_: Exception) {}
        }, "socks-down")
        up.start()
        down.start()
        up.join()
        down.join()
        try { ch.disconnect() } catch (_: Exception) {}
        try { sock.close() } catch (_: Exception) {}
    }

    private fun handleUdpAssociate(sock: Socket, input: InputStream, output: OutputStream) {
        reply(output, ok = true, port = udpReplyPort)
        sock.soTimeout = 1000
        try {
            while (running.get()) {
                try {
                    if (input.read() < 0) break
                } catch (e: SocketTimeoutException) {
                    continue
                } catch (e: IOException) {
                    break
                }
            }
        } finally {
            try { sock.close() } catch (_: Exception) {}
        }
    }

    // ---------- UDP (DNS-over-TCP via SSH) ----------

    private fun udpRelayLoop(session: Session, udp: DatagramSocket) {
        val buf = ByteArray(65535)
        udp.soTimeout = 1000
        while (running.get()) {
            val pkt = DatagramPacket(buf, buf.size)
            try {
                udp.receive(pkt)
            } catch (e: SocketTimeoutException) {
                continue
            } catch (t: Throwable) {
                break
            }
            val data = pkt.data.copyOfRange(0, pkt.length)
            if (data.size < 10) continue
            val frag = data[2].toInt() and 0xFF
            val atyp = data[3].toInt() and 0xFF
            var off = 4
            var host = ""
            when (atyp) {
                1 -> {
                    host = InetAddress.getByAddress(data.copyOfRange(4, 8)).hostAddress ?: ""
                    off = 8
                }
                3 -> {
                    val l = data[4].toInt() and 0xFF
                    host = String(data, 5, l)
                    off = 5 + l
                }
                4 -> {
                    host = InetAddress.getByAddress(data.copyOfRange(4, 20)).hostAddress ?: ""
                    off = 20
                }
                else -> continue
            }
            if (off + 2 > data.size) continue
            val dport = ((data[off].toInt() and 0xFF) shl 8) or (data[off + 1].toInt() and 0xFF)
            off += 2
            if (frag != 0 || dport != 53) continue // selain DNS dibuang → paksa fallback TCP
            val payload = data.copyOfRange(off, data.size)
            val now = android.os.SystemClock.elapsedRealtime()
            val hit = dnsCache[payload.toList()]
            val resp = when {
                hit != null && now - hit.first < dnsCacheTtlMs -> hit.second
                else -> {
                    val r = try {
                        if (entry.sdns) dnsDirect(payload) else dnsOverTcp(session, host, payload)
                    } catch (t: Throwable) {
                        LogBus.post("DNS relay: ${t.message ?: t.javaClass.simpleName}")
                        ByteArray(0)
                    }
                    if (r.isNotEmpty()) {
                        dnsCache[payload.toList()] = Pair(now, r)
                        if (dnsCache.size > 256) dnsCache.clear()
                    }
                    r
                }
            }
            if (resp.isNotEmpty()) {
                val hdr = data.copyOfRange(0, off)
                val out = hdr + resp
                try {
                    udp.send(DatagramPacket(out, out.size, pkt.address, pkt.port))
                } catch (_: Exception) {}
            }
        }
    }

    /**
     * SlowDNS: DNS dijawab langsung via UDP jaringan asli (proses app
     * di-exclude dari VPN, jalur UDP 53 tetap terbuka karena tunnel dnstt
     * sendiri memakainya). Kalau DNS lewat tunnel (bandwidth ~KB/s), query
     * tidak pernah terjawab dan semua koneksi bengong.
     */
    private fun dnsDirect(query: ByteArray): ByteArray {
        val r = entry.sdnsRes.trim()
        val resHost = if (r.isEmpty()) "8.8.8.8" else r.substringBefore(':').ifEmpty { r }
        DatagramSocket().use { sock ->
            sock.soTimeout = 5000
            sock.send(DatagramPacket(query, query.size, InetAddress.getByName(resHost), 53))
            val buf = ByteArray(65535)
            val rp = DatagramPacket(buf, buf.size)
            sock.receive(rp)
            return rp.data.copyOfRange(0, rp.length)
        }
    }

    private fun dnsOverTcp(session: Session, host: String, query: ByteArray): ByteArray {
        val ch = session.openChannel("direct-tcpip") as ChannelDirectTCPIP
        ch.setHost(host)
        ch.setPort(53)
        ch.setOrgIPAddress("127.0.0.1")
        ch.setOrgPort(0)
        val po = PipedOutputStream()
        val pi = PipedInputStream(po, 65536)
        val ro = PipedOutputStream()
        val ri = PipedInputStream(ro, 65536)
        ch.setInputStream(pi)
        ch.setOutputStream(ro)
        ch.connect(5000)
        val len = query.size
        po.write(byteArrayOf(((len shr 8) and 0xFF).toByte(), (len and 0xFF).toByte()))
        po.write(query)
        po.flush()
        val hdr = ByteArray(2)
        readFully(ri, hdr)
        val rlen = ((hdr[0].toInt() and 0xFF) shl 8) or (hdr[1].toInt() and 0xFF)
        val resp = ByteArray(rlen)
        readFully(ri, resp)
        try { po.close() } catch (_: Exception) {}
        try { ch.disconnect() } catch (_: Exception) {}
        return resp
    }

    private fun readFully(input: InputStream, buf: ByteArray) {
        var off = 0
        while (off < buf.size) {
            val n = input.read(buf, off, buf.size - off)
            if (n < 0) throw EOFException("stream EOF")
            off += n
        }
    }

    // ---------- Socket tunnel: proxy HTTP + payload injek + TLS (mode SSL) ----------

    private var rawPin: PushbackInputStream? = null

    private fun tunnelFactory(): SocketFactory {
        return object : SocketFactory {
            override fun createSocket(host: String, port: Int): Socket = buildTunnel()

            // Untuk mode SSL, stream SSH dibaca langsung dari SSLSocket (negosiasi
            // payload/proxy sudah selesai sebelum TLS). Mode SSH biasa memakai
            // PushbackInputStream agar byte bug passthrough tidak hilang.
            override fun getInputStream(socket: Socket): InputStream =
                if (entry.isSSL) socket.getInputStream() else (rawPin ?: socket.getInputStream())

            override fun getOutputStream(socket: Socket): OutputStream = socket.getOutputStream()
        }
    }

    /**
     * Urutan lapisan (ala aplikasi inject):
     * 1. TCP ke proxy/bug (kalau diisi) atau langsung ke server.
     * 2. Payload HTTP (kalau diisi) atau CONNECT (proxy tanpa payload).
     * 3. TLS wrap kalau mode SSL, SNI dipakai kalau diisi.
     */
    private fun buildTunnel(): Socket {
        rawPin = null
        // SlowDNS aktif: SSH jalan di atas tunnel DNS (dnstt-client lokal),
        // payload/proxy/bug tidak dipakai di mode ini.
        if (entry.sdns) {
            val s = Socket()
            s.tcpNoDelay = true
            LogBus.post("SSH via SlowDNS tunnel 127.0.0.1:${DnsttEngine.PORT} (NS ${entry.sdnsNs})")
            s.connect(InetSocketAddress("127.0.0.1", DnsttEngine.PORT), 20000)
            return if (entry.isSSL) wrapTls(s) else s
        }
        val proxyOn = entry.proxyIP.isNotEmpty() && entry.proxyPort.toIntOrNull() != null
        val payOn = entry.payload.isNotEmpty()
        val tHost = if (proxyOn) entry.proxyIP else entry.serverIP
        val tPort = if (proxyOn) entry.proxyPort.toIntOrNull() ?: entry.connectPort else entry.connectPort
        val s = Socket()
        s.tcpNoDelay = true
        LogBus.post(
            when {
                proxyOn && payOn -> "Koneksi via proxy $tHost:$tPort + payload kustom"
                proxyOn -> "Koneksi via proxy $tHost:$tPort (CONNECT ${entry.serverIP}:${entry.connectPort})"
                payOn -> "Koneksi langsung $tHost:$tPort + payload kustom"
                else -> "Koneksi langsung $tHost:$tPort"
            }
        )
        s.connect(InetSocketAddress(tHost, tPort), 15000)
        if (payOn) {
            sendPayload(s, tHost, tPort)
        } else if (proxyOn) {
            sendProxyConnect(s)
        }
        return if (entry.isSSL) wrapTls(s) else s
    }

    private fun sendPayload(s: Socket, connHost: String, connPort: Int) {
        var pl = entry.payload
            .replace("[crlf]", "\r\n").replace("[CRLF]", "\r\n")
            .replace("[lf]", "\n").replace("[LF]", "\n")
            .replace("[cr]", "\r")
            .replace("[host]", entry.serverIP).replace("[HOST]", entry.serverIP)
            .replace("[port]", entry.connectPort.toString())
            .replace("[user]", entry.user).replace("[USER]", entry.user)
            .replace("[pass]", entry.pass)
            .replace("[proxy]", connHost).replace("[proxy_port]", connPort.toString())
        if (!pl.endsWith("\n")) pl += "\r\n\r\n"
        else if (!pl.endsWith("\r\n\r\n")) pl += "\r\n"
        LogBus.post("Mengirim payload (${pl.length} byte)…")
        s.getOutputStream().apply {
            write(pl.toByteArray(Charsets.ISO_8859_1))
            flush()
        }
        readResponseHead(s, allowPassthrough = !entry.isSSL)
    }

    private fun sendProxyConnect(s: Socket) {
        val target = "${entry.serverIP}:${entry.connectPort}"
        val req = "CONNECT $target HTTP/1.1\r\nHost: $target\r\n\r\n"
        LogBus.post("CONNECT ke $target…")
        s.getOutputStream().apply {
            write(req.toByteArray(Charsets.ISO_8859_1))
            flush()
        }
        readResponseHead(s, allowPassthrough = false)
    }

    /**
     * Baca HTTP head dari bug/proxy. Byte yang terlanjur terbaca saat bug
     * passthrough (tanpa HTTP head) dikembalikan lewat PushbackInputStream
     * supaya banner SSH tidak hilang.
     */
    private fun readResponseHead(s: Socket, allowPassthrough: Boolean) {
        val pin = PushbackInputStream(s.getInputStream(), 65536)
        s.soTimeout = 7000
        val buf = ByteArray(8192)
        var n = 0
        var fullHead = false
        try {
            while (n < buf.size) {
                val b = pin.read()
                if (b < 0) break
                buf[n++] = b.toByte()
                if (n >= 4 && buf[n - 4] == 13.toByte() && buf[n - 3] == 10.toByte() &&
                    buf[n - 2] == 13.toByte() && buf[n - 1] == 10.toByte()
                ) {
                    fullHead = true
                    break
                }
            }
        } catch (_: Throwable) {
        }
        s.soTimeout = 0
        val head = String(buf, 0, n, Charsets.ISO_8859_1)
        if (fullHead) {
            val status = head.lineSequence().firstOrNull() ?: ""
            LogBus.post("Respons bug/proxy: ${status.take(90)}")
            if (!Regex("HTTP/1\\.[01] 2\\d\\d").containsMatchIn(status)) {
                // Jangan langsung batal: banyak bug/CDN membalas 4xx tapi
                // tetap meneruskan byte berikutnya. Lanjut handshake — kalau
                // bug benar-benar menutup koneksi, TLS/SSH gagal beberapa
                // detik kemudian dengan pesan yang jelas.
                if (entry.isSSL) {
                    LogBus.post("Bukan 2xx — lanjut TLS tetap (400 = bug/CDN biasanya tidak meneruskan; untuk SSH SSL pakai mode SSH SSL/SNI + field SNI bug)")
                } else {
                    LogBus.post("Bukan 2xx — lanjut handshake SSH tetap…")
                }
            }
        } else {
            if (n > 0) pin.unread(buf, 0, n)
            if (!allowPassthrough) {
                LogBus.post("Bug tidak membalas HTTP head — lanjut handshake TLS langsung…")
            }
        }
        rawPin = pin
    }

    private fun wrapTls(raw: Socket): Socket {
        val tm = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String?) {}
            override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String?) {}
            override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
        }
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(null, arrayOf<TrustManager>(tm), SecureRandom())
        val tls = ctx.socketFactory.createSocket(raw, entry.serverIP, entry.connectPort, true) as SSLSocket
        val sniHost = entry.sni.ifEmpty { entry.serverIP }
        try {
            val p = tls.sslParameters
            val names = java.util.ArrayList<javax.net.ssl.SNIServerName>()
            names.add(javax.net.ssl.SNIHostName(sniHost))
            p.serverNames = names
            tls.sslParameters = p
        } catch (_: Throwable) {
        }
        LogBus.post("TLS wrap ke ${entry.serverIP}:${entry.connectPort} (SNI: $sniHost)…")
        tls.startHandshake()
        return tls
    }
}
