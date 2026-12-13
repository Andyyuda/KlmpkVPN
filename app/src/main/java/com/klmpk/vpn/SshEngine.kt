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
 * Jalur khusus gaya HTTP Custom (mode baru; jalur SlowDNS TIDAK disentuh):
 * - viaXray: SSH menyambung lewat SOCKS5 outbound Xray (upstreamSocksPort)
 * - sshWs  : SSH dikapsul di atas WebSocket (WSS bila isSSL)
 */
class SshEngine(
    private val entry: ServerEntry,
    private val socksPort: Int,
    private val upstreamSocksPort: Int = 0
) {

    private class SocksTarget(val cmd: Int, val host: String, val port: Int)

    @Volatile
    var ready = false
        private set

    private val running = AtomicBoolean(false)
    private var session: Session? = null
    private var tcpServer: ServerSocket? = null
    private var udpSocket: DatagramSocket? = null
    private var udpReplyPort = 0

    // Socket handshake SSH (dibuat tunnelFactory, dipakai JSch saat connect).
    // Disimpan supaya STOP/DISCONNECT bisa menutupnya: JSch yang sedang
    // menunggu banner server langsung gagal → fase "menghubungkan" bisa
    // dibatalkan kapan saja, tidak perlu menunggu timeout 20 detik.
    @Volatile
    private var handSocket: Socket? = null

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
        try { handSocket?.close() } catch (_: Exception) {}
        try { tcpServer?.close() } catch (_: Exception) {}
        try { udpSocket?.close() } catch (_: Exception) {}
        try { session?.disconnect() } catch (_: Exception) {}
        session = null
    }

    private fun runLoop() {
        val s = connect()
        // STOP ditekan di tengah handshake — jangan pakai session ini.
        if (!running.get()) {
            try { s.disconnect() } catch (_: Exception) {}
            return
        }
        session = s

        val tcp = ServerSocket()
        tcp.bind(InetSocketAddress("127.0.0.1", socksPort))
        tcp.reuseAddress = true
        tcpServer = tcp

        val udp = DatagramSocket(InetSocketAddress("127.0.0.1", 0))
        udpSocket = udp
        udpReplyPort = udp.localPort

        LogBus.post(
            "SSH terhubung (${entry.user}@${entry.serverIP}:${entry.connectPort}" +
                when {
                    entry.viaXray -> " via Xray/${entry.xProto.uppercase()}"
                    entry.isSSL -> " via TLS/stunnel"
                    else -> ""
                } + ")"
        )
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
        // UserInfo: jawab prompt keyboard-interactive dengan password, dan
        // tampilkan SSH_MSG_USERAUTH_BANNER — teks banner login asli dari VPS
        // (isi /etc/issue.net atau banner sshd) langsung muncul di log.
        s.setUserInfo(kwUserInfo(entry.pass))
        LogBus.post("Menghubungkan SSH ${entry.serverIP}:${entry.connectPort}…")
        s.connect(20000)
        return s
    }

    /** UserInfo untuk keyboard-interactive: jawab semua prompt dengan password. */
    private fun kwUserInfo(pass: String): com.jcraft.jsch.UserInfo =
        object : com.jcraft.jsch.UserInfo, com.jcraft.jsch.UIKeyboardInteractive {
            override fun getPassphrase(): String = pass
            override fun getPassword(): String = pass
            override fun promptPassword(message: String?): Boolean = true
            override fun promptPassphrase(message: String?): Boolean = true
            override fun promptYesNo(message: String?): Boolean = true
            override fun showMessage(message: String?) {
                message?.takeIf { it.isNotBlank() }?.let { full ->
                    // Banner auth dari VPS bisa multi-baris (isi /etc/issue.net)
                    // dan berisi kode warna ANSI — tampilkan PER BARIS tanpa
                    // prefix supaya tampil berwarna persis seperti punya VPS,
                    // tiap baris dapat timestamp sendiri.
                    for (ln in full.split('\n')) {
                        val t = ln.trimEnd('\r').trim()
                        if (t.isNotEmpty()) LogBus.post(t)
                    }
                }
            }
            override fun promptKeyboardInteractive(
                destination: String?, name: String?, instruction: String?,
                prompts: Array<out String>?, echo: BooleanArray?
            ): Array<out String>? = arrayOf(pass)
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

            // Mode SSL: stream SSLSocket — atau rawPin dari payload yang
            // dikirim DI DALAM TLS (urutan HC v67; byte SSH/HTTP yang
            // terlanjur terbaca saat membaca respons payload tidak boleh
            // hilang). rawPin pra-TLS sudah dibuang di wrapTls.
            // Mode SSH WS/WSS: WebSocketSocket menyediakan stream decode
            // frame-nya sendiri.
            override fun getInputStream(socket: Socket): InputStream {
                val base: InputStream =
                    if (socket is WebSocketSocket) socket.getInputStream()
                    else (rawPin ?: socket.getInputStream())
                // Banner SSH server ("SSH-2.0-…") diselipkan transparan —
                // tampil di log untuk semua mode (langsung, SSL, WS/WSS,
                // SlowDNS), seperti app inject pada umumnya.
                return if (bannerShown.compareAndSet(false, true))
                    BannerPeekInputStream(base) { b -> LogBus.post("Banner server: $b") }
                else base
            }

            override fun getOutputStream(socket: Socket): OutputStream = socket.getOutputStream()
        }
    }

    /**
     * Urutan lapisan (ala aplikasi inject):
     * 1. TCP ke proxy/bug (kalau diisi) atau langsung ke server.
     * 2. Payload HTTP (kalau diisi) atau CONNECT (proxy tanpa payload).
     * 3. TLS wrap kalau mode SSL, SNI dipakai kalau diisi.
     * 4. Jalur khusus HC: WebSocket upgrade (SSH WS / WSS).
     */
    private fun buildTunnel(): Socket {
        rawPin = null
        // SlowDNS aktif: SSH jalan di atas tunnel DNS (dnstt-client lokal),
        // payload/proxy/bug tidak dipakai di mode ini. (JALUR LAMA — tidak
        // diubah sedikit pun agar mode SlowDNS yang sudah jalan tetap utuh.)
        if (entry.sdns) {
            val s = Socket()
            s.tcpNoDelay = true
            LogBus.post("SSH via SlowDNS tunnel 127.0.0.1:${DnsttEngine.PORT} (NS ${entry.sdnsNs})")
            s.connect(InetSocketAddress("127.0.0.1", DnsttEngine.PORT), 20000)
            if (DnsttEngine.socksListener) {
                // Binary 1FT: listener lokal SOCKS5 — target SSH server
                // disampaikan lewat handshake CONNECT. Server autoscript
                // tetap routing per domain NS (target diabaikan; kalau
                // server dial target pun IP-nya server sendiri = benar).
                socks5Connect(s, entry.serverIP, entry.connectPort, "SlowDNS engine 1FT")
            }
            val sock = if (entry.isSSL) wrapTls(s) else s
            handSocket = sock
            return sock
        }
        // Jalur khusus HC "SSH via Xray": SSH menyambung lewat SOCKS5 outbound
        // Xray yang dinyalakan TunnelService di 127.0.0.1:upstreamSocksPort.
        // Transport/TLS ditangani streamSettings Xray — payload/proxy/bug dan
        // wrapTls lokal tidak dipakai di jalur ini.
        if (entry.viaXray && upstreamSocksPort > 0) {
            val s = Socket()
            s.tcpNoDelay = true
            LogBus.post(
                "SSH via Xray (${entry.xProto.uppercase()} ${entry.v2Net.uppercase()}) → " +
                    "SOCKS 127.0.0.1:$upstreamSocksPort → ${entry.serverIP}:${entry.connectPort}"
            )
            s.connect(InetSocketAddress("127.0.0.1", upstreamSocksPort), 15000)
            socks5Connect(s, entry.serverIP, entry.connectPort)
            handSocket = s
            return s
        }
        val proxyOn = entry.proxyIP.isNotEmpty() && entry.proxyPort.toIntOrNull() != null
        val payOn = entry.payload.isNotEmpty()
        val tHost = if (proxyOn) entry.proxyIP else entry.serverIP
        val tPort = if (proxyOn) entry.proxyPort.toIntOrNull() ?: entry.connectPort else entry.connectPort
        // Mode SSL + payload (v67): ikuti urutan HC — TLS DULU (SNI), payload
        // DI DALAM TLS, baru SSH. Payload polos sebelum TLS pada port 443 CDN
        // (Cloudflare dll.) mematikan koneksi: front membalas 400 dan
        // menutup, TLS wrap berikutnya gagal "Unable to parse TLS packet
        // header" — persis laporan user. HC tidak pernah melakukan itu:
        // di mode SSL-nya handshake TLS dulu (fingerprint browser), payload
        // dikirim di dalam TLS. Urutan lama (payload → TLS) dipakai sebagai
        // fallback kalau urutan HC gagal sebelum handshake SSH (mis. front
        // ternyata bukan TLS sungguhan).
        if (entry.isSSL && payOn) {
            try {
                LogBus.post(
                    "Urutan HC: TCP $tHost:$tPort → TLS (SNI " +
                        "${entry.sni.ifEmpty { entry.serverIP }}) → payload di dalam TLS…"
                )
                val t = Socket()
                t.tcpNoDelay = true
                t.connect(InetSocketAddress(tHost, tPort), 15000)
                rawPin = null
                val tls = wrapTls(t)
                sendPayload(tls, tHost, tPort)
                val hc = if (entry.sshWs) wsHandshake(tls) else tls
                handSocket = hc
                return hc
            } catch (t: Throwable) {
                LogBus.post(
                    "Urutan HC gagal (${t.message?.take(80)}) — fallback urutan " +
                        "lama: payload dulu, TLS kemudian…"
                )
                rawPin = null
            }
        }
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
        val sock: Socket = if (entry.isSSL) wrapTls(s) else s
        // Jalur khusus HC "SSH WS/WSS": setelah TCP (+payload/proxy) dan TLS
        // (untuk WSS), naikkan layer WebSocket sebelum handshake SSH.
        val fin = if (entry.sshWs) wsHandshake(sock) else sock
        handSocket = fin
        return fin
    }

    /** SOCKS5 CONNECT ke target (upstream Xray / listener SlowDNS 1FT, tanpa auth). */
    private fun socks5Connect(
        s: Socket,
        host: String,
        port: Int,
        label: String = "upstream Xray"
    ) {
        val out = s.getOutputStream()
        val inp = s.getInputStream()
        out.write(byteArrayOf(0x05, 0x01, 0x00))
        out.flush()
        val greet = ByteArray(2)
        readFully(inp, greet)
        if (greet[1].toInt() != 0x00) throw IOException("$label menolak SOCKS method")
        val hostBytes = host.toByteArray(Charsets.US_ASCII)
        out.write(
            byteArrayOf(0x05, 0x01, 0x00, 0x03, hostBytes.size.toByte()) + hostBytes +
                byteArrayOf(((port shr 8) and 0xFF).toByte(), (port and 0xFF).toByte())
        )
        out.flush()
        val head = ByteArray(4)
        readFully(inp, head)
        if (head[1].toInt() != 0x00)
            throw IOException("$label gagal CONNECT (rep ${head[1].toInt()})")
        val rest: Int = when (head[3].toInt()) {
            0x01 -> 4 + 2          // IPv4 + port
            0x04 -> 16 + 2         // IPv6 + port
            else -> {              // domain: 1 byte panjang + domain + port
                val l = inp.read()
                if (l < 0) throw EOFException("$label EOF")
                l + 2
            }
        }
        val skip = ByteArray(rest)
        readFully(inp, skip)
        LogBus.post("SOCKS $label: CONNECT $host:$port OK")
    }

    // ---------- Jalur khusus HC: SSH over WebSocket ----------

    /**
     * Naikkan layer WebSocket di atas socket yang sudah siap (TCP + payload
     * + TLS bila WSS): handshake Upgrade, lalu seluruh stream SSH dikapsul
     * jadi frame binary WS. Path/Host dipakai dari field Path/Host header.
     */
    private fun wsHandshake(sock: Socket): Socket {
        val path = (entry.v2Path.ifEmpty { "/" }).let { if (it.startsWith("/")) it else "/$it" }
        val host = entry.v2Host.ifEmpty { entry.serverIP }
        val key = java.util.Base64.getEncoder().encodeToString(ByteArray(16).also {
            SecureRandom().nextBytes(it)
        })
        // Stream di bawah WS: rawPin bila ada (PushbackInputStream — byte
        // yang terlanjur terbaca saat membaca respons payload tidak boleh
        // hilang; di urutan HC v67 rawPin membungkus stream TLS), kalau
        // tidak ada langsung stream socket.
        val underIn: InputStream = rawPin ?: sock.getInputStream()
        val out = sock.getOutputStream()
        val req = buildString {
            append("GET $path HTTP/1.1\r\n")
            append("Host: $host\r\n")
            append("Upgrade: websocket\r\n")
            append("Connection: Upgrade\r\n")
            append("Sec-WebSocket-Key: $key\r\n")
            append("Sec-WebSocket-Version: 13\r\n")
            append("User-Agent: KLMPK/1.0\r\n\r\n")
        }
        LogBus.post("WebSocket Upgrade $path (Host: $host)…")
        // Gaya HC: front kadang menolak request pertama (403/400 dari probe
        // atau payload bug) lalu MENERIMA upgrade berikutnya di koneksi yang
        // sama — di log HC tampak "403, di bawahnya 101, jalan". Karena itu
        // upgrade dikirim maksimal 2x sebelum menyerah.
        var status = ""
        for (coba in 1..2) {
            out.write(req.toByteArray(Charsets.ISO_8859_1))
            out.flush()
            sock.soTimeout = 10000
            val head = readHttpHead(underIn)
            sock.soTimeout = 0
            status = head.lineSequence().firstOrNull() ?: ""
            LogBus.post("Respons WS: ${status.take(90)}")
            if (Regex("HTTP/1\\.[01] 101").containsMatchIn(status)) break
            if (coba == 1) LogBus.post("Bukan 101 — kirim ulang upgrade sekali lagi (gaya HC: 403 dulu lalu 101)…")
        }
        if (!Regex("HTTP/1\\.[01] 101").containsMatchIn(status)) {
            throw IOException("WebSocket upgrade gagal: ${status.take(60)}")
        }
        LogBus.post("Layer WebSocket siap — handshake SSH dimulai…")
        return WebSocketSocket(sock, underIn, out)
    }

    private fun readHttpHead(inp: InputStream): String {
        val buf = ByteArray(8192)
        var n = 0
        while (n < buf.size) {
            val b = inp.read()
            if (b < 0) break
            buf[n++] = b.toByte()
            if (n >= 4 && buf[n - 4] == 13.toByte() && buf[n - 3] == 10.toByte() &&
                buf[n - 2] == 13.toByte() && buf[n - 1] == 10.toByte()
            ) break
        }
        return String(buf, 0, n, Charsets.ISO_8859_1)
    }

    /**
     * Socket palsu yang memetakan stream SSH ↔ frame WebSocket binary:
     * - keluar: tiap write jadi 1 frame binary client→server (masked).
     * - masuk : frame data dirangkai (termasuk fragmentasi), ping dijawab
     *   pong otomatis, close frame / EOF → EOF di stream input.
     * JSch memakai socket ini transparan lewat SocketFactory.
     */
    private class WebSocketSocket(
        private val real: Socket,
        underIn: InputStream,
        private val underOut: OutputStream
    ) : Socket() {

        private val writeLock = Object()
        private val maskRnd = SecureRandom()
        private val input = WsInputStream(underIn)
        private val output = WsOutputStream()

        override fun getInputStream(): InputStream = input
        override fun getOutputStream(): OutputStream = output
        override fun isConnected(): Boolean = real.isConnected
        override fun isClosed(): Boolean = real.isClosed
        override fun isBound(): Boolean = real.isBound
        override fun close() {
            try {
                synchronized(writeLock) { sendFrame(0x8, ByteArray(0)) }
            } catch (_: Exception) {
            }
            try { real.close() } catch (_: Exception) {}
        }
        override fun setSoTimeout(t: Int) { real.soTimeout = t }
        override fun getSoTimeout(): Int = real.soTimeout
        override fun setTcpNoDelay(on: Boolean) { real.tcpNoDelay = on }
        override fun getTcpNoDelay(): Boolean = real.tcpNoDelay
        override fun isInputShutdown(): Boolean = real.isInputShutdown
        override fun isOutputShutdown(): Boolean = real.isOutputShutdown
        override fun shutdownOutput() { real.shutdownOutput() }
        override fun shutdownInput() { real.shutdownInput() }

        private fun sendFrame(opcode: Int, payload: ByteArray) {
            val mask = ByteArray(4).also { maskRnd.nextBytes(it) }
            val head = java.io.ByteArrayOutputStream()
            head.write(0x80 or opcode) // FIN=1
            when {
                payload.size < 126 -> head.write(0x80 or payload.size)
                payload.size < 65536 -> {
                    head.write(0x80 or 126)
                    head.write((payload.size shr 8) and 0xFF)
                    head.write(payload.size and 0xFF)
                }
                else -> {
                    head.write(0x80 or 127)
                    val l = payload.size.toLong()
                    for (sh in 56 downTo 0 step 8)
                        head.write(((l shr sh) and 0xFF).toInt())
                }
            }
            head.write(mask)
            underOut.write(head.toByteArray())
            val masked = ByteArray(payload.size)
            for (i in masked.indices)
                masked[i] = (payload[i].toInt() xor mask[i % 4].toInt()).toByte()
            underOut.write(masked)
            underOut.flush()
        }

        private inner class WsInputStream(private val under: InputStream) : InputStream() {
            private var frame = ByteArray(0)
            private var pos = 0
            private var eof = false
            private val fragBuf = java.io.ByteArrayOutputStream()

            private fun readByte(): Int {
                val b = under.read()
                if (b < 0) eof = true
                return b
            }

            private fun readFullyS(b: ByteArray): Boolean {
                var off = 0
                while (off < b.size) {
                    val n = under.read(b, off, b.size - off)
                    if (n < 0) { eof = true; return false }
                    off += n
                }
                return true
            }

            /** Baca frame berikutnya; return true bila ada data siap dibaca. */
            private fun refill(): Boolean {
                while (true) {
                    val b0 = readByte(); if (b0 < 0) return false
                    val b1 = readByte(); if (b1 < 0) return false
                    val fin = (b0 and 0x80) != 0
                    val op = b0 and 0x0F
                    val isMasked = (b1 and 0x80) != 0
                    var len = b1 and 0x7F
                    if (len == 126) {
                        val hi = readByte(); val lo = readByte()
                        if (lo < 0) return false
                        len = ((hi and 0xFF) shl 8) or (lo and 0xFF)
                    } else if (len == 127) {
                        var ext = 0L
                        for (i in 0 until 8) {
                            val b = readByte(); if (b < 0) return false
                            ext = (ext shl 8) or (b and 0xFF).toLong()
                        }
                        if (ext > Int.MAX_VALUE) return false
                        len = ext.toInt()
                    }
                    val mask = ByteArray(4)
                    if (isMasked && !readFullyS(mask)) return false
                    val payload = ByteArray(len)
                    if (len > 0 && !readFullyS(payload)) return false
                    if (isMasked)
                        for (i in payload.indices)
                            payload[i] = (payload[i].toInt() xor mask[i % 4].toInt()).toByte()
                    when (op) {
                        0x9 -> try {
                            synchronized(writeLock) { sendFrame(0xA, payload) } // pong
                        } catch (_: Exception) {}
                        0x8 -> return false // close
                        0x0, 0x1, 0x2 -> {  // continuation / text / binary
                            fragBuf.write(payload)
                            if (fin) {
                                frame = fragBuf.toByteArray()
                                fragBuf.reset()
                                pos = 0
                                return true
                            }
                        }
                        // pong (0xA) dan lainnya: buang
                    }
                }
            }

            private fun ensure() {
                if (pos < frame.size || eof) return
                if (!refill()) frame = ByteArray(0)
            }

            override fun read(): Int {
                ensure()
                if (pos >= frame.size) return -1
                return frame[pos++].toInt() and 0xFF
            }

            override fun read(b: ByteArray, off: Int, len: Int): Int {
                if (len == 0) return 0
                ensure()
                if (pos >= frame.size) return -1
                val n = minOf(len, frame.size - pos)
                System.arraycopy(frame, pos, b, off, n)
                pos += n
                return n
            }

            override fun available(): Int = frame.size - pos
        }

        private inner class WsOutputStream : OutputStream() {
            override fun write(b: Int) = write(byteArrayOf(b.toByte()))
            override fun write(b: ByteArray, off: Int, len: Int) {
                val data = if (off == 0 && len == b.size) b else b.copyOfRange(off, off + len)
                synchronized(writeLock) { sendFrame(0x2, data) }
            }
            override fun flush() {
                try { underOut.flush() } catch (_: Exception) {}
            }
        }
    }

    private fun sendPayload(s: Socket, connHost: String, connPort: Int) {
        // Placeholder gaya 1FTunnel + HTTP Custom: [ua]/[method]/[version]
        // (HC), [host]/[port]/[user]/[pass]/[proxy]/[proxy_port] (1FT) —
        // payload dari HC/1FTunnel bisa ditempel langsung tanpa diedit.
        var pl = entry.payload
            .replace("[crlf]", "\r\n").replace("[CRLF]", "\r\n")
            .replace("[lf]", "\n").replace("[LF]", "\n")
            .replace("[cr]", "\r")
            .replace("[method]", "GET").replace("[METHOD]", "GET")
            .replace("[version]", "HTTP/1.1").replace("[VERSION]", "HTTP/1.1")
            .replace("[ua]", HC_USER_AGENT).replace("[UA]", HC_USER_AGENT)
            .replace("[hostname]", connHost)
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

    companion object {
        // User-Agent bawaan untuk placeholder [ua] gaya HTTP Custom.
        private const val HC_USER_AGENT =
            "Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 (KHTML, like Gecko) " +
                "Chrome/124.0.0.0 Mobile Safari/537.36"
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
                    LogBus.post("Bukan 2xx — lanjut handshake SSH tetap (di dalam TLS; 4xx dari front/CDN tidak menggagalkan koneksi ala HC)")
                } else {
                    LogBus.post("Bukan 2xx — lanjut handshake SSH tetap…")
                }
            }
        } else {
            if (n > 0) pin.unread(buf, 0, n)
            if (!allowPassthrough) {
                LogBus.post("Front tidak membalas HTTP head — lanjut handshake SSH langsung…")
            }
        }
        rawPin = pin
    }

    // Banner SSH server ditangkap sekali per sesi dan ditampilkan di log —
    // transparan bagi JSch, semua mode.
    private val bannerShown = java.util.concurrent.atomic.AtomicBoolean(false)

    /**
     * InputStream transparan yang menangkap baris pertama yang diawali
     * "SSH-" (banner versi server, mis. "SSH-2.0-OpenSSH_8.9p1") lalu
     * menampilkannya di log. Semua byte tetap diteruskan utuh — JSch tidak
     * merasakan wrapper ini. Berhenti mencari setelah banner ditemukan atau
     * >512 byte tanpa baris "SSH-" (mis. ada sisa byte HTTP di depan).
     */
    private class BannerPeekInputStream(
        src: InputStream,
        private val onBanner: (String) -> Unit
    ) : java.io.FilterInputStream(src) {

        private val cap = java.io.ByteArrayOutputStream(256)
        private var peeking = true

        override fun read(): Int {
            val b = super.read()
            if (peeking && b >= 0) feed(b.toByte())
            return b
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            val n = super.read(b, off, len)
            if (peeking && n > 0) for (i in 0 until n) feed(b[off + i])
            return n
        }

        private fun feed(byte: Byte) {
            cap.write(byte.toInt())
            val buf = cap.toByteArray()
            if (buf.isNotEmpty() && buf[buf.size - 1] == 10.toByte()) {
                val line = String(buf, Charsets.ISO_8859_1).trim()
                cap.reset()
                if (line.startsWith("SSH-")) {
                    peeking = false
                    onBanner(line.take(80))
                }
                return
            }
            if (cap.size() > 512) peeking = false
        }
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
        // rawPin dari urutan payload-polos adalah stream PRA-TLS — setelah
        // handshake berhasil, stream TLS yang baru dipakai, jadi buang agar
        // byte basi tidak bocor ke sesi (urutan HC mengisi rawPin lagi
        // SETELAH wrap ini, dari stream TLS itu sendiri).
        rawPin = null
        tls.startHandshake()
        return tls
    }
}
