package com.klmpk.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean

class TunnelService : VpnService() {

    companion object {
        const val EXTRA_ENTRY = "entry_index"
        const val ACTION_STOP = "com.klmpk.vpn.action.STOP"
        const val SOCKS_PORT = 1081
        // Port SOCKS Xray upstream khusus jalur HC "SSH via Xray" — dipisah
        // dari SOCKS_PORT (tun2socks) supaya kedua jalur tidak bertabrakan.
        const val XRAY_SSH_PORT = 1082
        private const val PREFS = "klmpk_state"
        private const val PREF_LAST_ENTRY = "last_entry"

        @Volatile
        var isRunning = false
            private set

        // Auto ping (ala 1FTunnel): ping server tiap 5 detik selama tunnel
        // aktif. Bisa dimatikan dari ceklist di layar utama.
        @Volatile
        var autoPing = true
        const val PING_INTERVAL_MS = 5000L

        // Untuk timer durasi + statistik traffic realtime di UI.
        @Volatile
        var startedAt = 0L
        @Volatile
        var baseRx = -1L
        @Volatile
        var baseTx = -1L
        @Volatile
        var uid = -1

        // Hasil ping terakhir + rata-rata (dibaca UI tiap detik).
        @Volatile
        var lastPingMs = -1L
        @Volatile
        var pingAvgMs = -1L
        private var pingSum = 0L
        private var pingCount = 0L

        // Fast-connect: true setelah engine SSH/Xray benar-benar siap —
        // dipakai UI agar status berubah dari "menyambungkan engine…"
        // ke "AKTIF".
        @Volatile
        var engineReady = false

        fun resetSessionStats() {
            startedAt = 0L
            baseRx = -1L
            baseTx = -1L
            uid = -1
            lastPingMs = -1L
            pingAvgMs = -1L
            pingSum = 0L
            pingCount = 0L
            engineReady = false
        }

        private val stopRequested = AtomicBoolean(false)
        private var serviceRef: TunnelService? = null
        // Entry terakhir yang diminta + penghitung sambung-ulang otomatis.
        private var lastEntryIdx = -1
        private var reconnectCount = 0

        fun requestStop() {
            val ref = serviceRef ?: return
            if (stopRequested.compareAndSet(false, true)) {
                // Selalu catat PENYEBAB stop — tanpa ini "DISCONNECTED" tanpa
                // alasan membuat user bingung (kasus 14:03:26).
                LogBus.post("DISCONNECT — diminta dari tombol app.")
                ref.stopTunnel()
            }
        }

        /**
         * Engine (SSH/xray) mati saat tunnel seharusnya hidup → sambung ulang
         * OTOMATIS (ala NS Tunnel Pro: "keluar, aplikasi akan sambung ulang").
         * Maks 3 percobaan beruntun; sukses (AKTIF) mengembalikan hitungan 0.
         */
        fun notifyEngineDead() {
            val ref = serviceRef
            if (ref == null || !isRunning || stopRequested.getAndSet(true)) return
            val idx = lastEntryIdx
            if (idx < 0) {
                ref.stopTunnel()
                return
            }
            reconnectCount++
            if (reconnectCount > 3) {
                LogBus.post("Sambung ulang 3x gagal beruntun — tunnel dihentikan.")
                ref.stopTunnel()
                return
            }
            LogBus.post("Sesi engine terputus — sambung ulang otomatis (percobaan $reconnectCount/3)…")
            val ctx = ref.applicationContext
            Thread {
                try { ref.stopTunnel() } catch (_: Throwable) {}
                try { Thread.sleep(3000) } catch (_: InterruptedException) { return@Thread }
                // User berubah pikiran dan menekan STOP selama jeda 3 detik —
                // jangan sambung ulang (biar STOP benar-benar berlaku kapan saja).
                if (stopRequested.get()) return@Thread
                LogBus.post("Menyambungkan ulang SlowDNS/engine…")
                try {
                    val it = Intent(ctx, TunnelService::class.java).putExtra(EXTRA_ENTRY, idx)
                    if (Build.VERSION.SDK_INT >= 26) ctx.startForegroundService(it)
                    else ctx.startService(it)
                } catch (t: Throwable) {
                    LogBus.post("Sambung ulang gagal: ${t.message}")
                }
            }.start()
        }
    }

    private var sshEngine: SshEngine? = null
    private var xrayEngine: XrayEngine? = null
    private var dnsttEngine: DnsttEngine? = null
    private var wakeLock: PowerManager.WakeLock? = null
    // fd TUN hasil establish().detachFd() — selama fd ini terbuka antarmuka
    // VPN tetap hidup di status bar. Tun2socks (hev) TIDAK menutupnya saat
    // TProxyStopService, jadi kita tutup sendiri di sini (fix: STOP tidak
    // benar-benar memutus).
    private val tunFd = java.util.concurrent.atomic.AtomicInteger(-1)

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            LogBus.post("STOP — diminta dari notifikasi.")
            if (stopRequested.compareAndSet(false, true)) stopTunnel()
            return START_NOT_STICKY
        }
        serviceRef = this
        startFg("Menghubungkan…")
        // Config user dimuat dari file internal — tetap terbaca walau proses ini
        // baru direstart Android tanpa dibuka dari UI.
        val configs = ConfigStore.load(this)
        // Pola persist ala 1FTunnel: restart STICKY tanpa intent (proses pernah dibunuh
        // sistem/OEM) = pulihkan config terakhir dan sambungkan ulang otomatis.
        val idx = intent?.getIntExtra(EXTRA_ENTRY, -1)
            ?: getSharedPreferences(PREFS, MODE_PRIVATE).getInt(PREF_LAST_ENTRY, -1)
        val entry = configs.getOrNull(idx)?.let { ConfigStore.toServerEntry(it) }
        if (entry == null || !entry.usable) {
            if (configs.isEmpty()) LogBus.post("Belum ada config — buat config dulu di app.")
            else LogBus.post("Config tidak valid — dibatalkan.")
            stopTunnel()
            return START_NOT_STICKY
        }
        if (intent != null) {
            getSharedPreferences(PREFS, MODE_PRIVATE).edit()
                .putInt(PREF_LAST_ENTRY, idx).apply()
        }
        lastEntryIdx = idx
        if (isRunning) {
            LogBus.post("Tunnel sudah berjalan. Tekan STOP dulu.")
            return START_STICKY
        }
        Thread { runTunnel(entry) }.start()
        return START_STICKY
    }

    private fun startFg(text: String) {
        if (Build.VERSION.SDK_INT >= 29) {
            startForeground(1, buildNotification(text), ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(1, buildNotification(text))
        }
    }

    private fun buildNotification(text: String): Notification {
        val nm = getSystemService(NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= 26) {
            nm.createNotificationChannel(
                NotificationChannel("klmpk", "KLMPK VPN", NotificationManager.IMPORTANCE_LOW)
            )
        }
        val pi = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE
        )
        val stopPi = PendingIntent.getService(
            this, 1,
            Intent(this, TunnelService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE
        )
        val builder = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(this, "klmpk")
        else Notification.Builder(this)
        builder
            .setContentTitle("KLMPK VPN")
            .setContentText(text)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentIntent(pi)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
        builder.addAction(android.R.drawable.ic_menu_close_clear_cancel, "STOP", stopPi)
        return builder.build()
    }

    private fun updateNotif(text: String) {
        try {
            getSystemService(NOTIFICATION_SERVICE).let { it as NotificationManager }
                .notify(1, buildNotification(text))
        } catch (_: Throwable) {
        }
    }

    private fun acquireWakeLock() {
        if (wakeLock != null) return
        try {
            val pm = getSystemService(POWER_SERVICE) as PowerManager
            wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "klmpkvpn:tunnel").apply {
                setReferenceCounted(false)
                acquire()
            }
        } catch (t: Throwable) {
            LogBus.post("WakeLock gagal: ${t.message}")
        }
    }

    private fun releaseWakeLock() {
        try {
            wakeLock?.release()
        } catch (_: Throwable) {
        }
        wakeLock = null
    }

    override fun onRevoke() {
        // Izin VPN dicabut Android (user reconnect via tombol sistem / VPN lain ambil alih).
        LogBus.post("Akses VPN dicabut Android — tunnel dimatikan.")
        if (stopRequested.compareAndSet(false, true)) stopTunnel()
        super.onRevoke()
    }

    private fun runTunnel(orig: ServerEntry) {
        var entry = orig
        try {
            // Tunnel lama mungkin sedang di-teardown (STOP dipencet tepat sebelum
            // START). Tunggu sampai beres supaya tidak saling menutup fd/engine.
            var wait = 0
            while (stopRequested.get() && wait < 4000) {
                Thread.sleep(100)
                wait += 100
            }
            // Sesi baru mulai dari nol: reset flag STOP lama. Tanpa ini, STOP
            // yang ditekan saat belum konek menyisakan stopRequested=true dan
            // tombol STOP/DISCONNECT sesi berikutnya mati (compareAndSet
            // gagal) — bug "tidak bisa stop kapan saja".
            stopRequested.set(false)
            acquireWakeLock()
            LogBus.post("Mode: ${entry.modeLabel} → ${entry.serverIP}:${entry.serverPort}")
            if (entry.proto == "ssh") LogBus.post("Akun: ${entry.user}")

            // SlowDNS transport: nyalakan tunnel DNS (dnstt-client) SEBELUM
            // engine utama — SSH/Xray akan menghubungi 127.0.0.1:DnsttEngine.PORT.
            // start() menguji tunnel dengan probe nyata (banner SSH / respons
            // ws) + kaskade resolver (IP server :53 → DNS device → 8.8.8.8).
            // Kalau tunnel DNS mati di sisi server, jangan buang waktu:
            // fallback ke koneksi DIRECT (ala 1FTunnel yang mengabaikan
            // field SlowDNS dan konek langsung ke server).
            if (entry.sdns) {
                HostCache.init(applicationContext)
                val d = DnsttEngine(applicationContext, entry)
                dnsttEngine = d
                if (!d.start()) {
                    // STOP ditekan di tengah probing SlowDNS → jangan lanjut ke
                    // fallback; prosesnya memang sengaja dibatalkan user.
                    if (stopRequested.get()) return
                    // Tanpa notifikasi "fallback DIRECT" (permintaan user,
                    // senyap ala IDLVPN) — jalur langsung langsung dicoba;
                    // log berikutnya ('Menghubungkan …' + 'AKTIF ✓ trafik
                    // lewat …') sudah menunjukkan jalur yang terpakai.
                    d.stop()
                    dnsttEngine = null
                    entry = entry.directCopy()
                    LogBus.post("Mode efektif: ${entry.modeLabel} → ${entry.serverIP}:${entry.connectPort}")
                }
            }

            // ===== FAST CONNECT (ala 1FTunnel) =====
            // Mode biasa (non-SlowDNS): antarmuka VPN + tun2socks naik DULU
            // — engine SSH/Xray menyambung di belakangnya. UI "terhubung"
            // dalam ~1 detik; app yang mencoba akses selama engine belum
            // siap akan retry otomatis sampai tunnel siap (hev diberi
            // connect-timeout supaya percobaan macet tidak menggantung).
            if (!entry.sdns) {
                LogBus.post("Fast connect: antarmuka VPN naik dulu, engine menyambung di belakang…")
                if (!bringUpTun(entry)) return
                updateNotif("Menyambungkan engine ${entry.modeLabel}…")
            }

            val ready = when (entry.proto) {
                // Fix: trojan/ss sebelumnya jatuh ke SshEngine (bug v64) —
                // mode di UI ada tapi engine tidak pernah menyala.
                "vmess", "vless", "trojan", "ss" -> {
                    val x = XrayEngine(applicationContext, entry, SOCKS_PORT)
                    xrayEngine = x
                    x.start()
                }
                else -> {
                    // Jalur khusus HC "SSH via Xray" (mode baru; jalur SlowDNS
                    // lama tidak disentuh): Xray dinyalakan dulu sebagai SOCKS
                    // upstream di port terpisah, SSH baru menyambung lewatnya.
                    if (entry.viaXray && !entry.sdns) {
                        val x = XrayEngine(applicationContext, entry, XRAY_SSH_PORT)
                        xrayEngine = x
                        if (!x.start()) {
                            false
                        } else {
                            val s = SshEngine(entry, SOCKS_PORT, upstreamSocksPort = XRAY_SSH_PORT)
                            sshEngine = s
                            s.start()
                            s.awaitReady(25000)
                        }
                    } else {
                        val s = SshEngine(entry, SOCKS_PORT)
                        sshEngine = s
                        s.start()
                        s.awaitReady(20000)
                    }
                }
            }
            if (!ready) {
                // Bisa jadi ini karena user menekan STOP saat engine masih
                // menyambung — jangan tulis log "gagal" yang menyesatkan.
                if (stopRequested.get()) return
                LogBus.post("Engine gagal — tunnel dihentikan.")
                stopTunnel()
                return
            }
            engineReady = true

            // Mode SlowDNS: antarmuka VPN baru naik SETELAH engine siap
            // (handshake dnstt + SSH bisa >10 detik — TUN naik duluan hanya
            // membuat apps gagal mengakses lebih lama).
            if (entry.sdns) {
                if (!bringUpTun(entry)) return
            }

            LogBus.post("KLMPK VPN AKTIF ✓ trafik lewat ${entry.serverIP} (${entry.modeLabel})")
            updateNotif("AKTIF — ${entry.modeLabel} → ${entry.serverIP}")
            reconnectCount = 0
            startAutoPing(entry)
            while (isRunning && hev.htproxy.TProxyService.TProxyIsRunning()) {
                Thread.sleep(1000)
            }
            LogBus.post("Tunnel berakhir.")
        } catch (t: Throwable) {
            LogBus.post("Fatal: ${t.message}")
        } finally {
            cleanup()
        }
    }

    /**
     * Naikkan antarmuka VPN (TUN) + tun2socks. Return false bila izin VPN
     * ditolak / tun2socks gagal. Dipanggil SEBELUM engine siap pada mode
     * fast-connect, atau SETELAH engine siap pada mode SlowDNS.
     */
    private fun bringUpTun(entry: ServerEntry): Boolean {
        val b = Builder()
        b.setSession("KLMPK VPN")
        // MTU 1500 SEMUA mode, persis 1FTunnel — MTU 8500 membuat paket
        // besar dibuang sebagian jaringan seluler/CGNAT → lelet, dan 1400
        // di SlowDNS hanya memboroskan kapasitas tun2socks.
        val mtu = 1500
        b.setMtu(mtu)
        b.addAddress("10.8.0.2", 32)
        if (entry.sdns) {
            // SlowDNS: mapdns fake-IP ala 1FTunnel — DNS dijawab hev secara
            // instan (cache 4096) dan nama domain dikirim ke server lewat
            // SOCKS5 CONNECT. TIDAK ADA query DNS yang menunggu RTT jaringan
            // (~100-300 ms per lookup kalau dilewatkan relay dulu — salah
            // satu sebab app terasa lambat dibanding 1FTunnel).
            b.addDnsServer("198.18.0.2")
        } else {
            // mapdns ala 1FTunnel: DNS dijawab hev secara lokal (fake-IP,
            // cache 4096) — tidak ada query DNS yang menyeberangi tunnel;
            // nama domain dikirim ke server lewat SOCKS5 CONNECT.
            b.addDnsServer("198.18.0.2")
        }
        b.addRoute("0.0.0.0", 1)
        b.addRoute("128.0.0.0", 1)
        try {
            b.addDisallowedApplication(packageName)
        } catch (t: Throwable) {
            LogBus.post("Peringatan: gagal exclude app sendiri (${t.message})")
        }
        val vpn = b.establish()
        if (vpn == null) {
            LogBus.post("Izin VPN ditolak — tunnel dihentikan.")
            stopTunnel()
            return false
        }
        val fd = vpn.detachFd()
        tunFd.set(fd)
        LogBus.post("TUN fd=$fd (mtu $mtu) — menyalakan tun2socks (hev)…")

        val cfgFile = File(filesDir, "hev.yaml")
        cfgFile.writeText(hevConfig(SOCKS_PORT, mtu, mapDns = true))
        val ok = hev.htproxy.TProxyService.TProxyStartService(cfgFile.absolutePath, fd)
        if (!ok) {
            LogBus.post("tun2socks gagal start.")
            stopTunnel()
            return false
        }
        isRunning = true
        startedAt = System.currentTimeMillis()
        uid = android.os.Process.myUid()
        baseRx = android.net.TrafficStats.getUidRxBytes(uid)
        baseTx = android.net.TrafficStats.getUidTxBytes(uid)
        if (baseRx < 0 || baseTx < 0) {
            // Perangkat tidak mendukung counter per-UID — fallback total
            // perangkat (tetap informatif).
            baseRx = android.net.TrafficStats.getTotalRxBytes()
            baseTx = android.net.TrafficStats.getTotalTxBytes()
            uid = -1
        }
        autoPing = getSharedPreferences(PREFS, MODE_PRIVATE).getBoolean("auto_ping", true)
        return true
    }

    /**
     * Ping tiap 5 detik selama tunnel aktif (ala 1FTunnel), boleh dimatikan
     * dari ceklist. SlowDNS aktif → RTT query DNS UDP ke resolver dnstt —
     * jalur yang benar-benar ditunggangi tunnel (bukan TCP ke NS domain
     * yang sering tidak punya A record, bikin ping selalu kosong). Mode
     * lain → TCP server:port.
     */
    private fun startAutoPing(entry: ServerEntry) {
        val d = dnsttEngine
        val dnsPing = entry.sdns && d?.ready == true && d.resolverAddr.isNotBlank()
        val dnsHost = entry.sdnsNs.ifEmpty { entry.serverIP }
        Thread {
            while (isRunning) {
                try {
                    Thread.sleep(PING_INTERVAL_MS)
                } catch (_: InterruptedException) {
                    return@Thread
                }
                if (!isRunning || !autoPing) continue
                var viaTunnel = false
                val ms = if (dnsPing && d != null) {
                    // 1) RTT lewat jalur tunnel (DNS over TCP via SOCKS dnstt —
                    //    domain resolver di-resolve di sisi server, DNS ponsel
                    //    tidak terlibat); 2) UDP langsung ke resolver (cache IP).
                    val t = pingDnsViaTunnel(d.resolverAddr, dnsHost)
                    viaTunnel = t >= 0
                    if (t >= 0) t else pingDnsRtt(d.resolverAddr, dnsHost)
                } else {
                    pingTcp(entry.serverIP, entry.connectPort)
                }
                if (ms >= 0) {
                    lastPingMs = ms
                    pingSum += ms
                    pingCount++
                    pingAvgMs = pingSum / pingCount
                    LogBus.post(
                        if (dnsPing) "Ping SlowDNS (DNS RTT): $ms ms" +
                            (if (viaTunnel) " (via tunnel)" else "")
                        else "Ping Server (TCP): $ms ms"
                    )
                } else {
                    lastPingMs = -1L
                    LogBus.post(
                        if (dnsPing) "Ping SlowDNS (DNS RTT): gagal (timeout 3s)"
                        else "Ping Server (TCP): gagal (timeout 4s)"
                    )
                }
            }
        }.start()
    }

    private fun pingTcp(host: String, port: Int): Long = try {
        val t0 = android.os.SystemClock.elapsedRealtime()
        java.net.Socket().use {
            it.connect(java.net.InetSocketAddress(host, port), 4000)
        }
        android.os.SystemClock.elapsedRealtime() - t0
    } catch (_: Throwable) {
        -1
    }

    /** Bangun paket query DNS (type A, RD=1) untuk ping RTT. */
    private fun dnsQuery(name: String): ByteArray {
        val labels = name.split('.').filter { it.isNotEmpty() }
        val buf = ByteArray(12 + name.length + labels.size + 8)
        // header: flags RD + qdcount=1 (id boleh 0)
        buf[2] = 0x01
        buf[5] = 1
        var off = 12
        for (label in labels) {
            buf[off++] = label.length.toByte()
            System.arraycopy(label.toByteArray(Charsets.US_ASCII), 0, buf, off, label.length)
            off += label.length
        }
        buf[off++] = 0          // root
        buf[off++] = 0; buf[off++] = 1 // type A
        buf[off++] = 0; buf[off++] = 1 // class IN
        return buf.copyOf(off)
    }

    /**
     * RTT query DNS lewat JALUR TUNNEL (DNS over TCP via SOCKS dnstt):
     * CONNECT resolver:53 ke 127.0.0.1:port dnstt lalu query A dikirim TCP.
     * Domain resolver di-resolve di sisi server, jadi ping tetap hidup walau
     * DNS ponsel rusak — dan angkanya end-to-end via NS (paling jujur).
     */
    private fun pingDnsViaTunnel(resolver: String, host: String): Long = try {
        val d = dnsttEngine
        if (d?.ready != true || resolver.isEmpty()) {
            -1L
        } else {
            val eHost = resolver.substringBeforeLast(':').removeSurrounding("[", "]")
            val ePort = resolver.substringAfterLast(':', "53").toIntOrNull() ?: 53
            java.net.Socket().use { s ->
                s.connect(java.net.InetSocketAddress("127.0.0.1", DnsttEngine.activePort), 3000)
                s.soTimeout = 3000
                val o = s.getOutputStream()
                val i = java.io.DataInputStream(s.getInputStream())
                o.write(byteArrayOf(5, 1, 0)); o.flush()
                val greetingOk = i.readByte() == 5.toByte() && i.readByte() == 0.toByte()
                val hb = eHost.toByteArray(Charsets.US_ASCII)
                o.write(
                    byteArrayOf(5, 1, 0, 3, hb.size.toByte()) + hb +
                        byteArrayOf((ePort shr 8).toByte(), ePort.toByte())
                )
                o.flush()
                val connected = greetingOk && i.readByte() == 5.toByte() &&
                    i.readByte() == 0.toByte() && run {
                    when (i.readByte().toInt()) {
                        1 -> { i.skipBytes(6); true }
                        4 -> { i.skipBytes(18); true }
                        3 -> { val l = i.readUnsignedByte(); i.skipBytes(l + 2); true }
                        else -> false
                    }
                }
                if (!connected) {
                    -1L
                } else {
                    val q = dnsQuery(host.ifEmpty { "connectivity.klmpk.vpn" })
                    o.write(byteArrayOf((q.size shr 8).toByte(), q.size.toByte()))
                    o.write(q); o.flush()
                    val t0 = android.os.SystemClock.elapsedRealtime()
                    val len = i.readUnsignedShort()
                    if (len <= 0 || len > 1024) {
                        -1L
                    } else {
                        val rb = ByteArray(len)
                        i.readFully(rb)
                        android.os.SystemClock.elapsedRealtime() - t0
                    }
                }
            }
        }
    } catch (_: Throwable) {
        -1L
    }

    /**
     * RTT satu query DNS (UDP 53) ke resolver — jalur UDP yang ditunggangi
     * tunnel. Host resolver bila berupa domain dicoba lewat cache HostCache
     * dulu (DNS ponsel mati → getByName gagal, ala log 13:53), lalu DNS.
     */
    private fun pingDnsRtt(resolver: String, host: String): Long = try {
        val hostPart = resolver.substringBeforeLast(':').removeSurrounding("[", "]")
        val port = resolver.substringAfterLast(':').toIntOrNull() ?: 53
        val ipStr = if (hostPart.matches(Regex("\\d+\\.\\d+\\.\\d+\\.\\d+"))) hostPart
        else HostCache.resolve(hostPart)
        val name = host.ifEmpty { "connectivity.klmpk.vpn" }
        val buf = dnsQuery(name)
        java.net.DatagramSocket().use { sock ->
            sock.soTimeout = 3000
            val t0 = android.os.SystemClock.elapsedRealtime()
            sock.send(
                java.net.DatagramPacket(
                    buf, buf.size, java.net.InetAddress.getByName(ipStr), port
                )
            )
            val rb = ByteArray(512)
            val rp = java.net.DatagramPacket(rb, rb.size)
            sock.receive(rp)
            android.os.SystemClock.elapsedRealtime() - t0
        }
    } catch (_: Throwable) {
        -1
    }

    /**
     * Config tun2socks ala 1FTunnel: MTU 1500, buffer/session besar, dan
     * connect-timeout agar koneksi macet tidak membuat app bengong. mapdns
     * (fake-IP DNS lokal, cache 4096) hanya untuk mode non-SlowDNS.
     */
    private fun hevConfig(socksPort: Int, mtu: Int, mapDns: Boolean): String = buildString {
        append("tunnel:\n")
        append("  name: tun0\n")
        append("  mtu: $mtu\n")
        append("  ipv4: 10.8.0.2\n")
        append("  icmp: 'off'\n")
        append("socks5:\n")
        append("  port: $socksPort\n")
        append("  address: 127.0.0.1\n")
        append("  udp: 'udp'\n")
        append("  udp-address: '127.0.0.1'\n")
        if (mapDns) {
            append("mapdns:\n")
            append("  address: 198.18.0.2\n")
            append("  port: 53\n")
            append("  network: 198.18.0.0\n")
            append("  netmask: 255.255.0.0\n")
            append("  cache-size: 4096\n")
        }
        append("misc:\n")
        append("  task-stack-size: 86016\n")
        append("  tcp-buffer-size: 65536\n")
        append("  udp-recv-buffer-size: 524288\n")
        append("  udp-copy-buffer-nums: 10\n")
        append("  max-session-count: 256\n")
        append("  connect-timeout: 10000\n")
        append("  tcp-read-write-timeout: 300000\n")
        append("  udp-read-write-timeout: 60000\n")
        append("  log-level: warn\n")
    }

    /**
     * Matikan semua engine SEKALIGUS. Dipanggil dari stopTunnel() begitu
     * STOP/DISCONNECT ditekan — termasuk saat masih fase "menghubungkan"
     * (probing SlowDNS / handshake SSH masih jalan). Tanpa ini engine yang
     * sedang menyambung tetap lanjut di belakang dan TUN bisa naik lagi
     * setelah user menekan STOP.
     */
    private fun stopEngines() {
        try { sshEngine?.stop() } catch (_: Exception) {}
        try { xrayEngine?.stop() } catch (_: Exception) {}
        try { dnsttEngine?.stop() } catch (_: Exception) {}
    }

    private fun stopTunnel() {
        isRunning = false
        Thread {
            // Prioritas pertama: bunuh engine (SSH/Xray/SlowDNS) — juga saat
            // belum konek. Ini kunci fix "STOP tidak bisa kapan saja".
            stopEngines()
            try {
                if (hev.htproxy.TProxyService.TProxyIsRunning()) {
                    // Native: quit() + pthread_join — balik hanya setelah event
                    // loop hev benar-benar selesai.
                    hev.htproxy.TProxyService.TProxyStopService()
                }
            } catch (_: Throwable) {
            }
            // FIX inti: tutup fd TUN yang sudah di-detach. Tanpa ini antarmuka
            // VPN (ikon kunci di status bar) tetap hidup walau tunnel mati.
            val fd = tunFd.getAndSet(-1)
            if (fd >= 0) {
                try {
                    ParcelFileDescriptor.adoptFd(fd).close()
                    LogBus.post("TUN fd=$fd ditutup — interface VPN diputus.")
                } catch (_: Throwable) {
                }
            }
            try {
                if (Build.VERSION.SDK_INT >= 33) stopForeground(STOP_FOREGROUND_REMOVE)
                else @Suppress("DEPRECATION") stopForeground(true)
            } catch (_: Throwable) {
            }
            LogBus.post("STOP — tunnel dimatikan.")
            stopSelf()
        }.start()
    }

    private fun cleanup() {
        releaseWakeLock()
        resetSessionStats()
        try { sshEngine?.stop() } catch (_: Exception) {}
        try { xrayEngine?.stop() } catch (_: Exception) {}
        try { dnsttEngine?.stop() } catch (_: Exception) {}
        sshEngine = null
        xrayEngine = null
        dnsttEngine = null
        // Backstop kalau tunnel berakhir sendiri (engine mati) tanpa STOP:
        // pastikan native berhenti dan fd TUN ditutup.
        try {
            if (hev.htproxy.TProxyService.TProxyIsRunning()) {
                hev.htproxy.TProxyService.TProxyStopService()
            }
        } catch (_: Throwable) {
        }
        val fd = tunFd.getAndSet(-1)
        if (fd >= 0) {
            try { ParcelFileDescriptor.adoptFd(fd).close() } catch (_: Throwable) {}
        }
        isRunning = false
        serviceRef = null
        stopRequested.set(false)
        stopSelf()
    }

    override fun onDestroy() {
        if (serviceRef === this) serviceRef = null
        super.onDestroy()
    }
}
