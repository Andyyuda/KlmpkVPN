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
        var startedAt = 0L
        var baseRx = -1L
        var baseTx = -1L
        var uid = -1

        private val stopRequested = AtomicBoolean(false)
        private var serviceRef: TunnelService? = null

        fun requestStop() {
            val ref = serviceRef ?: return
            if (stopRequested.compareAndSet(false, true)) ref.stopTunnel()
        }

        fun notifyEngineDead() {
            if (isRunning && !stopRequested.getAndSet(true)) serviceRef?.stopTunnel()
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

    private fun runTunnel(entry: ServerEntry) {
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
            // tombol STOP sesi berikutnya mati (compareAndSet gagal) — bug
            // "tidak bisa stop kapan saja".
            stopRequested.set(false)
            acquireWakeLock()
            LogBus.post("Mode: ${entry.modeLabel} → ${entry.serverIP}:${entry.serverPort}")
            if (entry.proto == "ssh") LogBus.post("Akun: ${entry.user}")

            // SlowDNS transport: nyalakan tunnel DNS (dnstt-client) SEBELUM
            // engine utama — SSH/Xray akan menghubungi 127.0.0.1:DnsttEngine.PORT.
            // Dijalankan sebelum establish() supaya resolver AUTO masih deteksi
            // DNS jaringan asli (bukan VPN).
            if (entry.sdns) {
                val d = DnsttEngine(applicationContext, entry)
                dnsttEngine = d
                if (!d.start()) {
                    // Kalau ini karena STOP ditekan, jangan tulis pesan "gagal"
                    // — prosesnya memang sengaja dibatalkan user.
                    if (!stopRequested.get()) {
                        LogBus.post("SlowDNS engine gagal — tunnel dihentikan.")
                        stopTunnel()
                    }
                    return
                }
            }

            val engineReady = when (entry.proto) {
                "vmess", "vless" -> {
                    val x = XrayEngine(applicationContext, entry, SOCKS_PORT)
                    xrayEngine = x
                    x.start()
                }
                else -> {
                    val s = SshEngine(entry, SOCKS_PORT)
                    sshEngine = s
                    s.start()
                    s.awaitReady(20000)
                }
            }
            if (!engineReady) {
                // stopRequested = user membatalkan via STOP — pesan eror tidak
                // perlu (sudah ada "STOP — tunnel dimatikan." dari stopTunnel).
                if (!stopRequested.get()) {
                    LogBus.post("Engine gagal — tunnel dihentikan.")
                    stopTunnel()
                }
                return
            }

            val b = Builder()
            b.setSession("KLMPK VPN")
            b.setMtu(8500)
            b.addAddress("198.18.0.1", 32)
            b.addDnsServer("1.1.1.1")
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
                return
            }
            val fd = vpn.detachFd()
            tunFd.set(fd)
            LogBus.post("TUN fd=$fd — menyalakan tun2socks (hev)…")

            val cfgFile = File(filesDir, "hev.yaml")
            // SlowDNS: MTU kecil (1400) — segment 8500 byte membuat tunnel
            // DNS (bandwidth ~KB/s) macet total pada koneksi besar.
            cfgFile.writeText(hevConfig(SOCKS_PORT, if (entry.sdns) 1400 else 8500))
            val ok = hev.htproxy.TProxyService.TProxyStartService(cfgFile.absolutePath, fd)
            if (!ok) {
                LogBus.post("tun2socks gagal start.")
                stopTunnel()
                return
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
            LogBus.post("KLMPK VPN AKTIF ✓ trafik lewat ${entry.serverIP} (${entry.modeLabel})")
            updateNotif("AKTIF — ${entry.modeLabel} → ${entry.serverIP}")
            startAutoPing(entry)
            while (isRunning && hev.htproxy.TProxyService.TProxyIsRunning()) {
                Thread.sleep(1000)
            }
            // Penanda akhir sesi yang mencolok di log — memudahkan copy log
            // saat ada eror (alasan/eror selalu ada di baris-baris di atasnya).
            LogBus.post("═══ DISCONNECTED ═══ — eror/alasan ada di baris atas • tekan COPY LOG untuk salin")
        } catch (t: Throwable) {
            LogBus.post("Fatal: ${t.message}")
        } finally {
            cleanup()
        }
    }

    /**
     * Ping server tiap 5 detik selama tunnel aktif (ala 1FTunnel), boleh
     * dimatikan dari ceklist. Config SlowDNS → ping NS domain port 53 (jalur
     * yang benar-benar dipakai tunnel), config lain → TCP server:port.
     */
    private fun startAutoPing(entry: ServerEntry) {
        val target = if (entry.sdns) entry.sdnsNs.ifEmpty { entry.serverIP } else entry.serverIP
        val port = if (entry.sdns) 53 else entry.connectPort
        Thread {
            while (isRunning) {
                try { Thread.sleep(PING_INTERVAL_MS) } catch (_: InterruptedException) { return@Thread }
                if (!isRunning || !autoPing) continue
                val ms = pingTcp(target, port)
                if (ms >= 0) LogBus.post("Ping Server (TCP): $ms ms")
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

    private fun hevConfig(socksPort: Int, mtu: Int): String = """
        tunnel:
          name: tun0
          mtu: $mtu
          ipv4: 198.18.0.1
          icmp: 'off'
        socks5:
          port: $socksPort
          address: 127.0.0.1
          udp: 'udp'
          udp-address: '127.0.0.1'
        misc:
          log-file: stderr
          log-level: warn
    """.trimIndent()

    /**
     * Matikan semua engine SEKALIGUS. Dipanggil dari stopTunnel() begitu STOP
     * ditekan — termasuk saat masih fase "menghubungkan" (handshake SSH /
     * kalibrasi SlowDNS masih jalan), supaya user tidak perlu menunggu
     * timeout/retry selesai.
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
            // belum konek. Ini kunci fix "STOP tidak bisa saat auto reconnect".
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
        stopEngines()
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
