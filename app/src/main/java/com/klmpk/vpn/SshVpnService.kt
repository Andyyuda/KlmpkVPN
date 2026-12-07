package com.klmpk.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import androidx.core.app.NotificationCompat
import libcore.BoxInstance
import libcore.Libcore
import moe.matsuri.nb4a.net.LocalResolverImpl
import org.json.JSONArray
import org.json.JSONObject

class SshVpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.klmpk.vpn.START"
        const val ACTION_STOP = "com.klmpk.vpn.STOP"
        private const val NOTIF_ID = 1
        private const val CHANNEL_ID = "klmpk_vpn"
        @Volatile private var box: BoxInstance? = null
    }

    private var socks: LocalSocks5Server? = null
    private var ssh: SshManager? = null
    private var conn: android.os.ParcelFileDescriptor? = null

    override fun onCreate() {
        super.onCreate()
        KlmpkState.vpnService = this
    }

    override fun onDestroy() {
        KlmpkState.vpnService = null
        super.onDestroy()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action
        if (action == ACTION_STOP) {
            stopAll()
            return START_NOT_STICKY
        }
        startForegroundCompat()
        VpnState.set(VpnState.St.CONNECTING, ConfigStore.profile().name)
        thread(name = "klmpk-start") {
            try {
                doStart()
            } catch (e: Throwable) {
                LogBus.line("START GAGAL: ${e.message ?: e.javaClass.simpleName}")
                VpnState.set(VpnState.St.DISCONNECTED)
                stopAll(clearState = false)
            }
        }
        return START_STICKY
    }

    private fun doStart() {
        KlmpkApp.initCoreOnce(application as KlmpkApp)
        val cfg = ConfigStore.profile()
        if (!cfg.isReady()) throw Exception("akun SSH belum lengkap (Host:Port@User:Pass)")
        if ((cfg.mode == "payload" || cfg.mode == "payload_ssl") && cfg.payload.isBlank()) {
            throw Exception("mode payload tapi kolom Payload kosong")
        }
        if (cfg.mode == "direct" && cfg.isSlow) {
            LogBus.line("SlowDNS belum didukung — dijalankan sebagai direct")
        }

        val manager = SshManager(cfg)
        ssh = manager
        manager.connect()

        val server = LocalSocks5Server(manager)
        socks = server
        val socksPort = server.startServer()

        val json = buildBoxJson(socksPort, cfg)
        LogBus.line("menyalakan engine tun -> socks5")
        val b = Libcore.newSingBoxInstance(json, LocalResolverImpl)
        box = b
        b.start()
        VpnState.set(VpnState.St.CONNECTED, cfg.name)
        refreshNotif("TERHUBUNG — ${cfg.serverIP}:${cfg.serverPort} (${cfg.mode})")
        LogBus.line("VPN AKTIF ✓ — semua traffic lewat SSH (${cfg.mode})")
    }

    private fun stopAll(clearState: Boolean = true) {
        VpnState.set(VpnState.St.STOPPING)
        runCatching { box?.close() }
        box = null
        runCatching { socks?.stopServer() }
        socks = null
        runCatching { ssh?.disconnect() }
        ssh = null
        runCatching { conn?.close() }
        conn = null
        stopForeground(true)
        stopSelf()
        if (clearState) VpnState.set(VpnState.St.DISCONNECTED)
    }

    override fun onRevoke() {
        LogBus.line("VPN dicabut sistem")
        stopAll()
        super.onRevoke()
    }

    // ===== TUN (dipanggil libcore via NativeInterface.openTun) =====

    fun startVpn(singTunOptionsJson: String, tunPlatformOptionsJson: String): Int {
        val o = JSONObject(singTunOptionsJson)
        val mtu = o.optInt("mtu", 8500)
        val b = Builder()
        b.setSession("KlmpkVPN")
        b.setMtu(mtu)
        val addrs = o.optJSONArray("inet4_address")
        if (addrs != null) {
            for (i in 0 until addrs.length()) {
                val a = addrs.getString(i)
                val parts = a.split("/")
                b.addAddress(parts[0], parts.getOrNull(1)?.toIntOrNull() ?: 30)
            }
        } else {
            b.addAddress("172.19.0.1", 30)
        }
        b.addRoute("0.0.0.0", 0)
        b.addDnsServer("8.8.8.8")
        b.addDnsServer("1.1.1.1")
        val established = b.establish() ?: throw Exception("VpnService.establish() gagal")
        conn = established
        LogBus.line("TUN siap (mtu=$mtu, fd=${established.fd})")
        return established.fd
    }

    // ===== config sing-box: tun -> socks5 lokal =====

    private fun buildBoxJson(socksPort: Int, cfg: Profile): String {
        val root = JSONObject()

        root.put("log", JSONObject().put("level", "warn"))

        val dns = JSONObject()
        val dnsServers = JSONArray()
        dnsServers.put(JSONObject()
            .put("type", "udp").put("tag", "dns-a").put("server", "8.8.8.8"))
        dnsServers.put(JSONObject()
            .put("type", "udp").put("tag", "dns-b").put("server", "1.1.1.1"))
        dns.put("servers", dnsServers)
        dns.put("final", "dns-a")
        root.put("dns", dns)

        val inbounds = JSONArray()
        val tun = JSONObject()
            .put("type", "tun")
            .put("tag", "tun-in")
            .put("interface_name", "klmpk0")
            .put("mtu", 8500)
            .put("inet4_address", JSONArray().put("172.19.0.1/30"))
            .put("strict_route", false)
            .put("stack", "go")
        inbounds.put(tun)
        root.put("inbounds", inbounds)

        val outbounds = JSONArray()
        outbounds.put(JSONObject()
            .put("type", "socks")
            .put("tag", "proxy")
            .put("server", "127.0.0.1")
            .put("server_port", socksPort))
        outbounds.put(JSONObject().put("type", "direct").put("tag", "direct"))
        root.put("outbounds", outbounds)

        val route = JSONObject()
        val rules = JSONArray()
        rules.put(JSONObject().put("action", "hijack-dns"))
        rules.put(JSONObject().put("network", "udp").put("action", "reject"))
        route.put("rules", rules)
        route.put("auto_detect_interface", true)
        route.put("final", "proxy")
        root.put("route", route)

        return root.toString()
    }

    // ===== notifikasi =====

    private fun startForegroundCompat() {
        val nm = getSystemService(NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= 26) {
            val ch = NotificationChannel(CHANNEL_ID, "KlmpkVPN", NotificationManager.IMPORTANCE_LOW)
            nm.createNotificationChannel(ch)
        }
        val n = buildNotif("Menyambung…")
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIF_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
        } else {
            startForeground(NOTIF_ID, n)
        }
    }

    private fun refreshNotif(text: String) {
        val nm = getSystemService(NOTIFICATION_SERVICE) as NotificationManager
        nm.notify(NOTIF_ID, buildNotif(text))
    }

    private fun buildNotif(text: String): Notification {
        val pi = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat)
            .setContentTitle("KlmpkVPN")
            .setContentText(text)
            .setContentIntent(pi)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .build()
    }
}

private fun thread(name: String, block: () -> Unit) =
    kotlin.concurrent.thread(name = name, isDaemon = false, block = block)
