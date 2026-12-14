package com.klmpk.vpn

import android.content.Context
import java.net.InetAddress

/**
 * Cache IP host server (anti DNS ponsel mati). Saat DNS Android normal,
 * hasil resolve host disimpan; saat DNS ponsel bermasalah (mis. Private DNS
 * gagal → UnknownHostException, ala log 13:53:32 pada screenshot user), IP
 * yang pernah sukses dipakai langsung sehingga konek pertama tetap jalan
 * tanpa perlu sambung ulang dulu.
 */
object HostCache {
    private var prefs: android.content.SharedPreferences? = null

    fun init(ctx: Context) {
        if (prefs == null) {
            prefs = ctx.getSharedPreferences("klmpk_vpn_settings", Context.MODE_PRIVATE)
        }
    }

    private fun cached(host: String): String? = try {
        prefs?.getString("hostip_$host", "")?.trim()?.takeIf { it.isNotEmpty() }
    } catch (_: Exception) {
        null
    }

    /** Simpan hasil resolve yang sukses. */
    fun save(host: String, ip: String) {
        if (host.isEmpty() || ip.isEmpty()) return
        try {
            prefs?.edit()?.putString("hostip_$host", ip)?.apply()
        } catch (_: Exception) {
        }
    }

    /**
     * Domain → IP: DNS dulu (kalau mati, exception ditangkap), gagal → cache
     * yang pernah sukses, dua-duanya gagal → host apa adanya. IP-literal dan
     * IPv6 bracketed dilewati.
     */
    fun resolve(host: String): String {
        if (host.isEmpty() || host.matches(Regex("\\d+\\.\\d+\\.\\d+\\.\\d+")) ||
            host.startsWith("[")
        ) return host
        return try {
            val ip = InetAddress.getByName(host).hostAddress
            if (ip.isNullOrBlank()) cached(host) ?: host else {
                save(host, ip)
                ip
            }
        } catch (_: Throwable) {
            cached(host) ?: host
        }
    }
}
