package com.klmpk.vpn

import android.content.Context
import android.content.SharedPreferences
import org.json.JSONArray
import org.json.JSONObject

/** Profil SSH aktif (snapshot dari ConfigStore). */
data class Profile(
    val name: String,
    val flag: String,
    val serverIP: String,
    val serverPort: String,
    val sslPort: String,
    val proxyIP: String,
    val proxyPort: String,
    val serverUser: String,
    val serverPass: String,
    val payload: String,
    val sni: String,
    val slowchave: String,
    val nameserver: String,
    val slowdns: String,
    val isSSL: Boolean,
    val isPayloadSSL: Boolean,
    val isSlow: Boolean,
    val isInject: Boolean,
    val isDirect: Boolean,
    val custom: Boolean,
) {
    val mode: String
        get() = when {
            isSSL && isPayloadSSL -> "payload_ssl"
            isSSL -> "ssl"
            isInject -> "payload"
            else -> "direct"
        }

    fun isReady(): Boolean =
        serverIP.isNotBlank() && serverPort.isNotBlank() &&
            serverUser.isNotBlank() && serverPass.isNotBlank()
}

/**
 * Penyimpanan konfigurasi, kompatibel format config klasik:
 * { "Version": "59", "ReleaseNotes": "...", "Servers": [ {...} ] }
 */
object ConfigStore {
    private const val DEFAULT_VERSION = 59
    private lateinit var prefs: SharedPreferences

    fun init(ctx: Context) {
        if (::prefs.isInitialized) return
        prefs = ctx.getSharedPreferences("klmpk_config", Context.MODE_PRIVATE)
    }

    // --- field dasar ---
    private fun get(k: String, d: String = "") = prefs.getString(k, d) ?: d
    private fun put(e: SharedPreferences.Editor, k: String, v: String) { e.putString(k, v) }

    var version: Int
        get() = prefs.getString("Version", DEFAULT_VERSION.toString())?.toIntOrNull() ?: DEFAULT_VERSION
        set(v) { prefs.edit().putString("Version", v.toString()).apply() }

    var releaseNotes: String
        get() = get("ReleaseNotes")
        set(v) { prefs.edit().putString("ReleaseNotes", v).apply() }

    // --- field server ---
    private val serverKeys = listOf(
        "Name", "FLAG", "ServerIP", "ServerPort", "SSLPort", "ProxyIP", "ProxyPort",
        "ServerUser", "ServerPass", "Payload", "SNI", "Slowchave", "Nameserver", "Slowdns",
        "isSSL", "isPayloadSSL", "isSlow", "isInject", "isDirect", "Custom"
    )

    private fun sget(k: String) = get(k)
    private fun sput(k: String, v: String) = prefs.edit().putString(k, v).apply()

    /** akses field server untuk UI */
    fun getField(k: String): String = sget(k)
    fun putField(k: String, v: String) = sput(k, v)

    private fun bool(k: String): Boolean = get(k, "false") == "true"
    private fun setBool(k: String, v: Boolean) = prefs.edit().putString(k, if (v) "true" else "false").apply()

    fun profile(): Profile = Profile(
        name = sget("Name").ifBlank { "✏️ CUSTOM (ISI SENDIRI)" },
        flag = sget("FLAG").ifBlank { "id" },
        serverIP = sget("ServerIP").trim(),
        serverPort = sget("ServerPort").trim(),
        sslPort = sget("SSLPort").trim(),
        proxyIP = sget("ProxyIP").trim(),
        proxyPort = sget("ProxyPort").trim(),
        serverUser = sget("ServerUser").trim(),
        serverPass = sget("ServerPass").trim(),
        payload = sget("Payload").trim(),
        sni = sget("SNI").trim(),
        slowchave = sget("Slowchave"),
        nameserver = sget("Nameserver"),
        slowdns = sget("Slowdns"),
        isSSL = bool("isSSL"),
        isPayloadSSL = bool("isPayloadSSL"),
        isSlow = bool("isSlow"),
        isInject = bool("isInject"),
        isDirect = bool("isDirect"),
        custom = bool("Custom"),
    )

    /** mode: direct | payload | ssl | payload_ssl */
    fun mode(): String = profile().mode

    fun setMode(mode: String) {
        setBool("isSSL", mode == "ssl" || mode == "payload_ssl")
        setBool("isPayloadSSL", mode == "payload_ssl")
        setBool("isInject", mode == "payload" || mode == "payload_ssl")
        setBool("isDirect", mode == "direct")
    }

    // --- akun SSH format Host:Port@Username:Password ---

    fun accountString(): String {
        val p = profile()
        return if (p.serverIP.isNotBlank()) {
            val hp = "${p.serverIP}:${p.serverPort.ifBlank { "22" }}"
            if (p.serverUser.isNotBlank()) "$hp@${p.serverUser}:${p.serverPass}" else hp
        } else ""
    }

    /** Parse "Host:Port@User:Pass" (User:Pass opsional). Return pesan error / null jika OK. */
    fun parseAccount(raw: String): String? {
        val s = raw.trim()
        if (s.isEmpty()) return "Isi akun SSH dulu"
        val at = s.indexOf('@')
        val hostPart: String
        val userPart: String?
        if (at >= 0) {
            hostPart = s.substring(0, at)
            userPart = s.substring(at + 1)
        } else {
            hostPart = s
            userPart = null
        }
        val sep = hostPart.lastIndexOf(':')
        val host: String
        val port: String
        if (sep > 0) {
            host = hostPart.substring(0, sep)
            port = hostPart.substring(sep + 1)
            if (port.toIntOrNull() == null) return "Port tidak valid: $port"
        } else {
            host = hostPart
            port = "22"
        }
        if (host.isBlank()) return "Host kosong"
        if (userPart != null) {
            val c = userPart.indexOf(':')
            if (c > 0) {
                sput("ServerUser", userPart.substring(0, c))
                sput("ServerPass", userPart.substring(c + 1))
            } else {
                sput("ServerUser", userPart)
                sput("ServerPass", "")
            }
        }
        sput("ServerIP", host)
        sput("ServerPort", port)
        return null
    }

    // --- impor/ekspor JSON klasik ---

    fun exportJson(): String {
        val obj = JSONObject()
        obj.put("Version", version.toString())
        obj.put("ReleaseNotes", releaseNotes)
        val arr = JSONArray()
        val s = JSONObject()
        for (k in serverKeys) {
            s.put(k, sget(k))
        }
        arr.put(s)
        obj.put("Servers", arr)
        return obj.toString(2)
    }

    /** Import JSON config. Return pesan error / null jika OK. */
    fun importJson(json: String): String? {
        return try {
            val obj = JSONObject(json.trim())
            version = when (val v = obj.opt("Version")) {
                is Number -> v.toInt()
                is String -> v.toIntOrNull() ?: DEFAULT_VERSION
                else -> DEFAULT_VERSION
            }
            releaseNotes = obj.optString("ReleaseNotes", releaseNotes)
            val servers = obj.optJSONArray("Servers")
            if (servers != null && servers.length() > 0) {
                val s = servers.getJSONObject(0)
                for (k in serverKeys) {
                    if (s.has(k)) sput(k, s.optString(k, ""))
                }
            }
            if (servers == null && obj.has("ServerIP")) {
                // format config tunggal (tanpa array Servers)
                for (k in serverKeys) {
                    if (obj.has(k)) sput(k, obj.optString(k, ""))
                }
            }
            null
        } catch (e: Exception) {
            "JSON tidak valid: ${e.message}"
        }
    }

    /** Runtime pertama: muat config default dari assets. */
    fun loadDefaultIfEmpty(ctx: Context) {
        if (get("initialized") == "1") return
        try {
            val json = ctx.assets.open("default_config.json").bufferedReader().use { it.readText() }
            importJson(json)
        } catch (e: Exception) {
            Logs.w("gagal muat config default: ${e.message}")
        }
        prefs.edit().putString("initialized", "1").apply()
    }
}
