package com.klmpk.vpn

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject

/**
 * Config buatan pengguna (ala 1FTunnel "Buat Config SSH").
 * Disimpan sebagai JSON di filesDir — TIDAK ada bawaan ter-embed,
 * semua field mulai kosong dan diisi manual lewat dialog di app.
 * Field V2Ray lengkap (net/aid/tls/flow/reality/alpn) diisi oleh
 * fitur IMPORT link vmess:// vless:// trojan:// ss:// ssh://.
 */
object ConfigStore {

    class UserConfig(
        val id: Long,
        val name: String,
        val proto: String,      // "ssh" | "ssl" | "vmess" | "vless" | "trojan" | "ss"
        val host: String,
        val port: String,
        val user: String,       // username SSH / UUID / password trojan / password ss
        val pass: String = "",
        val sni: String = "",
        val useCustom: Boolean = false, // toggle "Gunakan payload dan proxy kustom"
        val payload: String = "",
        val proxyIP: String = "",
        val proxyPort: String = "",
        val v2Path: String = "",
        val hostHeader: String = "",     // header Host untuk ws/h2 (domain fronting)
        val net: String = "ws",         // ws | grpc | xhttp | tcp | h2
        val aid: String = "0",
        val tls: Boolean = false,
        val flow: String = "",
        val pbk: String = "",           // reality public key
        val sid: String = "",           // reality short id
        val fp: String = "",            // reality utls fingerprint
        val alpn: String = "",
        val method: String = "",        // cipher shadowsocks
        val slowDns: Boolean = false,   // transport SlowDNS (dnstt)
        val nsDomain: String = "",      // Nameserver dnstt (ns-*/nsx-*.domain)
        val pubKey: String = "",        // public key dnstt (64 hex)
        val dnsResolver: String = ""    // resolver DNS (kosong = AUTO)
    )

    private const val FILE = "user_configs.json"

    fun load(ctx: Context): MutableList<UserConfig> {
        val list = mutableListOf<UserConfig>()
        val f = java.io.File(ctx.filesDir, FILE)
        if (!f.exists()) return list
        return try {
            val arr = JSONArray(f.readText())
            for (i in 0 until arr.length()) {
                val o = arr.getJSONObject(i)
                list.add(
                    UserConfig(
                        id = o.optLong("id", System.currentTimeMillis()),
                        name = o.optString("name", "config"),
                        proto = o.optString("proto", "ssh"),
                        host = o.optString("host"),
                        port = o.optString("port"),
                        user = o.optString("user"),
                        pass = o.optString("pass"),
                        sni = o.optString("sni"),
                        useCustom = o.optBoolean("useCustom", false),
                        payload = o.optString("payload"),
                        proxyIP = o.optString("proxyIP"),
                        proxyPort = o.optString("proxyPort"),
                        v2Path = o.optString("v2Path"),
                        hostHeader = o.optString("hostHeader"),
                        net = o.optString("net", "ws").ifEmpty { "ws" },
                        aid = o.optString("aid", "0").ifEmpty { "0" },
                        tls = o.optBoolean("tls", false),
                        flow = o.optString("flow"),
                        pbk = o.optString("pbk"),
                        sid = o.optString("sid"),
                        fp = o.optString("fp"),
                        alpn = o.optString("alpn"),
                        method = o.optString("method"),
                        slowDns = o.optBoolean("slowDns", false),
                        nsDomain = o.optString("nsDomain"),
                        pubKey = o.optString("pubKey"),
                        dnsResolver = o.optString("dnsResolver")
                    )
                )
            }
            list
        } catch (t: Throwable) {
            LogBus.post("Config user rusak, di-reset: ${t.message}")
            list
        }
    }

    fun save(ctx: Context, list: List<UserConfig>) {
        val arr = JSONArray()
        for (c in list) {
            arr.put(
                JSONObject()
                    .put("id", c.id)
                    .put("name", c.name)
                    .put("proto", c.proto)
                    .put("host", c.host)
                    .put("port", c.port)
                    .put("user", c.user)
                    .put("pass", c.pass)
                    .put("sni", c.sni)
                    .put("useCustom", c.useCustom)
                    .put("payload", c.payload)
                    .put("proxyIP", c.proxyIP)
                    .put("proxyPort", c.proxyPort)
                    .put("v2Path", c.v2Path)
                    .put("hostHeader", c.hostHeader)
                    .put("net", c.net)
                    .put("aid", c.aid)
                    .put("tls", c.tls)
                    .put("flow", c.flow)
                    .put("pbk", c.pbk)
                    .put("sid", c.sid)
                    .put("fp", c.fp)
                    .put("alpn", c.alpn)
                    .put("method", c.method)
                    .put("slowDns", c.slowDns)
                    .put("nsDomain", c.nsDomain)
                    .put("pubKey", c.pubKey)
                    .put("dnsResolver", c.dnsResolver)
            )
        }
        java.io.File(ctx.filesDir, FILE).writeText(arr.toString())
    }

    fun modeLabel(c: UserConfig): String {
        val sd = if (c.slowDns) " +SlowDNS" else ""
        return when (c.proto) {
            "vmess" -> (if (c.net == "grpc") "VMess gRPC" else if (c.net == "xhttp") "VMess XHTTP" else if (c.tls) "VMess WS-TLS" else "VMess WS") + sd
            "vless" -> (if (c.net == "grpc") "VLESS gRPC" else if (c.pbk.isNotEmpty()) "VLESS Reality" else if (c.tls) "VLESS WS-TLS" else "VLESS WS") + sd
            "trojan" -> "Trojan$sd"
            "ss" -> "Shadowsocks$sd"
            "ssl" -> "SSH SSL/SNI$sd"
            else -> "SSH$sd"
        }
    }

    /** Petakan config user ke ServerEntry format IDLVPN agar engine tak perlu diubah. */
    fun toServerEntry(c: UserConfig): ServerEntry {
        val o = JSONObject()
        o.put("Name", c.name)
        o.put("ServerIP", c.host)
        o.put("ServerPort", c.port)
        o.put("ServerUser", c.user)
        o.put("ServerPass", c.pass)
        o.put("SNI", c.sni)
        o.put("Proto", if (c.proto == "ssl") "ssh" else c.proto)
        o.put("isSSL", (c.proto == "ssl").toString())
        o.put("Payload", if (c.useCustom) c.payload else "")
        o.put("ProxyIP", if (c.useCustom) c.proxyIP else "")
        o.put("ProxyPort", if (c.useCustom) c.proxyPort else "")
        o.put("V2Path", c.v2Path.ifEmpty {
            when {
                c.slowDns && c.proto == "vless" -> "/vless"
                c.slowDns && c.proto == "trojan" -> "/trojan"
                c.slowDns -> "/vmess"
                c.net == "grpc" -> "klmpk-grpc"
                else -> "/"
            }
        })
        o.put("V2Host", c.hostHeader.ifEmpty { c.host })
        o.put("V2TLS", c.tls.toString())
        o.put("V2Net", c.net)
        o.put("V2Aid", c.aid.toIntOrNull() ?: 0)
        o.put("V2Flow", c.flow)
        o.put("V2Pbk", c.pbk)
        o.put("V2Sid", c.sid)
        o.put("V2Fp", c.fp)
        o.put("V2Alpn", c.alpn)
        o.put("SsMethod", c.method)
        o.put("SDNS", c.slowDns.toString())
        o.put("SDNS_NS", c.nsDomain)
        o.put("SDNS_PUB", c.pubKey)
        o.put("SDNS_RES", c.dnsResolver)
        o.put("V2Pin", "")
        o.put("Custom", "false")
        return ServerEntry(o)
    }

    // ---------- Share config (klmpk:// — data lengkap, round-trip sempurna) ----------

    /** Semua field config → JSON (dipakai share & import). */
    fun toJson(c: UserConfig): JSONObject = JSONObject()
        .put("id", c.id)
        .put("name", c.name)
        .put("proto", c.proto)
        .put("host", c.host)
        .put("port", c.port)
        .put("user", c.user)
        .put("pass", c.pass)
        .put("sni", c.sni)
        .put("useCustom", c.useCustom)
        .put("payload", c.payload)
        .put("proxyIP", c.proxyIP)
        .put("proxyPort", c.proxyPort)
        .put("v2Path", c.v2Path)
        .put("hostHeader", c.hostHeader)
        .put("net", c.net)
        .put("aid", c.aid)
        .put("tls", c.tls)
        .put("flow", c.flow)
        .put("pbk", c.pbk)
        .put("sid", c.sid)
        .put("fp", c.fp)
        .put("alpn", c.alpn)
        .put("method", c.method)
        .put("slowDns", c.slowDns)
        .put("nsDomain", c.nsDomain)
        .put("pubKey", c.pubKey)
        .put("dnsResolver", c.dnsResolver)

    fun fromJson(o: JSONObject): UserConfig = UserConfig(
        id = o.optLong("id", System.currentTimeMillis()),
        name = o.optString("name", "config"),
        proto = o.optString("proto", "ssh"),
        host = o.optString("host"),
        port = o.optString("port"),
        user = o.optString("user"),
        pass = o.optString("pass"),
        sni = o.optString("sni"),
        useCustom = o.optBoolean("useCustom", false),
        payload = o.optString("payload"),
        proxyIP = o.optString("proxyIP"),
        proxyPort = o.optString("proxyPort"),
        v2Path = o.optString("v2Path"),
        hostHeader = o.optString("hostHeader"),
        net = o.optString("net", "ws").ifEmpty { "ws" },
        aid = o.optString("aid", "0").ifEmpty { "0" },
        tls = o.optBoolean("tls", false),
        flow = o.optString("flow"),
        pbk = o.optString("pbk"),
        sid = o.optString("sid"),
        fp = o.optString("fp"),
        alpn = o.optString("alpn"),
        method = o.optString("method"),
        slowDns = o.optBoolean("slowDns", false),
        nsDomain = o.optString("nsDomain"),
        pubKey = o.optString("pubKey"),
        dnsResolver = o.optString("dnsResolver")
    )
}
