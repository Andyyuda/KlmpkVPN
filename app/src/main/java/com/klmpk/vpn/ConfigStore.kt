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
        val proto: String,      // "ssh" | "ssl" | "ssh-ws" | "ssh-xray-*" | "vmess" | "vless" | "trojan" | "ss"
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
        val xUser: String = "",         // jalur HC SSH via Xray: UUID/password Xray (kosong = pakai user)
        val slowDns: Boolean = false,   // transport SlowDNS (dnstt)
        val nsDomain: String = "",      // Profil 1FTunnel: Nameserver (ns-*/nsx-*.domain)
        val pubKey: String = "",        // Profil 1FTunnel: public key dnstt (64 hex)
        val dnsResolver: String = "",   // Profil 1FTunnel: resolver DNS (kosong = AUTO)
        // Dual profil SlowDNS gaya 1FTunnel + HTTP Custom — SATU libdnstt
        // yang sama (DnsttEngine tidak berubah), hanya profil parameter yang
        // dipilih yang dikirim ke engine.
        val sdnsStyle: String = "1ft",  // "1ft" | "hc"
        val hcNs: String = "",          // Profil HC: Host NS (slow-*.domain)
        val hcPub: String = "",         // Profil HC: public key (beda dari 1FT)
        val hcRes: String = ""          // Profil HC: resolver (kosong = AUTO/operator)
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
                        xUser = o.optString("xUser"),
                        slowDns = o.optBoolean("slowDns", false),
                        nsDomain = o.optString("nsDomain"),
                        pubKey = o.optString("pubKey"),
                        dnsResolver = o.optString("dnsResolver"),
                        sdnsStyle = o.optString("sdnsStyle").ifEmpty { "1ft" },
                        hcNs = o.optString("hcNs"),
                        hcPub = o.optString("hcPub"),
                        hcRes = o.optString("hcRes")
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
                    .put("xUser", c.xUser)
                    .put("slowDns", c.slowDns)
                    .put("nsDomain", c.nsDomain)
                    .put("pubKey", c.pubKey)
                    .put("dnsResolver", c.dnsResolver)
                    .put("sdnsStyle", c.sdnsStyle)
                    .put("hcNs", c.hcNs)
                    .put("hcPub", c.hcPub)
                    .put("hcRes", c.hcRes)
            )
        }
        java.io.File(ctx.filesDir, FILE).writeText(arr.toString())
    }

    fun modeLabel(c: UserConfig): String {
        // Dua profil SlowDNS — 1 libdnstt: 1FTunnel (ns-*/nsx-*) & HTTP Custom (slow-*)
        val sd = if (c.slowDns) (if (c.sdnsStyle == "hc") " +SlowDNS HC" else " +SlowDNS") else ""
        val netName = netDisplay(c.net)
        val tlsName = when {
            c.pbk.isNotEmpty() -> " Reality"
            c.tls -> " SSL"
            else -> ""
        }
        return when (c.proto) {
            "vmess" -> "VMess $netName$tlsName$sd"
            "vless" -> "VLESS $netName$tlsName$sd"
            "trojan" -> "Trojan $netName$tlsName$sd"
            "ss" -> "Shadowsocks$sd"
            "ssl" -> "SSH SSL/SNI$sd"
            // Jalur khusus gaya HTTP Custom (mode baru, terpisah dari SlowDNS)
            "ssh-ws" -> (if (c.tls) "SSH WSS" else "SSH WS") + sd
            "ssh-xray-vless" -> "SSH via VLESS $netName$tlsName$sd"
            "ssh-xray-vmess" -> "SSH via VMess $netName$tlsName$sd"
            "ssh-xray-trojan" -> "SSH via Trojan $netName$tlsName$sd"
            else -> "SSH$sd"
        }
    }

    fun netDisplay(net: String): String = when (net.lowercase()) {
        "grpc" -> "gRPC"
        "xhttp", "splithttp" -> "XHTTP"
        "httpupgrade" -> "HTTPUpgrade"
        "h2", "http" -> "H2"
        "tcp" -> "TCP"
        else -> "WS"
    }

    /** Petakan config user ke ServerEntry format IDLVPN agar engine tak perlu diubah. */
    fun toServerEntry(c: UserConfig): ServerEntry {
        val o = JSONObject()
        // Jalur khusus gaya HTTP Custom (mode baru): proto app dipetakan ke
        // Proto "ssh" + flag SshWs (SSH WS/WSS) atau ViaXray+XProto+XUser
        // (SSH via Xray). Mode lama tidak berubah.
        val isSshWs = c.proto == "ssh-ws"
        val isSshXray = c.proto.startsWith("ssh-xray-")
        o.put("Name", c.name)
        o.put("ServerIP", c.host)
        o.put("ServerPort", c.port)
        o.put("ServerUser", c.user)
        o.put("ServerPass", c.pass)
        o.put("SNI", c.sni)
        o.put("Proto", if (c.proto == "ssl" || isSshWs || isSshXray) "ssh" else c.proto)
        // SSH WS + TLS = WSS (TLS lokal dulu, baru WS). SSH via Xray: TLS
        // ditangani streamSettings Xray (V2TLS), isSSL tetap false.
        o.put("isSSL", (c.proto == "ssl" || (isSshWs && c.tls)).toString())
        o.put("SshWs", isSshWs.toString())
        o.put("ViaXray", isSshXray.toString())
        o.put("XProto", if (isSshXray) c.proto.removePrefix("ssh-xray-") else "")
        o.put("XUser", c.xUser)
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
        // Dual profil SlowDNS, SATU libdnstt: profil aktif (1FTunnel atau
        // HTTP Custom) menentukan NS/pubkey/resolver yang dikirim ke
        // DnsttEngine — engine & jalur lama tidak diubah.
        val useHcProfile = c.slowDns && c.sdnsStyle == "hc"
        o.put("SDNS", c.slowDns.toString())
        o.put("SDNS_NS", if (useHcProfile) c.hcNs else c.nsDomain)
        o.put("SDNS_PUB", if (useHcProfile) c.hcPub else c.pubKey)
        o.put("SDNS_RES", if (useHcProfile) c.hcRes else c.dnsResolver)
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
        .put("xUser", c.xUser)
        .put("slowDns", c.slowDns)
        .put("nsDomain", c.nsDomain)
        .put("pubKey", c.pubKey)
        .put("dnsResolver", c.dnsResolver)
        .put("sdnsStyle", c.sdnsStyle)
        .put("hcNs", c.hcNs)
        .put("hcPub", c.hcPub)
        .put("hcRes", c.hcRes)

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
        xUser = o.optString("xUser"),
        slowDns = o.optBoolean("slowDns", false),
        nsDomain = o.optString("nsDomain"),
        pubKey = o.optString("pubKey"),
        dnsResolver = o.optString("dnsResolver"),
        sdnsStyle = o.optString("sdnsStyle").ifEmpty { "1ft" },
        hcNs = o.optString("hcNs"),
        hcPub = o.optString("hcPub"),
        hcRes = o.optString("hcRes")
    )
}
