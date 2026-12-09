package com.klmpk.vpn

import android.content.Context
import org.json.JSONObject

class ServerEntry(raw: JSONObject) {
    val name: String = raw.optString("Name", "server")
    val serverIP: String = raw.optString("ServerIP")
    val serverPort: String = raw.optString("ServerPort")
    val sslPort: String = raw.optString("SSLPort")
    val proxyIP: String = raw.optString("ProxyIP")
    val proxyPort: String = raw.optString("ProxyPort")
    val user: String = raw.optString("ServerUser")
    val pass: String = raw.optString("ServerPass")
    val payload: String = raw.optString("Payload")
    val sni: String = raw.optString("SNI")
    val proto: String = (if (raw.has("Proto")) raw.optString("Proto") else "ssh").lowercase()
    val v2Path: String = raw.optString("V2Path")
    val v2Host: String =
        if (raw.optString("V2Host").isNotEmpty()) raw.optString("V2Host")
        else raw.optString("ServerIP")
    val v2TLS: Boolean = raw.optString("V2TLS") == "true"
    val v2Pin: String = raw.optString("V2Pin")
    val v2Net: String = raw.optString("V2Net").ifEmpty { "ws" }
    val v2Aid: Int = raw.optInt("V2Aid", 0)
    val v2Flow: String = raw.optString("V2Flow")
    val v2Pbk: String = raw.optString("V2Pbk")
    val v2Sid: String = raw.optString("V2Sid")
    val v2Fp: String = raw.optString("V2Fp").ifEmpty { "chrome" }
    val v2Alpn: String = raw.optString("V2Alpn")
    val ssMethod: String = raw.optString("SsMethod")
    val sdns: Boolean = raw.optString("SDNS") == "true"
    val sdnsNs: String = raw.optString("SDNS_NS")
    val sdnsPub: String = raw.optString("SDNS_PUB")
    val sdnsRes: String = raw.optString("SDNS_RES")
    // Profil HC aktif (v69): payload dikirim LEWAT TUNNEL sebelum SSH,
    // persis HTTP Custom — router server instansi slow-* merouting stream
    // per path HTTP, stream mentah tanpa payload tidak dijawab.
    val sdnsHc: Boolean = raw.optString("SDNS_HC") == "true"
    // Jalur khusus gaya HTTP Custom (mode baru, TIDAK menyentuh jalur SlowDNS):
    // - sshWs  : SSH dijalankan di atas WebSocket (isSSL=true → WSS = TLS dulu)
    // - viaXray: SSH menyambung lewat SOCKS outbound Xray (VLESS/VMess/Trojan/SS)
    val sshWs: Boolean = raw.optString("SshWs") == "true"
    val viaXray: Boolean = raw.optString("ViaXray") == "true"
    val xProto: String = raw.optString("XProto").ifEmpty { "vless" }.lowercase()
    val xUser: String = raw.optString("XUser") // UUID/password Xray; kosong = pakai user SSH
    val isSSL: Boolean = raw.optString("isSSL") == "true"
    val custom: Boolean = raw.optString("Custom") == "true"

    val usable: Boolean
        get() = !custom && serverIP.isNotEmpty() && serverPort.isNotEmpty()

    val modeLabel: String
        get() = when {
            viaXray -> {
                val netName = ConfigStore.netDisplay(v2Net)
                val tlsName = if (v2TLS) " SSL" else ""
                val protoName = when (xProto) {
                    "vmess" -> "VMess"
                    "trojan" -> "Trojan"
                    "ss" -> "SS"
                    else -> "VLESS"
                }
                "SSH via $protoName $netName$tlsName"
            }
            sshWs -> if (isSSL) "SSH WSS" else "SSH WS"
            proto == "vmess" || proto == "vless" || proto == "trojan" || proto == "ss" -> {
                val netName = ConfigStore.netDisplay(v2Net)
                val tlsName = when {
                    v2Pbk.isNotEmpty() -> " Reality"
                    v2TLS -> " SSL"
                    else -> ""
                }
                val protoName = when (proto) {
                    "vmess" -> "VMess"
                    "vless" -> "VLESS"
                    "trojan" -> "Trojan"
                    else -> "Shadowsocks"
                }
                "$protoName $netName$tlsName"
            }
            else -> if (isSSL) "SSH SSL" else "SSH"
        }

    val connectPort: Int
        get() = (if (isSSL && sslPort.isNotEmpty()) sslPort else serverPort).toIntOrNull() ?: 22

    override fun toString(): String = name

    /**
     * Salinan entry dengan SlowDNS dimatikan — dipakai TunnelService untuk
     * fallback koneksi DIRECT (ala 1FTunnel) kalau tunnel DNS tidak hidup.
     */
    fun directCopy(): ServerEntry {
        val raw = JSONObject()
        raw.put("Name", "$name (Direct)")
        raw.put("ServerIP", serverIP)
        raw.put("ServerPort", serverPort)
        raw.put("SSLPort", sslPort)
        raw.put("ProxyIP", proxyIP)
        raw.put("ProxyPort", proxyPort)
        raw.put("ServerUser", user)
        raw.put("ServerPass", pass)
        raw.put("Payload", payload)
        raw.put("SNI", sni)
        raw.put("Proto", proto)
        raw.put("V2Path", v2Path)
        raw.put("V2Host", v2Host)
        raw.put("V2TLS", v2TLS)
        raw.put("V2Pin", v2Pin)
        raw.put("V2Net", v2Net)
        raw.put("V2Aid", v2Aid)
        raw.put("V2Flow", v2Flow)
        raw.put("V2Pbk", v2Pbk)
        raw.put("V2Sid", v2Sid)
        raw.put("V2Fp", v2Fp)
        raw.put("V2Alpn", v2Alpn)
        raw.put("SsMethod", ssMethod)
        raw.put("SDNS", "false")
        raw.put("SshWs", sshWs)
        raw.put("ViaXray", viaXray)
        raw.put("XProto", xProto)
        raw.put("XUser", xUser)
        raw.put("isSSL", isSSL)
        raw.put("Custom", custom)
        return ServerEntry(raw)
    }
}

object Config {
    var version: String = ""
    var releaseNotes: String = ""
    var servers: List<ServerEntry> = emptyList()

    fun load(ctx: Context) {
        val text = ctx.assets.open("config.json").bufferedReader().use { it.readText() }
        val obj = JSONObject(text)
        version = obj.optString("Version")
        releaseNotes = obj.optString("ReleaseNotes")
        val arr = obj.getJSONArray("Servers")
        val list = mutableListOf<ServerEntry>()
        for (i in 0 until arr.length()) list.add(ServerEntry(arr.getJSONObject(i)))
        servers = list
    }
}
