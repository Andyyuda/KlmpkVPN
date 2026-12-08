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
    val isSSL: Boolean = raw.optString("isSSL") == "true"
    val custom: Boolean = raw.optString("Custom") == "true"

    val usable: Boolean
        get() = !custom && serverIP.isNotEmpty() && serverPort.isNotEmpty()

    val modeLabel: String
        get() = when (proto) {
            "vmess" -> "V2Ray VMess"
            "vless" -> "V2Ray VLESS"
            "trojan" -> "Trojan"
            "ss" -> "Shadowsocks"
            else -> if (isSSL) "SSH SSL" else "SSH"
        }

    val connectPort: Int
        get() = (if (isSSL && sslPort.isNotEmpty()) sslPort else serverPort).toIntOrNull() ?: 22

    override fun toString(): String = name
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
