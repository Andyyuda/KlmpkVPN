package com.klmpk.vpn

import android.content.Context
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket

class XrayEngine(private val ctx: Context, private val entry: ServerEntry, private val socksPort: Int) {
    private var process: Process? = null

    @Volatile
    var ready = false
        private set

    fun start(): Boolean {
        val bin = File(ctx.applicationInfo.nativeLibraryDir, "libxray.so")
        if (!bin.exists()) {
            LogBus.post("libxray.so tidak ditemukan di ${ctx.applicationInfo.nativeLibraryDir}")
            return false
        }
        val cfgFile = File(ctx.filesDir, "xray-config.json")
        cfgFile.writeText(buildConfig())
        val target = "${entry.serverIP}:${entry.connectPort}"
        LogBus.post(
            "Menghubungkan ${entry.modeLabel} → $target" +
                if (entry.sdns) " [via SlowDNS tunnel :${DnsttEngine.PORT}, engine " +
                    (if (DnsttEngine.socksListener) "1FT/SOCKS5]" else "fork/raw]")
                else "…"
        )
        val pb = ProcessBuilder(bin.absolutePath, "run", "-c", cfgFile.absolutePath)
            .redirectErrorStream(true)
        val p = try {
            pb.start()
        } catch (t: Throwable) {
            LogBus.post("Gagal menjalankan xray: ${t.message}")
            return false
        }
        process = p
        Thread {
            try {
                p.inputStream.bufferedReader().useLines { lines ->
                    lines.forEach { line ->
                        if (line.isBlank()) return@forEach
                        // Saring log core (ala NS Tunnel Pro): info socks/
                        // transport membuat log ramai dan menutupi pesan
                        // "Menghubungkan/Terhubung". Hanya error yang lolos.
                        val low = line.lowercase()
                        if (low.contains("error") || low.contains("failed") ||
                            low.contains("rejected") || low.contains("fatal")
                        ) LogBus.post("xray: $line")
                    }
                }
            } catch (_: Exception) {
            }
        }.start()
        for (i in 1..24) {
            if (isPortOpen("127.0.0.1", socksPort)) {
                ready = true
                LogBus.post("Terhubung ✓ ${entry.modeLabel} → $target")
                return true
            }
            Thread.sleep(250)
        }
        LogBus.post("Tidak terhubung dalam 6 detik — cek mode/host/port/UUID/password")
        return false
    }

    fun stop() {
        try { process?.destroy() } catch (_: Exception) {}
        try { process?.destroyForcibly() } catch (_: Exception) {}
        process = null
        ready = false
    }

    private fun isPortOpen(host: String, port: Int): Boolean = try {
        Socket().use { s ->
            s.connect(InetSocketAddress(host, port), 500)
            true
        }
    } catch (e: Exception) {
        false
    }

    private fun buildConfig(): String {
        val sni = entry.sni.ifEmpty { entry.serverIP }
        val host = entry.v2Host.ifEmpty { entry.serverIP }
        val fp = entry.v2Fp.ifEmpty { "chrome" }

        // SlowDNS aktif: xray dihubungkan ke tunnel DNS lokal (dnstt-client).
        // Fork dnstt-server autoscript KLMPK merouting stream per path HTTP,
        // jadi transport di dalam tunnel WAJIB ws dan TANPA TLS (TLS off).
        // Dua kontrak listener (sesuai engine dnstt yang aktif):
        //  - engine 1FT (listener SOCKS5): xray menyambung ala 1FTunnel —
        //    outbound utama di-sembulkan lewat outbound socks "dnstt"
        //    (sockopt.dialerProxy); target = server asli, byte ws tetap
        //    telanjang di dalam stream sehingga routing per path server
        //    tetap bekerja.
        //  - fork lama (listener raw): ws telanjang langsung ke 127.0.0.1:7505.
        val sdnsOn = entry.sdns
        val viaSocksTunnel = sdnsOn && DnsttEngine.socksListener
        val addr = when {
            !sdnsOn -> entry.serverIP
            viaSocksTunnel -> entry.serverIP   // target asli lewat CONNECT
            else -> "127.0.0.1"
        }
        val port = when {
            !sdnsOn -> entry.connectPort
            viaSocksTunnel -> entry.connectPort
            else -> DnsttEngine.PORT
        }
        val net = if (sdnsOn) "ws" else entry.v2Net
        val useTls = entry.v2TLS && !sdnsOn
        val usePbk = entry.v2Pbk.isNotEmpty() && !sdnsOn
        val path = entry.v2Path.ifEmpty { "/" }

        // security: reality > tls > none (reality ditandai adanya public key pbk)
        val securityPart = when {
            usePbk ->
                """"security": "reality",
        "realitySettings": {"serverName": "$sni", "fingerprint": "$fp",
          "publicKey": "${entry.v2Pbk}", "shortId": "${entry.v2Sid}"}"""
            useTls -> {
                val alpn = if (entry.v2Alpn.isNotEmpty())
                    """, "alpn": [${entry.v2Alpn.split(",").joinToString(", ") { "\"${it.trim()}\"" }}]"""
                else ""
                val pin = if (entry.v2Pin.isNotEmpty())
                    """, "pinnedPeerCertSha256": "${entry.v2Pin.lowercase()}"""" else ""
                """"security": "tls",
        "tlsSettings": {"serverName": "$sni", "allowInsecure": true$alpn$pin}"""
            }
            else -> """"security": "none""""
        }

        // transport sesuai field net dari link import
        val transportPart = when (net) {
            "grpc" -> """"network": "grpc",
        "grpcSettings": {"serviceName": "$path", "multiMode": false}"""
            "xhttp", "splithttp" -> """"network": "xhttp",
        "xhttpSettings": {"path": "$path", "host": "$host", "mode": "auto"}"""
            "httpupgrade" -> """"network": "httpupgrade",
        "httpupgradeSettings": {"path": "$path", "host": "$host"}"""
            "h2", "http" -> """"network": "h2",
        "h2Settings": {"path": "$path", "host": ["$host"]}"""
            "tcp" -> """"network": "tcp",
        "tcpSettings": {"header": {"type": "none"}}"""
            else -> """"network": "ws",
        "wsSettings": {"path": "$path", "headers": {"Host": "$host"}}"""
        }
        val sockoptPart = if (viaSocksTunnel)
            // dialerProxy: koneksi TCP outbound utama dibuka MELALUI outbound
            // "dnstt" (socks ke listener binary 1FT) — chain ala 1FTunnel.
            """"sockopt": {"tcpNoDelay": true, "tcpKeepAliveInterval": 15, "dialerProxy": "dnstt"}"""
        else
            """"sockopt": {"tcpNoDelay": true, "tcpKeepAliveInterval": 15}"""
        val stream = "{$securityPart,\n        $transportPart,\n        $sockoptPart}"

        val flowPart = if (entry.v2Flow.isNotEmpty()) """, "flow": "${entry.v2Flow}"""" else ""
        // Jalur khusus HC "SSH via Xray": proto SSH dibawa lewat outbound
        // Xray — protokolnya dari field XProto, kredensialnya dari XUser
        // (kosong = pakai username SSH). Mode Xray biasa tidak berubah.
        val effProto = if (entry.proto == "ssh") entry.xProto else entry.proto
        val effUser = if (entry.proto == "ssh" && entry.xUser.isNotEmpty()) entry.xUser else entry.user
        val outbound = when (effProto) {
            "vless" -> """
    {
      "tag": "proxy",
      "protocol": "vless",
      "settings": {"vnext": [{"address": "${addr}", "port": ${port},
        "users": [{"id": "${effUser}", "encryption": "none"$flowPart, "email": "klmpk"}]}]},
      "streamSettings": $stream
    }
""".trimEnd()
            "trojan" -> """
    {
      "tag": "proxy",
      "protocol": "trojan",
      "settings": {"servers": [{"address": "${addr}", "port": ${port},
        "password": "${effUser}"}]},
      "streamSettings": $stream
    }
""".trimEnd()
            "ss" -> """
    {
      "tag": "proxy",
      "protocol": "shadowsocks",
      "settings": {"servers": [{"address": "${addr}", "port": ${port},
        "method": "${entry.ssMethod}", "password": "${effUser}"}]},
      "streamSettings": $stream
    }
""".trimEnd()
            else -> """
    {
      "tag": "proxy",
      "protocol": "vmess",
      "settings": {"vnext": [{"address": "${addr}", "port": ${port},
        "users": [{"id": "${effUser}", "alterId": ${entry.v2Aid}, "security": "auto", "email": "klmpk"}]}]},
      "streamSettings": $stream
    }
""".trimEnd()
        }
        // QUIC (UDP 443) JANGAN di-tunnel-kan: QUIC lewat transport TCP
        // membuat speedtest nyangkut menunggu timeout sebelum fallback ke
        // TCP → terasa lemot. Blackhole membuat gagal INSTAN → app langsung
        // pakai TCP. UDP 53 di SlowDNS keluar direct (DNS dijawab jaringan
        // asli — proses app di-exclude dari VPN); di mode lain DNS sudah
        // dijawab mapdns, jadi 53 ikut dibuang.
        val routingPart = if (sdnsOn) """
  "routing": {"rules": [
    {"type": "field", "outboundTag": "blackhole", "network": "udp", "port": "443"},
    {"type": "field", "outboundTag": "direct", "network": "udp", "port": "53"}
  ]},""" else """
  "routing": {"rules": [
    {"type": "field", "outboundTag": "blackhole", "network": "udp", "port": "53,443"}
  ]},"""
        // Outbound dialer: hanya saat engine 1FT (listener SOCKS5) aktif.
        val dialerOutbound = if (viaSocksTunnel)
            """
    {"tag": "dnstt", "protocol": "socks",
      "settings": {"address": "127.0.0.1", "port": ${DnsttEngine.PORT}}},
""".trimEnd()
        else ""
        return """
{
  "log": {"loglevel": "warning"},$routingPart
  "inbounds": [
    {
      "tag": "sock",
      "listen": "127.0.0.1",
      "port": $socksPort,
      "protocol": "socks",
      "settings": {"auth": "noauth", "udp": true, "ip": "127.0.0.1"}
    }
  ],
  "outbounds": [
$dialerOutbound
$outbound,
    {"tag": "direct", "protocol": "freedom"},
    {"tag": "blackhole", "protocol": "blackhole"}
  ]
}
"""
    }
}
