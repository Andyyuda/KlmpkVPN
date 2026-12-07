package com.klmpk.vpn

import com.klmpk.vpn.Profile as P

/** Template payload + ekspansi placeholder gaya injector klasik. */
object PayloadKit {

    val PLACEHOLDERS = listOf(
        "host", "port", "ssh_host", "ssh_port", "proxy_ip", "proxy_port",
        "sni", "cr", "lf", "crlf", "r", "n", "random"
    )

    /** Contoh payload siap pakai. */
    val PRESETS: List<Pair<String, String>> = listOf(
        "GET Net Data" to
            "GET http://[host]/ HTTP/1.1[crlf]Host: [host][crlf]Connection: Keep-Alive[crlf]User-Agent: Mozilla/5.0 (Android)[crlf][crlf]",
        "CONNECT 443" to
            "CONNECT [ssh_host]:[ssh_port] HTTP/1.1[crlf]Host: [host][crlf]Proxy-Connection: keep-alive[crlf][crlf]",
        "GET Front SNI" to
            "GET https://[sni]/ HTTP/1.1[crlf]Host: [sni][crlf]Connection: Keep-Alive[crlf][crlf]"
    )

    fun expand(payload: String, p: P): String {
        val ctx = mapOf<String, String>(
            "host" to (p.proxyIP.ifBlank { p.serverIP }),
            "port" to (p.proxyPort.ifBlank { p.serverPort }),
            "ssh_host" to p.serverIP,
            "ssh_port" to p.serverPort,
            "proxy_ip" to p.proxyIP,
            "proxy_port" to p.proxyPort,
            "sni" to p.sni.ifBlank { p.serverIP },
            "cr" to "\r",
            "lf" to "\n",
            "crlf" to "\r\n",
            "r" to "\r",
            "n" to "\n",
            "random" to java.util.UUID.randomUUID().toString().replace("-", "").take(16),
        )
        var out = payload
        for ((k, v) in ctx) {
            out = out.replace("[${k}]", v, ignoreCase = true)
        }
        return out
    }

    /** Pastikan payload berakhir dgn CRLF ganda agar request HTTP valid. */
    fun normalize(raw: String): String {
        var s = raw
        if (!s.endsWith("\r\n\r\n")) {
            while (s.endsWith("\r") || s.endsWith("\n")) s = s.dropLast(1)
            s += "\r\n\r\n"
        }
        return s
    }
}
