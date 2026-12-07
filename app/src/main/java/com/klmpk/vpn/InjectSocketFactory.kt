package com.klmpk.vpn

import com.jcraft.jsch.SocketFactory
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.security.SecureRandom
import java.security.cert.X509Certificate
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * SocketFactory JSch yang menambahkan payload injection / SSL (SNI)
 * sebelum handshake SSH — inti mode injector.
 */
class InjectSocketFactory(private val p: Profile) : SocketFactory {

    private fun targetHost(): String = p.proxyIP.ifBlank { p.serverIP }
    private fun targetPort(): Int {
        val s = p.proxyPort.ifBlank { p.serverPort }
        return s.toIntOrNull()?.takeIf { it in 1..65535 } ?: 22
    }

    private fun useSsl(): Boolean = p.mode == "ssl" || p.mode == "payload_ssl"
    private fun usePayload(): Boolean =
        (p.mode == "payload" || p.mode == "payload_ssl") && p.payload.isNotBlank()

    private fun trustAll(): SSLContext {
        val tm = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
            override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
            override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
        }
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(null, arrayOf<TrustManager>(tm), SecureRandom())
        return ctx
    }

    private fun buildSocket(timeoutMs: Int): Socket {
        val host = targetHost()
        val port = targetPort()
        LogBus.line("connect -> $host:$port (mode ${p.mode})")

        var s = Socket()
        runCatching { s.tcpNoDelay = true }
        KlmpkState.vpnService?.protect(s)
        s.connect(InetSocketAddress(host, port), timeoutMs)

        if (useSsl()) {
            val sslCtx = trustAll()
            val ssl = sslCtx.socketFactory.createSocket(s, host, port, true) as SSLSocket
            runCatching {
                if (BuildHook.sdk() >= 24 && p.sni.isNotBlank()) {
                    val params = ssl.sslParameters
                    params.serverNames = listOf(SNIHostName(p.sni))
                    params.endpointIdentificationAlgorithm = ""
                    ssl.sslParameters = params
                }
            }.onFailure { Logs.w("SNI skip: ${it.message}") }
            ssl.startHandshake()
            s = ssl
            LogBus.line("TLS tersambung ke $host:$port" +
                if (p.sni.isNotBlank()) " (SNI: ${p.sni})" else "")
        }

        if (usePayload()) {
            val raw = PayloadKit.normalize(PayloadKit.expand(p.payload, p))
            val out = s.getOutputStream()
            out.write(raw.toByteArray(Charsets.ISO_8859_1))
            out.flush()
            LogBus.line("payload terkirim (${raw.length} B)")
            // tunggu balasan header server (boleh timeout, tetap lanjut)
            try {
                s.soTimeout = 8000
                val firstLine = readHeader(s.getInputStream())
                LogBus.line(if (firstLine.isNotBlank()) "server: $firstLine" else "server: (tanpa header)")
            } catch (e: Exception) {
                LogBus.line("no payload response (${e.javaClass.simpleName}) — lanjut")
            } finally {
                runCatching { s.soTimeout = 0 }
            }
        }
        return s
    }

    /** Baca header HTTP sampai CRLF ganda; return baris pertama. */
    private fun readHeader(input: InputStream): String {
        val buf = StringBuilder()
        val sb = ByteArray(1)
        var count = 0
        while (count < 8192) {
            val n = input.read(sb)
            if (n < 0) break
            buf.append(sb[0].toInt().toChar())
            count++
            val t = buf.toString()
            if (t.endsWith("\r\n\r\n")) break
        }
        return buf.toString().split("\r\n").firstOrNull()?.trim() ?: ""
    }

    override fun createSocket(host: String?, port: Int): Socket = buildSocket(20000)

    override fun getInputStream(socket: Socket?): InputStream = socket!!.getInputStream()
    override fun getOutputStream(socket: Socket?): OutputStream = socket!!.getOutputStream()
}

/** Helper kecil versi SDK (hindari import Build di banyak tempat). */
object BuildHook {
    fun sdk(): Int = android.os.Build.VERSION.SDK_INT
}
