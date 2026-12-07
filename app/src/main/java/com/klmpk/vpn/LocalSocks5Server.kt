package com.klmpk.vpn

import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import kotlin.concurrent.thread

/**
 * Server SOCKS5 lokal (127.0.0.1) — target libcore tun outbound.
 * Hanya mendukung CMD CONNECT (UDP tidak lewat SSH).
 */
class LocalSocks5Server(private val ssh: SshManager) : Thread("klmpk-socks5") {

    @Volatile private var running = false
    private lateinit var server: ServerSocket
    var port: Int = 10808
        private set

    /** Bind server, return port aktual. */
    fun startServer(): Int {
        var lastError: Exception? = null
        for (attempt in 0 until 20) {
            try {
                val candidate = ServerSocket()
                candidate.bind(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 10808 + attempt))
                server = candidate
                port = candidate.localPort
                running = true
                this.start()
                LogBus.line("SOCKS5 lokal listen 127.0.0.1:$port")
                return port
            } catch (e: Exception) {
                lastError = e
            }
        }
        throw lastError ?: Exception("gagal bind SOCKS5")
    }

    fun stopServer() {
        running = false
        runCatching { if (::server.isInitialized) server.close() }
    }

    override fun run() {
        while (running) {
            val client: Socket = try {
                server.accept()
            } catch (e: Exception) {
                if (running) LogBus.line("socks accept stop: ${e.message}")
                break
            }
            thread(name = "socks-conn", isDaemon = true) {
                handle(client)
            }
        }
        running = false
    }

    private fun handle(client: Socket) {
        val input = client.getInputStream()
        val output = client.getOutputStream()
        try {
            client.tcpNoDelay = true

            // greeting
            val head = ByteArray(2)
            readFully(input, head)
            if (head[0].toInt() != 5) { client.close(); return }
            val nMethods = head[1].toInt() and 0xFF
            val methods = ByteArray(nMethods)
            readFully(input, methods)
            // pilih no-auth (0x00)
            output.write(byteArrayOf(5, 0))
            output.flush()

            // request
            val req = ByteArray(4)
            readFully(input, req)
            if (req[1].toInt() != 1) { // hanya CONNECT
                output.write(byteArrayOf(5, 7, 0, 1, 0, 0, 0, 0, 0, 0))
                output.flush()
                client.close()
                return
            }
            val host: String
            when (req[3].toInt()) {
                1 -> {
                    val b = ByteArray(4)
                    readFully(input, b)
                    host = InetAddress.getByAddress(b).hostAddress ?: ""
                }
                3 -> {
                    val len = ByteArray(1)
                    readFully(input, len)
                    val b = ByteArray(len[0].toInt() and 0xFF)
                    readFully(input, b)
                    host = String(b, Charsets.ISO_8859_1)
                }
                4 -> {
                    val b = ByteArray(16)
                    readFully(input, b)
                    host = InetAddress.getByAddress(b).hostAddress ?: ""
                }
                else -> {
                    client.close()
                    return
                }
            }
            val pb = ByteArray(2)
            readFully(input, pb)
            val port = ((pb[0].toInt() and 0xFF) shl 8) or (pb[1].toInt() and 0xFF)

            val channel = ssh.openTunnel(host, port)
            if (channel == null) {
                output.write(byteArrayOf(5, 1, 0, 1, 0, 0, 0, 0, 0, 0))
                output.flush()
                client.close()
                return
            }

            // sukses
            output.write(byteArrayOf(5, 0, 0, 1, 0, 0, 0, 0, 0, 0))
            output.flush()

            val up = channel.inputStream   // dari remote
            val down = channel.outputStream
            val t1 = pipe(input, down, "socks-up")
            val t2 = pipe(up, output, "socks-down")
            t1.join()
            t2.join()
            runCatching { channel.disconnect() }
        } catch (e: Exception) {
            // klien mati / handshake salah — diamkan
        } finally {
            runCatching { client.close() }
        }
    }

    private fun readFully(input: InputStream, buf: ByteArray) {
        var off = 0
        while (off < buf.size) {
            val n = input.read(buf, off, buf.size - off)
            if (n < 0) throw java.io.EOFException("socks streamEOF")
            off += n
        }
    }

    private fun pipe(a: InputStream, b: OutputStream, name: String) = thread(name = name, isDaemon = true) {
        try {
            val buf = ByteArray(65536)
            while (true) {
                val n = a.read(buf)
                if (n < 0) break
                b.write(buf, 0, n)
                b.flush()
            }
        } catch (_: Exception) {
        } finally {
            runCatching { a.close() }
            runCatching { b.close() }
        }
    }
}
