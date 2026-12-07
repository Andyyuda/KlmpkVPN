package com.klmpk.vpn

import com.jcraft.jsch.ChannelDirectTCPIP
import com.jcraft.jsch.JSch
import com.jcraft.jsch.Logger
import com.jcraft.jsch.Session
import com.jcraft.jsch.UIKeyboardInteractive
import com.jcraft.jsch.UserInfo

/** Manajemen sesi SSH (JSch) dengan handshake via InjectSocketFactory. */
class SshManager(private val p: Profile) {

    private var session: Session? = null

    companion object {
        private var loggerInstalled = false
        fun installLogger() {
            if (loggerInstalled) return
            loggerInstalled = true
            runCatching {
                JSch.setLogger(object : Logger {
                    override fun isEnabled(level: Int): Boolean = true
                    override fun log(level: Int, message: String) {
                        LogBus.line("[ssh] $message")
                    }
                })
            }
        }
    }

    @Synchronized
    fun connect() {
        installLogger()
        val port = p.serverPort.toIntOrNull()?.takeIf { it in 1..65535 } ?: 22
        val jsch = JSch()
        val s = jsch.getSession(p.serverUser, p.serverIP, port)
        s.setPassword(p.serverPass)
        s.setConfig("StrictHostKeyChecking", "no")
        s.setConfig("PreferredAuthentications", "password,keyboard-interactive")
        s.setSocketFactory(InjectSocketFactory(p))
        s.timeout = 20000
        s.setServerAliveInterval(15000)
        s.setServerAliveCountMax(3)
        s.userInfo = object : UserInfo, UIKeyboardInteractive {
            override fun getPassphrase(): String? = null
            override fun getPassword(): String = p.serverPass
            override fun promptPassword(message: String?): Boolean = true
            override fun promptPassphrase(message: String?): Boolean = true
            override fun promptYesNo(message: String?): Boolean = true
            override fun showMessage(message: String?) {
                LogBus.line("[ssh] ${message ?: ""}")
            }

            override fun promptKeyboardInteractive(
                destination: String?, name: String?, instruction: String?,
                prompts: Array<out String>?,
                echo: BooleanArray?
            ): Array<out String>? = null
        }
        LogBus.line("SSH handshake ${p.serverIP}:$port user=${p.serverUser}")
        s.connect()
        session = s
        LogBus.line("SSH TERHUBUNG ✓ (${s.serverVersion ?: "server"})")
    }

    @Synchronized
    fun openTunnel(host: String, port: Int): ChannelDirectTCPIP? {
        val s = session ?: return null
        return try {
            val ch = s.openChannel("direct-tcpip") as ChannelDirectTCPIP
            ch.setHost(host)
            ch.setPort(port)
            ch.connect(15000)
            ch
        } catch (e: Exception) {
            LogBus.line("tunnel ke $host:$port gagal: ${e.message}")
            null
        }
    }

    @Synchronized
    fun disconnect() {
        runCatching { session?.disconnect() }
        session = null
        LogBus.line("SSH diputus")
    }
}
