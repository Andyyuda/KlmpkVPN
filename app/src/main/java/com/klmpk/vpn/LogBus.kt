package com.klmpk.vpn

import java.text.SimpleDateFormat
import java.util.ArrayDeque
import java.util.Date
import java.util.Locale

/** Ring buffer log yang tampil di layar utama + logcat. */
object LogBus {
    private const val MAX = 600
    private val lines = ArrayDeque<String>()
    private val listeners = mutableListOf<(String) -> Unit>()
    private val fmt = SimpleDateFormat("HH:mm:ss", Locale.US)

    @Synchronized
    fun line(s: String) {
        val l = fmt.format(Date()) + "  " + s
        lines.addLast(l)
        while (lines.size > MAX) lines.removeFirst()
        android.util.Log.i("KlmpkVPN", s)
        listeners.toList().forEach { runCatching { it(l) } }
    }

    @Synchronized
    fun dump(): String = lines.joinToString("\n")

    @Synchronized
    fun listen(cb: (String) -> Unit) { listeners.add(cb) }

    @Synchronized
    fun unlisten(cb: (String) -> Unit) { listeners.remove(cb) }
}

/** Logger kecil kompatibel dgn kode hasil adaptasi (menggantikan ktx.Logs). */
object Logs {
    fun w(t: Throwable) { LogBus.line("W: ${t.message ?: t.javaClass.simpleName}") }
    fun w(msg: String) { LogBus.line("W: $msg") }
}

/** Status VPN yang dipantau UI. */
object VpnState {
    enum class St { DISCONNECTED, CONNECTING, CONNECTED, STOPPING }

    @Volatile var st: St = St.DISCONNECTED
    @Volatile var connectedAt: Long = 0L
    @Volatile var label: String = ""
    private val listeners = mutableListOf<() -> Unit>()

    @Synchronized
    fun set(s: St, label: String = "") {
        st = s
        if (s == VpnState.St.CONNECTED) connectedAt = System.currentTimeMillis()
        if (s == VpnState.St.DISCONNECTED) connectedAt = 0L
        if (label.isNotEmpty()) this.label = label
        listeners.toList().forEach { runCatching { it() } }
    }

    @Synchronized
    fun listen(cb: () -> Unit) { listeners.add(cb) }

    @Synchronized
    fun unlisten(cb: () -> Unit) { listeners.remove(cb) }
}
