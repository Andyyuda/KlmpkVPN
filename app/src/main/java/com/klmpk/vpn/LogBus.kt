package com.klmpk.vpn

import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

object LogBus {
    private val lines = ArrayDeque<String>()

    @Volatile
    var listener: ((String) -> Unit)? = null

    @Synchronized
    fun post(msg: String) {
        val ts = SimpleDateFormat("HH:mm:ss", Locale.US).format(Date())
        val line = "[$ts] $msg"
        lines.addLast(line)
        while (lines.size > 300) lines.removeFirst()
        listener?.invoke(line)
    }

    @Synchronized
    fun snapshot(): String = lines.joinToString("\n")

    @Synchronized
    fun clear() {
        lines.clear()
    }
}
