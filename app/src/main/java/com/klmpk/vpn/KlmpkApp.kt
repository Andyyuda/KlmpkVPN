package com.klmpk.vpn

import android.app.Application
import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.os.Build
import libcore.Libcore
import moe.matsuri.nb4a.net.LocalResolverImpl
import java.io.File

/** State global lintas komponen (main process). */
object KlmpkState {
    @Volatile var vpnService: SshVpnService? = null
    @Volatile var underlyingNetwork: Network? = null
}

class KlmpkApp : Application() {

    val connectivity: ConnectivityManager
        get() = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager

    override fun onCreate() {
        super.onCreate()
        instance = this
        ConfigStore.init(this)
        ConfigStore.loadDefaultIfEmpty(this)
    }

    companion object {
        @Volatile var instance: KlmpkApp? = null
        @Volatile private var coreReady = false

        /** Panggil sekali sebelum newSingBoxInstance (thread-safe). */
        fun initCoreOnce(app: KlmpkApp) {
            if (coreReady) return
            synchronized(KlmpkApp::class.java) {
                if (coreReady) return
                val ni = NativeInterface(app)
                val ext: File = app.getExternalFilesDir(null) ?: app.filesDir
                ext.mkdirs()
                val process = if (Build.VERSION.SDK_INT >= 24) {
                    @Suppress("DEPRECATION")
                    runCatching { Application.getProcessName() }.getOrNull() ?: ""
                } else ""
                Libcore.initCore(
                    process,
                    app.cacheDir.absolutePath + "/",
                    app.filesDir.absolutePath + "/",
                    ext.absolutePath + "/",
                    100,   // maxLogSizeKb
                    true,  // logEnable
                    ni,    // NB4AInterface
                    ni,    // BoxPlatformInterface
                    LocalResolverImpl
                )
                coreReady = true
                LogBus.line("libcore diinisialisasi")
            }
        }

        fun logW(t: Throwable) {
            LogBus.line("W: ${t.message ?: t.javaClass.simpleName}")
        }
    }
}
