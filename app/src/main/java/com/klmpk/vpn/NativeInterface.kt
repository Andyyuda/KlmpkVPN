package com.klmpk.vpn

import android.annotation.SuppressLint
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.SystemClock
import android.system.OsConstants
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.util.Collections
import java.util.IdentityHashMap
import java.util.WeakHashMap
import libcore.BoxPlatformInterface
import libcore.InterfaceUpdateListener
import libcore.Libcore
import libcore.NB4AInterface
import libcore.NetworkInterface as LibcoreNetworkInterface
import libcore.NetworkInterfaceIterator
import libcore.StringIterator

/**
 * Jembatan libcore (Go) <-> Android untuk KlmpkVPN SSH edition.
 * Diadaptasi dari NekoBoxForAndroid (GPL-3.0).
 */
class NativeInterface(private val app: KlmpkApp) : NB4AInterface, BoxPlatformInterface {

    // ---- NB4AInterface ----

    override fun useOfficialAssets(): Boolean = true

    override fun selector_OnProxySelected(selectorTag: String, tag: String) {
        // tidak ada selector group di app simpel ini
    }

    // ---- BoxPlatformInterface ----

    override fun autoDetectInterfaceControl(fd: Int) {
        KlmpkState.vpnService?.protect(fd)
    }

    override fun openTun(singTunOptionsJson: String, tunPlatformOptionsJson: String): Long {
        val svc = KlmpkState.vpnService ?: throw Exception("VpnService belum jalan")
        return svc.startVpn(singTunOptionsJson, tunPlatformOptionsJson).toLong()
    }

    override fun useProcFS(): Boolean = Build.VERSION.SDK_INT < Build.VERSION_CODES.Q

    override fun findConnectionOwner(
        ipProto: Int, srcIp: String, srcPort: Int, destIp: String, destPort: Int
    ): Int {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return -1
        return try {
            app.connectivity.getConnectionOwnerUid(
                ipProto, InetSocketAddress(srcIp, srcPort), InetSocketAddress(destIp, destPort)
            )
        } catch (e: Throwable) {
            -1
        }
    }

    override fun packageNameByUid(uid: Int): String {
        if (uid < 0) return ""
        if (uid <= 1000L) return "android"
        return try {
            app.packageManager.getPackagesForUid(uid)?.firstOrNull() ?: ""
        } catch (e: Throwable) {
            ""
        }
    }

    override fun uidByPackageName(packageName: String): Int {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                app.packageManager.getPackageUid(packageName, 0)
            } else {
                @Suppress("DEPRECATION")
                app.packageManager.getApplicationInfo(packageName, 0).uid
            }
        } catch (e: Throwable) {
            -1
        }
    }

    override fun wifiState(): String = ""

    // ---- monitor interface default (wajib utk dial path sing-box) ----

    private val callbacks = Collections.synchronizedMap(
        IdentityHashMap<InterfaceUpdateListener, Any>()
    )

    override fun startDefaultInterfaceMonitor(listener: InterfaceUpdateListener?) {
        if (listener == null) return
        // lapor kondisi sekarang dulu (synchronous) supaya dial pertama tidak gagal
        reportNow(listener, null)
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                if (callbacks.containsKey(listener)) reportNow(listener, network)
            }

            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                if (callbacks.containsKey(listener)) reportNow(listener, network)
            }

            override fun onLost(network: Network) {
                if (callbacks.containsKey(listener)) reportNow(listener, null)
            }
        }
        callbacks[listener] = cb
        val cm = app.connectivity
        try {
            if (Build.VERSION.SDK_INT >= 24) {
                cm.registerDefaultNetworkCallback(cb)
            } else {
                cm.registerNetworkCallback(
                    NetworkRequest.Builder()
                        .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                        .build(),
                    cb
                )
            }
        } catch (e: Throwable) {
            Logs.w("monitor interface: ${e.message}")
        }
    }

    override fun closeDefaultInterfaceMonitor(listener: InterfaceUpdateListener?) {
        if (listener == null) return
        val cb = callbacks.remove(listener)
        if (cb is ConnectivityManager.NetworkCallback) {
            runCatching { app.connectivity.unregisterNetworkCallback(cb) }
        }
    }

    @SuppressLint("MissingPermission")
    private fun reportNow(listener: InterfaceUpdateListener, network: Network?) {
        try {
            val cm = app.connectivity
            var net = network
            if (net == null) {
                if (Build.VERSION.SDK_INT >= 23) {
                    net = cm.activeNetwork
                }
                if (net == null) {
                    // API 21-22 atau tidak ada: pilih kandidat pertama non-VPN dgn internet
                    for (n in cm.allNetworks) {
                        val caps = cm.getNetworkCapabilities(n) ?: continue
                        if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                            !caps.hasCapability(NetworkCapabilities.TRANSPORT_VPN)
                        ) {
                            net = n
                            break
                        }
                    }
                }
            }
            val lp = cm.getLinkProperties(net) ?: return
            val iface = NetworkInterface.getByName(lp.interfaceName) ?: return
            listener.updateDefaultInterface(lp.interfaceName, iface.index)
        } catch (e: Throwable) {
            // biarkan event callback berikutnya yang melapor
        }
    }

    // ---- enumerasi interface (dipakai dial path sing-box) ----

    private var cachedInterfaces: List<LibcoreNetworkInterface>? = null
    private var lastInterfaceFetchTime = 0L

    override fun getInterfaces(): NetworkInterfaceIterator {
        val now = SystemClock.elapsedRealtime()
        val cached = cachedInterfaces
        if (cached != null && now - lastInterfaceFetchTime < 1000L) {
            return InterfaceArray(cached.iterator(), cached.size)
        }
        @Suppress("DEPRECATION") val networks = app.connectivity.allNetworks
        val networkInterfaces = NetworkInterface.getNetworkInterfaces().toList()
        val activeUnderlying = KlmpkState.underlyingNetwork
        val candidates = networks.mapNotNull { network ->
            val linkProperties = app.connectivity.getLinkProperties(network)
                ?: return@mapNotNull null
            val networkCapabilities = app.connectivity.getNetworkCapabilities(network)
                ?: return@mapNotNull null
            if (networkCapabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                return@mapNotNull null
            }
            Triple(network, linkProperties, networkCapabilities)
        }
        val hasValidatedInternet = candidates.any { (_, _, caps) ->
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        }
        val filteredCandidates = if (hasValidatedInternet) {
            candidates.filter { (network, _, caps) ->
                network == activeUnderlying || caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
            }
        } else {
            candidates
        }.sortedByDescending { it.first == activeUnderlying }

        val interfaces = mutableListOf<LibcoreNetworkInterface>()
        for ((_, linkProperties, networkCapabilities) in filteredCandidates) {
            val boxInterface = LibcoreNetworkInterface()
            boxInterface.name = linkProperties.interfaceName
            val networkInterface = networkInterfaces.find { it.name == boxInterface.name } ?: continue
            boxInterface.dnsServer = linkProperties.dnsServers.mapNotNull { it.hostAddress }
                .let { it.toStringIterator() }
            boxInterface.type = when {
                networkCapabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> Libcore.InterfaceTypeWIFI
                networkCapabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> Libcore.InterfaceTypeCellular
                networkCapabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> Libcore.InterfaceTypeEthernet
                else -> Libcore.InterfaceTypeOther
            }
            boxInterface.index = networkInterface.index
            runCatching { boxInterface.mtu = networkInterface.mtu }
            boxInterface.addresses = networkInterface.interfaceAddresses.map { it.toPrefix() }
                .let { it.toStringIterator() }
            var dumpFlags = 0
            if (networkCapabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) {
                dumpFlags = OsConstants.IFF_UP or OsConstants.IFF_RUNNING
            }
            if (networkInterface.isLoopback) dumpFlags = dumpFlags or OsConstants.IFF_LOOPBACK
            if (networkInterface.isPointToPoint) dumpFlags = dumpFlags or OsConstants.IFF_POINTOPOINT
            if (networkInterface.supportsMulticast()) dumpFlags = dumpFlags or OsConstants.IFF_MULTICAST
            boxInterface.flags = dumpFlags
            boxInterface.metered =
                !networkCapabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
            interfaces.add(boxInterface)
        }
        cachedInterfaces = interfaces
        lastInterfaceFetchTime = now
        return InterfaceArray(interfaces.iterator(), interfaces.size)
    }

    private class InterfaceArray(
        private val iterator: Iterator<LibcoreNetworkInterface>,
        private val size: Int,
    ) : NetworkInterfaceIterator {
        override fun hasNext(): Boolean = iterator.hasNext()
        override fun next(): LibcoreNetworkInterface = iterator.next()
        override fun length(): Int = size
    }
}

private fun Iterable<String>.toStringIterator(): StringIterator {
    val data = this.toList()
    return object : StringIterator {
        private val it = data.iterator()
        override fun hasNext(): Boolean = it.hasNext()
        override fun next(): String = it.next()
        override fun length(): Int = data.size
    }
}

private fun java.net.InterfaceAddress.toPrefix(): String {
    val addr = address.hostAddress ?: return ""
    val prefixLen = if (addr.contains(":")) networkPrefixLength else networkPrefixLength
    return if (addr.contains(":")) "$addr/${networkPrefixLength}" else "$addr/$networkPrefixLength"
}
