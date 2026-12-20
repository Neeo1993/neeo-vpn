package com.neeovpn.android.core

import android.content.BroadcastReceiver
import android.content.IntentFilter
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.provider.Settings
import android.util.Log
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import com.neeovpn.android.service.NeeoTileService
import com.neeovpn.android.service.NeeoVpnService
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

class CoreRuntime(private val appContext: Context) : CoreCallback {
    companion object {
        private const val TAG = "NeeoCoreRuntime"
    }

    @Volatile
    internal var uiSession: UiSession? = null
        private set

    @Volatile
    var lastState: String = "disconnected"
        private set

    @Volatile
    var lastNode: String = ""
        private set

    @Volatile
    var lastMode: String = "CONFIG"
        private set

    @Volatile
    private var permissionRequester: ((Intent) -> Unit)? = null

    @Volatile
    private var pendingPermLatch: CountDownLatch? = null

    @Volatile
    private var pendingPermGranted: Boolean = false

    @Volatile
    private var defaultNetCallback: ConnectivityManager.NetworkCallback? = null
    @Volatile
    private var idleReceiver: BroadcastReceiver? = null
    private var netMonitorThread: android.os.HandlerThread? = null

    @Volatile
    private var physicalSystemDns: String = ""

    private val uidPackagesCache = ConcurrentHashMap<Int, List<String>>()

    @Volatile
    private var autoConnectChecked = false

    private val startLock = Any()

    fun maybeAutoConnectOnLaunch() {
        if (autoConnectChecked) return
        autoConnectChecked = true
        val session = uiSession ?: return
        // Only auto-connect without prompting if Android VPN consent was already granted earlier.
        if (VpnService.prepare(appContext) != null) return
        if (NeeoCoreBridge.nativeIsRunning()) return
        Thread {
            try {
                session.autoConnect()
            } catch (e: Throwable) {
                Log.w(TAG, "auto-connect on launch failed", e)
            }
        }.start()
    }

    internal fun ensureStarted(): UiSession {
        uiSession?.let { return it }
        synchronized(startLock) {
            uiSession?.let { return it }
            val dataDir = File(appContext.filesDir, "data")
            dataDir.mkdirs()
            val res = NeeoCoreBridge.nativeStartCore(dataDir.absolutePath, this)
            if (res.startsWith("ERROR:")) {
                throw IllegalStateException(res.removePrefix("ERROR:"))
            }
            // Seed the current network for manual strategy selection before
            // the first TUN is created. The live monitor owns later changes.
            runCatching {
                val cm = appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
                selectCurrentPhysicalNetwork(cm)?.let { emitNetwork(cm, it) }
            }
            return UiSession.fromNative(res).also { uiSession = it }
        }
    }

    fun registerPermissionRequester(fn: ((Intent) -> Unit)?) {
        permissionRequester = fn
    }

    fun onVpnPermissionResult(granted: Boolean) {
        pendingPermGranted = granted
        pendingPermLatch?.countDown()
    }

    override fun beforeStart(): String {
        val prepareIntent = VpnService.prepare(appContext)
        if (prepareIntent != null) {
            val req = permissionRequester
                ?: return "Откройте приложение Neeo VPN и предоставьте разрешение VPN"
            val latch = CountDownLatch(1)
            pendingPermGranted = false
            pendingPermLatch = latch
            req(prepareIntent)
            val completed = try {
                latch.await(60, TimeUnit.SECONDS)
            } catch (_: InterruptedException) {
                false
            }
            pendingPermLatch = null
            if (!completed || !pendingPermGranted) {
                return "Разрешение на создание VPN-подключения не предоставлено"
            }
        }

        val svcIntent = Intent(appContext, NeeoVpnService::class.java).apply {
            action = NeeoVpnService.ACTION_PREPARE_SERVICE
        }
        ContextCompat.startForegroundService(appContext, svcIntent)

        // Wait up to 5s for Android to bind NeeoVpnService instance
        val deadline = System.currentTimeMillis() + 5000L
        while (NeeoVpnService.activeInstance == null && System.currentTimeMillis() < deadline) {
            try {
                Thread.sleep(50)
            } catch (_: InterruptedException) {
                break
            }
        }
        if (NeeoVpnService.activeInstance == null) {
            return "Служба NeeoVpnService не успела запуститься"
        }
        return ""
    }

    // Neeo is excluded from its own local TUN. Check its actual default
    // network, without changing the process binding or taking ownership of fd.
    override fun diagnosticNetwork(fd: Int): String {
        return try {
            val cm = appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val network = cm.activeNetwork ?: return ""
            val caps = cm.getNetworkCapabilities(network) ?: return ""
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ||
                !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) return ""
            val type = when {
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
                else -> "other"
            }
            if (fd >= 0) {
                ParcelFileDescriptor.fromFd(fd).use { network.bindSocket(it.fileDescriptor) }
            }
            "$type:${network.networkHandle}"
        } catch (_: Exception) {
            ""
        }
    }

    override fun protectFd(fd: Int): Boolean {
        val svc = NeeoVpnService.activeInstance ?: return false
        return try {
            svc.protect(fd)
        } catch (e: Throwable) {
            Log.w(TAG, "protect($fd) failed", e)
            false
        }
    }

    override fun openTun(tunJson: String): Int {
        val svc = NeeoVpnService.activeInstance ?: return -1
        return svc.openTun(tunJson)
    }

    override fun closeTun() {
        NeeoVpnService.activeInstance?.closeTunAndStop()
    }

    override fun getSystemDns(): String {
        if (defaultNetCallback != null) {
            val cached = physicalSystemDns
            if (cached.isNotEmpty() && !cached.startsWith("172.19.0.")) {
                return cached
            }
        }
        return try {
            val cm = appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val selected = selectCurrentPhysicalNetwork(cm)
            if (selected != null) {
                val addr = cm.getLinkProperties(selected)?.dnsServers?.let(::physicalDns)
                if (!addr.isNullOrEmpty()) {
                    if (defaultNetCallback != null) {
                        physicalSystemDns = addr
                    }
                    return addr
                }
            }
            // Fallback: scan physical non-VPN internet networks with valid IPv4 DNS.
            @Suppress("DEPRECATION")
            for (net in cm.allNetworks) {
                val caps = cm.getNetworkCapabilities(net) ?: continue
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
                val lp = cm.getLinkProperties(net) ?: continue
                val addr = physicalDns(lp.dnsServers)
                if (!addr.isNullOrEmpty()) {
                    if (defaultNetCallback != null) {
                        physicalSystemDns = addr
                    }
                    return addr
                }
            }
            "1.1.1.1"
        } catch (_: Throwable) {
            "1.1.1.1"
        }
    }

    override fun getInterfacesJson(): String {
        return try {
            val cm = appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val arr = JSONArray()
            val seen = HashSet<String>()

            @Suppress("DEPRECATION")
            val networks = cm.allNetworks
            for (net in networks) {
                val caps = cm.getNetworkCapabilities(net) ?: continue
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
                val lp = cm.getLinkProperties(net) ?: continue
                val ifName = lp.interfaceName ?: continue
                if (!seen.add(ifName)) continue

                val nif = try {
                    NetworkInterface.getByName(ifName)
                } catch (_: Throwable) {
                    null
                }
                val idx = nif?.index ?: continue
                val mtu = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && lp.mtu > 0) {
                    lp.mtu
                } else {
                    nif.mtu.takeIf { it > 0 } ?: 1500
                }

                var flags = 0x1 or 0x40 // IFF_UP | IFF_RUNNING
                try {
                    if (nif.isLoopback) flags = flags or 0x8
                    if (nif.isPointToPoint) flags = flags or 0x10
                    if (nif.supportsMulticast()) flags = flags or 0x1000
                } catch (_: Throwable) {
                }

                val ifType = when {
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> 0
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> 1
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> 2
                    else -> 3
                }

                val addrsJson = JSONArray()
                for (la in lp.linkAddresses) {
                    val host = la.address?.hostAddress ?: continue
                    addrsJson.put("$host/${la.prefixLength}")
                }
                val dnsJson = JSONArray()
                for (d in lp.dnsServers) {
                    d.hostAddress?.let { dnsJson.put(it) }
                }
                val gwJson = JSONArray()
                for (r in lp.routes) {
                    if (r.isDefaultRoute) {
                        r.gateway?.hostAddress?.let { gwJson.put(it) }
                    }
                }
                val metered = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)

                val obj = JSONObject()
                obj.put("index", idx)
                obj.put("mtu", mtu)
                obj.put("name", ifName)
                obj.put("addresses", addrsJson)
                obj.put("flags", flags)
                obj.put("type", ifType)
                obj.put("dns_servers", dnsJson)
                obj.put("gateways", gwJson)
                obj.put("metered", metered)
                arr.put(obj)
            }
            arr.toString()
        } catch (e: Throwable) {
            Log.w(TAG, "getInterfacesJson failed", e)
            "[]"
        }
    }

    override fun findConnectionOwner(
        proto: Int,
        srcIp: String,
        srcPort: Int,
        dstIp: String,
        dstPort: Int
    ): String {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return ""
        return try {
            val cm = appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val uid = cm.getConnectionOwnerUid(
                proto,
                InetSocketAddress(srcIp, srcPort),
                InetSocketAddress(dstIp, dstPort)
            )
            if (uid < 0) return ""
            val pkgs = uidPackagesCache.computeIfAbsent(uid) {
                appContext.packageManager.getPackagesForUid(it)?.toList().orEmpty()
            }
            val obj = JSONObject()
            obj.put("user_id", uid)
            obj.put("user_name", pkgs.firstOrNull() ?: "")
            val pArr = JSONArray()
            for (p in pkgs) pArr.put(p)
            obj.put("package_names", pArr)
            obj.toString()
        } catch (_: Throwable) {
            ""
        }
    }

    @Synchronized
    override fun startDefaultInterfaceMonitor() {
        stopDefaultInterfaceMonitor()
        var registeredCb: ConnectivityManager.NetworkCallback? = null
        var thread: android.os.HandlerThread? = null
        try {
            val cm = appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            thread = android.os.HandlerThread("neeo-net-monitor").apply { start() }
            val handler = android.os.Handler(thread.looper)
            val cb = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) = refreshPhysicalNetwork(cm, this, network)
                override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) =
                    refreshPhysicalNetwork(cm, this, network)
                override fun onLinkPropertiesChanged(network: Network, linkProperties: android.net.LinkProperties) =
                    refreshPhysicalNetwork(cm, this, network)
                override fun onLost(network: Network) = refreshPhysicalNetwork(cm, this, lost = network)
            }
            val req = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            defaultNetCallback = cb
            netMonitorThread = thread
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                cm.registerBestMatchingNetworkCallback(req, cb, handler)
            } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                cm.registerNetworkCallback(req, cb, handler)
            } else {
                cm.registerNetworkCallback(req, cb)
            }
            registeredCb = cb
            val receiver = object : BroadcastReceiver() {
                override fun onReceive(context: Context, intent: Intent) {
                    handler.post {
                        try {
                            val power = context.getSystemService(Context.POWER_SERVICE) as PowerManager
                            if (!power.isDeviceIdleMode) refreshPhysicalNetwork(cm, cb)
                        } catch (_: Throwable) {
                        }
                    }
                }
            }
            ContextCompat.registerReceiver(appContext, receiver,
                IntentFilter(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED), ContextCompat.RECEIVER_NOT_EXPORTED)
            idleReceiver = receiver
            refreshPhysicalNetwork(cm, cb)
        } catch (e: Throwable) {
            if (registeredCb != null) {
                runCatching {
                    val cm = appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
                    cm.unregisterNetworkCallback(registeredCb)
                }
            }
            defaultNetCallback = null
            idleReceiver?.let { runCatching { appContext.unregisterReceiver(it) } }
            idleReceiver = null
            thread?.quitSafely()
            netMonitorThread = null
            physicalSystemDns = ""
            Log.w(TAG, "startDefaultInterfaceMonitor failed", e)
        }
    }

    // activeNetwork can be our own VPN. On older Android versions callbacks
    // also arrive for standby mobile data while Wi-Fi is still the best link.
    @Suppress("DEPRECATION")
    private fun selectCurrentPhysicalNetwork(
        cm: ConnectivityManager,
        preferred: Network? = null,
        lost: Network? = null
    ): Network? {
        val active = cm.activeNetwork
        val candidates = (listOfNotNull(preferred, active) + cm.allNetworks).distinct()
        val links = candidates.mapNotNull { net ->
            val caps = cm.getNetworkCapabilities(net) ?: return@mapNotNull null
            if (cm.getLinkProperties(net)?.interfaceName.isNullOrEmpty()) return@mapNotNull null
            PhysicalLink(
                net,
                vpn = caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN),
                internet = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET),
                validated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
                unmetered = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
            )
        }
        val best = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) preferred else null
        return selectPhysicalLink(links, active, best, lost)
    }

    @Synchronized
    private fun refreshPhysicalNetwork(
        cm: ConnectivityManager,
        owner: ConnectivityManager.NetworkCallback,
        preferred: Network? = null,
        lost: Network? = null
    ) {
        if (defaultNetCallback !== owner) return
        try {
            val network = selectCurrentPhysicalNetwork(cm, preferred, lost)
            if (network == null) {
                physicalSystemDns = ""
                NeeoCoreBridge.nativeUpdateDefaultInterface("", -1, false, false, "")
            } else {
                emitNetwork(cm, network)
            }
        } catch (e: Throwable) {
            Log.w(TAG, "Cannot refresh physical network", e)
        }
    }

    private fun emitNetwork(cm: ConnectivityManager, network: Network) {
        try {
            val caps = cm.getNetworkCapabilities(network) ?: return
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return
            val lp = cm.getLinkProperties(network) ?: return
            val ifName = lp.interfaceName ?: return
            val nif = try {
                NetworkInterface.getByName(ifName)
            } catch (_: Throwable) {
                null
            } ?: return
            physicalSystemDns = physicalDns(lp.dnsServers).orEmpty()
            val metered = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
            // Use a stable ordering when LinkProperties changes only the address order.
            val link = listOf(
                ifName,
                lp.linkAddresses.map { it.toString() }.sorted().joinToString(","),
                lp.dnsServers.mapNotNull { it.hostAddress }.sorted().joinToString(",")
            ).joinToString("|")
            NeeoCoreBridge.nativeUpdateDefaultInterface(ifName, nif.index, metered, false, link)
        } catch (_: Throwable) {
        }
    }

    @Synchronized
    override fun stopDefaultInterfaceMonitor() {
        idleReceiver?.let { runCatching { appContext.unregisterReceiver(it) } }
        idleReceiver = null
        val cb = defaultNetCallback
        defaultNetCallback = null
        physicalSystemDns = ""
        if (cb != null) {
            try {
                val cm = appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
                cm.unregisterNetworkCallback(cb)
            } catch (_: Throwable) {
            }
        }
        netMonitorThread?.quitSafely()
        netMonitorThread = null
    }

    override fun onStatusChanged(state: String, node: String, mode: String) {
        lastState = state
        lastNode = node
        lastMode = mode
        val svc = NeeoVpnService.activeInstance
        if (svc != null) {
            svc.updateNotification(state, node, mode)
        } else {
            NeeoVpnService.postStatusNotification(appContext, state, node, mode)
        }
        NeeoTileService.requestSync(appContext)
    }

    override fun openExternalUrl(url: String) {
        try {
            val intent = Intent(Intent.ACTION_VIEW, Uri.parse(url)).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            appContext.startActivity(intent)
        } catch (e: Throwable) {
            Log.w(TAG, "openExternalUrl failed: $url", e)
        }
    }

    override fun listAppsJson(): String {
        return try {
            val pm = appContext.packageManager
            val myPkg = appContext.packageName
            val installed = pm.getInstalledApplications(PackageManager.GET_META_DATA)
            val arr = JSONArray()
            for (info in installed) {
                if (info.packageName == myPkg) continue
                val isSys = (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0
                val label = try {
                    pm.getApplicationLabel(info)?.toString()?.trim().orEmpty()
                } catch (_: Throwable) {
                    ""
                }
                val obj = JSONObject()
                obj.put("package_name", info.packageName)
                obj.put("label", label.ifEmpty { info.packageName })
                obj.put("system", isSys)
                arr.put(obj)
            }
            arr.toString()
        } catch (e: Throwable) {
            Log.w(TAG, "listAppsJson failed", e)
            "[]"
        }
    }

    override fun isIgnoringBatteryOptimizations(): Boolean {
        return try {
            val pm = appContext.getSystemService(Context.POWER_SERVICE) as PowerManager
            pm.isIgnoringBatteryOptimizations(appContext.packageName)
        } catch (_: Throwable) {
            false
        }
    }

    override fun requestIgnoreBatteryOptimizations() {
        try {
            val intent = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
                data = Uri.parse("package:${appContext.packageName}")
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            appContext.startActivity(intent)
        } catch (_: Throwable) {
            try {
                val fallback = Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                }
                appContext.startActivity(fallback)
            } catch (e: Throwable) {
                Log.w(TAG, "requestIgnoreBatteryOptimizations failed", e)
            }
        }
    }

    override fun installApk(apkPath: String): String {
        return try {
            val file = File(apkPath)
            if (!file.exists()) return "APK файл не найден"
            val uri = FileProvider.getUriForFile(
                appContext,
                "${appContext.packageName}.fileprovider",
                file
            )
            val intent = Intent(Intent.ACTION_VIEW).apply {
                setDataAndType(uri, "application/vnd.android.package-archive")
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            appContext.startActivity(intent)
            ""
        } catch (e: Throwable) {
            e.message ?: "Не удалось открыть установщик APK"
        }
    }
}
