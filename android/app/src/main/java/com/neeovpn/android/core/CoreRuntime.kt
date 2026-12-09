package com.neeovpn.android.core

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
import java.net.HttpURLConnection
import java.net.Inet4Address
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.URL
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

class CoreRuntime(private val appContext: Context) : CoreCallback {
    companion object {
        private const val TAG = "NeeoCoreRuntime"
    }

    @Volatile
    var uiUrl: String = ""
        private set

    @Volatile
    var apiToken: String = ""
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
    private var physicalSystemDns: String = ""

    private val uidPackagesCache = ConcurrentHashMap<Int, List<String>>()

    @Volatile
    private var autoConnectChecked = false

    private val startLock = Any()

    fun maybeAutoConnectOnLaunch() {
        if (autoConnectChecked) return
        autoConnectChecked = true
        val url = uiUrl
        if (url.isEmpty()) return
        // Only auto-connect without prompting if Android VPN consent was already granted earlier.
        if (VpnService.prepare(appContext) != null) return
        if (NeeoCoreBridge.nativeIsRunning()) return
        Thread {
            try {
                val conn = (URL("$url/api/auto-connect").openConnection() as HttpURLConnection).apply {
                    requestMethod = "POST"
                    connectTimeout = 5000
                    readTimeout = 20000
                    if (apiToken.isNotEmpty()) {
                        setRequestProperty("X-Neeo-Token", apiToken)
                    }
                }
                conn.responseCode
                conn.disconnect()
            } catch (e: Throwable) {
                Log.w(TAG, "auto-connect on launch failed", e)
            }
        }.start()
    }

    fun ensureStarted(): String {
        if (uiUrl.isNotEmpty()) return uiUrl
        synchronized(startLock) {
            if (uiUrl.isNotEmpty()) return uiUrl
            val dataDir = File(appContext.filesDir, "data")
            dataDir.mkdirs()
            val res = NeeoCoreBridge.nativeStartCore(dataDir.absolutePath, this)
            if (res.startsWith("ERROR:")) {
                throw IllegalStateException(res.removePrefix("ERROR:"))
            }
            val parts = res.split("|", limit = 2)
            uiUrl = parts[0]
            apiToken = if (parts.size > 1) parts[1] else ""
            return uiUrl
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
        val cached = physicalSystemDns
        if (cached.isNotEmpty() && !cached.startsWith("172.19.0.")) {
            return cached
        }
        return try {
            val cm = appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            // Prefer the active network only if it is NOT our own VPN TUN (which advertises 172.19.0.2).
            val active = cm.activeNetwork
            if (active != null) {
                val activeCaps = cm.getNetworkCapabilities(active)
                if (activeCaps != null && !activeCaps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                    val lp = cm.getLinkProperties(active)
                    val v4 = lp?.dnsServers?.firstOrNull {
                        it is Inet4Address && !it.isLoopbackAddress && it.hostAddress?.startsWith("172.19.0.") != true
                    }
                    val addr = v4?.hostAddress
                    if (!addr.isNullOrEmpty()) {
                        physicalSystemDns = addr
                        return addr
                    }
                }
            }
            // Fallback: scan physical non-VPN internet networks.
            @Suppress("DEPRECATION")
            for (net in cm.allNetworks) {
                val caps = cm.getNetworkCapabilities(net) ?: continue
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
                val lp = cm.getLinkProperties(net) ?: continue
                val v4 = lp.dnsServers.firstOrNull {
                    it is Inet4Address && !it.isLoopbackAddress && it.hostAddress?.startsWith("172.19.0.") != true
                }
                val addr = v4?.hostAddress
                if (!addr.isNullOrEmpty()) {
                    physicalSystemDns = addr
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

    override fun startDefaultInterfaceMonitor() {
        stopDefaultInterfaceMonitor()
        try {
            val cm = appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val cb = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    emitNetwork(cm, network)
                }

                override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                    emitNetwork(cm, network)
                }

                override fun onLinkPropertiesChanged(network: Network, linkProperties: android.net.LinkProperties) {
                    emitNetwork(cm, network)
                }

                override fun onLost(network: Network) {
                    val active = cm.activeNetwork
                    if (active != null && active != network) {
                        emitNetwork(cm, active)
                    } else {
                        NeeoCoreBridge.nativeUpdateDefaultInterface("", -1, false, false)
                    }
                }
            }
            defaultNetCallback = cb
            val req = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                cm.registerBestMatchingNetworkCallback(req, cb, android.os.Handler(android.os.Looper.getMainLooper()))
            } else {
                cm.registerNetworkCallback(req, cb)
            }
            cm.activeNetwork?.let { emitNetwork(cm, it) }
        } catch (e: Throwable) {
            Log.w(TAG, "startDefaultInterfaceMonitor failed", e)
        }
    }

    private fun emitNetwork(cm: ConnectivityManager, network: Network) {
        try {
            val caps = cm.getNetworkCapabilities(network) ?: return
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return
            val lp = cm.getLinkProperties(network) ?: return
            val dnsV4 = lp.dnsServers.firstOrNull {
                it is Inet4Address && !it.isLoopbackAddress && it.hostAddress?.startsWith("172.19.0.") != true
            }?.hostAddress
            if (!dnsV4.isNullOrEmpty()) {
                physicalSystemDns = dnsV4
            }
            val ifName = lp.interfaceName ?: return
            val nif = try {
                NetworkInterface.getByName(ifName)
            } catch (_: Throwable) {
                null
            } ?: return
            val metered = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
            NeeoCoreBridge.nativeUpdateDefaultInterface(ifName, nif.index, metered, false)
        } catch (_: Throwable) {
        }
    }

    override fun stopDefaultInterfaceMonitor() {
        val cb = defaultNetCallback ?: return
        defaultNetCallback = null
        try {
            val cm = appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            cm.unregisterNetworkCallback(cb)
        } catch (_: Throwable) {
        }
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
