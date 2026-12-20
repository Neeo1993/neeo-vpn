package com.neeovpn.android.core

interface CoreCallback {
    fun diagnosticNetwork(fd: Int): String
    fun protectFd(fd: Int): Boolean
    fun openTun(tunJson: String): Int
    fun closeTun()
    fun beforeStart(): String
    fun getSystemDns(): String
    fun getInterfacesJson(): String
    fun findConnectionOwner(proto: Int, srcIp: String, srcPort: Int, dstIp: String, dstPort: Int): String
    fun startDefaultInterfaceMonitor()
    fun stopDefaultInterfaceMonitor()
    fun onStatusChanged(state: String, node: String, mode: String)
    fun openExternalUrl(url: String)
    fun listAppsJson(): String
    fun isIgnoringBatteryOptimizations(): Boolean
    fun requestIgnoreBatteryOptimizations()
    fun installApk(apkPath: String): String
}

object NeeoCoreBridge {
    init {
        System.loadLibrary("neeocore")
    }

    @JvmStatic
    external fun nativeStartCore(dataDir: String, callback: CoreCallback): String

    @JvmStatic
    external fun nativeStartVpn(): String

    @JvmStatic
    external fun nativeStopVpn(): String

    @JvmStatic
    external fun nativeUpdateDefaultInterface(
        ifName: String,
        ifIndex: Int,
        isExpensive: Boolean,
        isConstrained: Boolean,
        physicalLink: String
    )

    @JvmStatic
    external fun nativeIsRunning(): Boolean

    @JvmStatic
    external fun nativeShutdown()
}
