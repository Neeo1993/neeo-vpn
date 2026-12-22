package com.neeovpn.android.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import com.neeovpn.android.BuildConfig
import com.neeovpn.android.NeeoApp
import com.neeovpn.android.R
import com.neeovpn.android.core.AppStrings
import com.neeovpn.android.core.NeeoCoreBridge
import com.neeovpn.android.ui.MainActivity
import org.json.JSONObject
import java.io.File

class NeeoVpnService : VpnService() {
    companion object {
        private const val TAG = "NeeoVpnService"
        private const val CHANNEL_ID = "neeo_vpn_tunnel"
        private const val NOTIF_ID = 1001

        const val ACTION_PREPARE_SERVICE = "com.neeovpn.android.action.PREPARE"
        const val ACTION_START_VPN = "com.neeovpn.android.action.START"
        const val ACTION_STOP_VPN = "com.neeovpn.android.action.STOP"

        @Volatile
        var activeInstance: NeeoVpnService? = null
            private set

        fun ensureChannel(context: Context) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
                val ch = NotificationChannel(
                    CHANNEL_ID,
                    context.getString(R.string.notif_channel_name),
                    NotificationManager.IMPORTANCE_LOW
                ).apply {
                    description = context.getString(R.string.notif_channel_desc)
                    setShowBadge(false)
                }
                nm.createNotificationChannel(ch)
            }
        }

        fun buildStatusNotification(
            context: Context,
            state: String,
            node: String,
            routeLabel: String
        ): Notification {
            ensureChannel(context)
            val route = routeLabel.ifBlank { "CONFIG" }
            val title = AppStrings.notifTitle(context, state, route)
            val content = AppStrings.notifContent(context, node, route)

            val openPi = PendingIntent.getActivity(
                context,
                0,
                Intent(context, MainActivity::class.java).apply {
                    addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP)
                },
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )

            val isActive = state == "connected" || state == "connecting" || state == "reloading"
            val actionIntent = Intent(context, NeeoVpnService::class.java).apply {
                action = if (isActive) ACTION_STOP_VPN else ACTION_START_VPN
            }
            val actionPi = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                PendingIntent.getForegroundService(
                    context,
                    if (isActive) 1 else 2,
                    actionIntent,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
                )
            } else {
                PendingIntent.getService(
                    context,
                    if (isActive) 1 else 2,
                    actionIntent,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
                )
            }
            val actionLabel = AppStrings.notifAction(context, isActive)

            return NotificationCompat.Builder(context, CHANNEL_ID)
                .setSmallIcon(R.drawable.ic_vpn_key)
                .setContentTitle(title)
                .setContentText(content)
                .setStyle(NotificationCompat.BigTextStyle().bigText(content))
                .setOngoing(true)
                .setSilent(true)
                .setOnlyAlertOnce(true)
                .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
                .setContentIntent(openPi)
                .addAction(0, actionLabel, actionPi)
                .build()
        }

        fun postStatusNotification(
            context: Context,
            state: String,
            node: String,
            routeLabel: String
        ) {
            try {
                val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
                nm.notify(NOTIF_ID, buildStatusNotification(context, state, node, routeLabel))
            } catch (_: Throwable) {
            }
        }
    }

    private var tunPfd: ParcelFileDescriptor? = null

    override fun onCreate() {
        super.onCreate()
        activeInstance = this
        ensureChannel(this)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        activeInstance = this
        val rt = NeeoApp.instance.runtime
        // Android can restart a sticky service with a null intent or start
        // an always-on VPN without our action. PREPARE is owned by Go.
        val systemStart = isSystemVpnStart(intent?.action)
        when (if (systemStart) ACTION_START_VPN else intent?.action) {
            ACTION_STOP_VPN -> {
                startForegroundCompat("disconnected", rt.lastNode, rt.lastMode)
                if (rt.uiSession == null) {
                    closeTunAndStop()
                    com.neeovpn.android.widget.WidgetSync.refresh(applicationContext)
                    return START_NOT_STICKY
                }
                Thread {
                    try {
                        // The native AfterStop hook closes this TUN before releasing
                        // the lifecycle lock. A second close could stop the next VPN.
                        NeeoCoreBridge.nativeStopVpn()
                    } catch (_: Throwable) {
                        closeTunAndStop()
                        com.neeovpn.android.widget.WidgetSync.refresh(applicationContext)
                    }
                }.start()
                return START_NOT_STICKY
            }
            ACTION_START_VPN -> {
                if (VpnService.prepare(this) != null) {
                    // User needs to confirm Android VPN permission in the Activity first
                    startForegroundCompat(rt.lastState, rt.lastNode, rt.lastMode)
                    closeTunAndStop()
                    if (systemStart) return START_NOT_STICKY
                    try {
                        startActivity(Intent(this, MainActivity::class.java).apply {
                            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                        })
                    } catch (_: Throwable) {
                    }
                    return START_NOT_STICKY
                }
                startForegroundCompat(if (rt.lastState == "connected") "connected" else "connecting", rt.lastNode, rt.lastMode)
                Thread {
                    try {
                        if (systemStart) {
                            val flags = readStartupFlags(File(filesDir, "data"), BuildConfig.FLAVOR == "tv")
                            // A sticky process restart is distinct from an explicit
                            // always-on request by Android or a boot receiver start.
                            if (!shouldStartSystemVpn(flags, isStickyRestart = intent == null)) {
                                closeTunAndStop()
                                return@Thread
                            }
                        }
                        rt.ensureStarted()
                        val err = NeeoCoreBridge.nativeStartVpn()
                        if (err.isNotBlank()) {
                            Log.e(TAG, "notification start failed: $err")
                            if (!NeeoCoreBridge.nativeIsRunning()) closeTunAndStop()
                        }
                    } catch (e: Throwable) {
                        Log.e(TAG, "auto-start failed", e)
                        if (rt.lastState != "connected") closeTunAndStop()
                    }
                }.start()
                return START_STICKY
            }
            else -> {
                startForegroundCompat(if (rt.lastState == "connected") "connected" else "connecting", rt.lastNode, rt.lastMode)
                return START_STICKY
            }
        }
    }

    override fun onRevoke() {
        super.onRevoke()
        Thread {
            try {
                NeeoCoreBridge.nativeStopVpn()
            } catch (_: Throwable) {
                closeTunAndStop()
            }
        }.start()
    }

    override fun onDestroy() {
        closeTunOnly()
        if (activeInstance === this) {
            activeInstance = null
        }
        val rt = NeeoApp.instance.runtime
        postStatusNotification(applicationContext, rt.lastState, rt.lastNode, rt.lastMode)
        super.onDestroy()
    }

    @Synchronized
    fun openTun(tunJson: String): Int {
        closeTunOnly()
        return try {
            val spec = JSONObject(tunJson)
            val mtu = spec.optInt("mtu", 1420).coerceAtLeast(576)
            val builder = Builder()
                .setSession(if (spec.optBoolean("system_dns")) "Neeo AntiDPI" else "Neeo VPN")
                .setMtu(mtu)
                .setBlocking(false)

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setMetered(false)
            }

            val addresses = spec.optJSONArray("addresses")
            if (addresses != null && addresses.length() > 0) {
                for (i in 0 until addresses.length()) {
                    val cidr = addresses.optString(i)
                    val parts = cidr.split("/")
                    if (parts.size == 2) {
                        val prefix = parts[1].toIntOrNull() ?: continue
                        builder.addAddress(parts[0], prefix)
                    }
                }
            } else {
                builder.addAddress("172.19.0.1", 30)
            }

            val dnsServers = spec.optJSONArray("dns_servers")
            var addedDns = false
            if (dnsServers != null) {
                for (i in 0 until dnsServers.length()) {
                    val ip = dnsServers.optString(i).trim()
                    if (ip.isNotEmpty()) {
                        builder.addDnsServer(ip)
                        addedDns = true
                    }
                }
            }
            if (!addedDns && !spec.optBoolean("system_dns")) {
                builder.addDnsServer("172.19.0.2")
            }

            val routes = spec.optJSONArray("route_ranges")
            if (routes != null && routes.length() > 0) {
                for (i in 0 until routes.length()) {
                    val cidr = routes.optString(i)
                    val parts = cidr.split("/")
                    if (parts.size == 2) {
                        val prefix = parts[1].toIntOrNull() ?: continue
                        builder.addRoute(parts[0], prefix)
                    }
                }
            } else {
                builder.addRoute("0.0.0.0", 0)
            }

            val includePkgs = spec.optJSONArray("include_packages")
            val excludePkgs = spec.optJSONArray("exclude_packages")
            if (includePkgs != null && includePkgs.length() > 0) {
                var addedCount = 0
                val failedPkgs = mutableListOf<String>()
                for (i in 0 until includePkgs.length()) {
                    val pkg = includePkgs.optString(i).trim()
                    if (pkg.isEmpty() || pkg == packageName) continue
                    try {
                        builder.addAllowedApplication(pkg)
                        addedCount++
                    } catch (e: Throwable) {
                        failedPkgs.add(pkg)
                        Log.w(TAG, "include_packages: failed to allow $pkg: ${e.message}")
                    }
                }
                if (addedCount == 0) {
                    // M06: Fail closed — never silently fall back to routing ALL apps when allowlist mode was requested.
                    Log.e(TAG, "include_packages: none of the requested packages could be added ($failedPkgs); aborting TUN setup")
                    return -1
                }
            } else {
                try {
                    builder.addDisallowedApplication(packageName)
                } catch (e: Throwable) {
                    Log.w(TAG, "failed to exclude self package: ${e.message}")
                    if (spec.optBoolean("system_dns")) return -1
                }
                if (excludePkgs != null) {
                    for (i in 0 until excludePkgs.length()) {
                        val pkg = excludePkgs.optString(i).trim()
                        if (pkg.isEmpty() || pkg == packageName) continue
                        try {
                            builder.addDisallowedApplication(pkg)
                        } catch (e: Throwable) {
                            Log.w(TAG, "exclude_packages: failed to exclude $pkg: ${e.message}")
                        }
                    }
                }
            }

            val openIntent = PendingIntent.getActivity(
                this,
                0,
                Intent(this, MainActivity::class.java),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
            builder.setConfigureIntent(openIntent)

            val pfd = builder.establish() ?: return -1
            val dup = try {
                ParcelFileDescriptor.dup(pfd.fileDescriptor)
            } catch (e: Throwable) {
                runCatching { pfd.close() }
                throw e
            }
            tunPfd = pfd
            dup.detachFd()
        } catch (e: Throwable) {
            Log.e(TAG, "openTun failed", e)
            -1
        }
    }

    @Synchronized
    private fun closeTunOnly() {
        try {
            tunPfd?.close()
        } catch (_: Throwable) {
        }
        tunPfd = null
    }

    fun closeTunAndStop() {
        closeTunOnly()
        val rt = NeeoApp.instance.runtime
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                stopForeground(STOP_FOREGROUND_DETACH)
            } else {
                @Suppress("DEPRECATION")
                stopForeground(false)
            }
        } catch (_: Throwable) {
        }
        postStatusNotification(applicationContext, rt.lastState, rt.lastNode, rt.lastMode)
        stopSelf()
    }

    fun updateNotification(state: String, node: String, routeLabel: String) {
        // The native lifecycle owns teardown. A cache refresh can also report
        // "disconnected" while the foreground service is preparing a start.
        postStatusNotification(this, state, node, routeLabel)
    }

    private fun startForegroundCompat(state: String, node: String, routeLabel: String) {
        val notif = buildStatusNotification(this, state, node, routeLabel)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notif)
        }
    }
}

internal fun isSystemVpnStart(action: String?): Boolean =
    action == null || action == VpnService.SERVICE_INTERFACE

internal data class StartupFlags(
    val localAntiDpi: Boolean,
    val hasConfig: Boolean,
    val configCorrupt: Boolean,
    val nodeSelectionRequired: Boolean,
    val autoStart: Boolean,
    val autoConnect: Boolean,
    val autoRecover: Boolean,
)

internal fun readStartupFlags(dataDir: File, defaultAutoStart: Boolean): StartupFlags {
    val localAntiDpi = runCatching {
        JSONObject(File(dataDir, "antidpi.json").readText())
            .optJSONObject("Config")?.optBoolean("local") == true
    }.getOrDefault(false)
    val cfgFile = File(dataDir, "user_config.json")
    if (!cfgFile.exists()) {
        return StartupFlags(
            localAntiDpi = localAntiDpi,
            hasConfig = false,
            configCorrupt = false,
            nodeSelectionRequired = false,
            autoStart = defaultAutoStart,
            autoConnect = true,
            autoRecover = true,
        )
    }
    return try {
        val json = JSONObject(cfgFile.readText())
        StartupFlags(
            localAntiDpi = localAntiDpi,
            hasConfig = true,
            configCorrupt = false,
            nodeSelectionRequired = json.optBoolean("node_selection_required", false),
            autoStart = json.optBoolean("auto_start", defaultAutoStart),
            autoConnect = json.optBoolean("auto_connect", true),
            autoRecover = json.optBoolean("auto_recover", true),
        )
    } catch (_: Throwable) {
        StartupFlags(
            localAntiDpi = localAntiDpi,
            hasConfig = true,
            configCorrupt = true,
            nodeSelectionRequired = false,
            autoStart = false,
            autoConnect = false,
            autoRecover = false,
        )
    }
}

internal fun shouldStartSystemVpn(flags: StartupFlags, isStickyRestart: Boolean): Boolean {
    if (flags.configCorrupt) return false
    if (isStickyRestart && flags.hasConfig && !flags.autoRecover) return false
    if (flags.localAntiDpi) return true
    return flags.hasConfig && !flags.nodeSelectionRequired
}

internal fun shouldStartOnBroadcast(flags: StartupFlags, isPackageReplaced: Boolean): Boolean {
    if (flags.configCorrupt) return false
    if (!flags.localAntiDpi && (!flags.hasConfig || flags.nodeSelectionRequired)) return false
    return if (isPackageReplaced) flags.autoConnect else flags.autoStart
}
