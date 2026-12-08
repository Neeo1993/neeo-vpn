package com.neeovpn.android.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.app.NotificationCompat
import com.neeovpn.android.NeeoApp
import com.neeovpn.android.R
import com.neeovpn.android.core.NeeoCoreBridge
import com.neeovpn.android.ui.MainActivity
import org.json.JSONObject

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
    }

    private var tunPfd: ParcelFileDescriptor? = null

    override fun onCreate() {
        super.onCreate()
        activeInstance = this
        ensureChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        activeInstance = this
        when (intent?.action) {
            ACTION_STOP_VPN -> {
                Thread {
                    try {
                        NeeoCoreBridge.nativeStopVpn()
                    } catch (_: Throwable) {
                    }
                    closeTunAndStop()
                }.start()
                return START_NOT_STICKY
            }
            ACTION_START_VPN -> {
                startForegroundCompat("Подключение...", "", "CONFIG")
                Thread {
                    try {
                        NeeoApp.instance.runtime.ensureStarted()
                        NeeoCoreBridge.nativeStartVpn()
                    } catch (e: Throwable) {
                        Log.e(TAG, "auto-start failed", e)
                        closeTunAndStop()
                    }
                }.start()
                return START_STICKY
            }
            else -> {
                startForegroundCompat("Подключение...", "", "CONFIG")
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
            }
            closeTunAndStop()
        }.start()
    }

    override fun onDestroy() {
        closeTunOnly()
        if (activeInstance === this) {
            activeInstance = null
        }
        super.onDestroy()
    }

    @Synchronized
    fun openTun(tunJson: String): Int {
        closeTunOnly()
        return try {
            val spec = JSONObject(tunJson)
            val mtu = spec.optInt("mtu", 1420).coerceAtLeast(576)
            val builder = Builder()
                .setSession("Neeo VPN")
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
            if (!addedDns) {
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
                var anyAdded = false
                for (i in 0 until includePkgs.length()) {
                    val pkg = includePkgs.optString(i).trim()
                    if (pkg.isEmpty() || pkg == packageName) continue
                    try {
                        builder.addAllowedApplication(pkg)
                        anyAdded = true
                    } catch (_: Throwable) {
                    }
                }
                if (!anyAdded) {
                    try {
                        builder.addDisallowedApplication(packageName)
                    } catch (_: Throwable) {
                    }
                }
            } else {
                try {
                    builder.addDisallowedApplication(packageName)
                } catch (_: Throwable) {
                }
                if (excludePkgs != null) {
                    for (i in 0 until excludePkgs.length()) {
                        val pkg = excludePkgs.optString(i).trim()
                        if (pkg.isEmpty() || pkg == packageName) continue
                        try {
                            builder.addDisallowedApplication(pkg)
                        } catch (_: Throwable) {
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
            tunPfd = pfd
            pfd.fd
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
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                stopForeground(STOP_FOREGROUND_REMOVE)
            } else {
                @Suppress("DEPRECATION")
                stopForeground(true)
            }
        } catch (_: Throwable) {
        }
        stopSelf()
    }

    fun updateNotification(state: String, node: String, mode: String) {
        if (state == "disconnected") {
            closeTunAndStop()
            return
        }
        val title = when (state) {
            "connected" -> "Подключено ($mode)"
            "connecting", "reloading" -> "Подключение..."
            "error" -> "Ошибка подключения"
            else -> "Neeo VPN"
        }
        val text = node.ifBlank { "Активный туннель" }
        val nm = getSystemService(NOTIFICATION_SERVICE) as NotificationManager
        nm.notify(NOTIF_ID, buildNotification(title, text))
    }

    private fun startForegroundCompat(title: String, node: String, mode: String) {
        val notif = buildNotification(title, node.ifBlank { "Режим: $mode" })
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notif)
        }
    }

    private fun buildNotification(title: String, content: String): Notification {
        val openPi = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val stopIntent = Intent(this, NeeoVpnService::class.java).apply {
            action = ACTION_STOP_VPN
        }
        val stopPi = PendingIntent.getService(
            this,
            1,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_vpn_key)
            .setContentTitle(title)
            .setContentText(content)
            .setOngoing(true)
            .setSilent(true)
            .setContentIntent(openPi)
            .addAction(0, getString(R.string.notif_disconnect), stopPi)
            .build()
    }

    private fun ensureChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NOTIFICATION_SERVICE) as NotificationManager
            val ch = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.notif_channel_name),
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = getString(R.string.notif_channel_desc)
                setShowBadge(false)
            }
            nm.createNotificationChannel(ch)
        }
    }
}
