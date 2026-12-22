package com.neeovpn.android.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import androidx.core.content.ContextCompat
import com.neeovpn.android.BuildConfig
import java.io.File

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val act = intent.action ?: return
        if (act != Intent.ACTION_BOOT_COMPLETED && act != Intent.ACTION_MY_PACKAGE_REPLACED) {
            return
        }
        val flags = readStartupFlags(File(context.filesDir, "data"), BuildConfig.FLAVOR == "tv")
        val shouldStart = shouldStartOnBroadcast(flags, isPackageReplaced = act == Intent.ACTION_MY_PACKAGE_REPLACED)
        if (!shouldStart) return
        if (VpnService.prepare(context) != null) return

        val svcIntent = Intent(context, NeeoVpnService::class.java).apply {
            action = NeeoVpnService.ACTION_START_VPN
        }
        try {
            ContextCompat.startForegroundService(context, svcIntent)
        } catch (_: Throwable) {
        }
    }
}
