package com.neeovpn.android.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import androidx.core.content.ContextCompat
import com.neeovpn.android.BuildConfig
import org.json.JSONObject
import java.io.File

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val act = intent.action ?: return
        if (act != Intent.ACTION_BOOT_COMPLETED && act != Intent.ACTION_MY_PACKAGE_REPLACED) {
            return
        }
        val cfgFile = File(File(context.filesDir, "data"), "user_config.json")
        if (!cfgFile.exists()) return
        val shouldStart = try {
            val json = JSONObject(cfgFile.readText())
            if (json.optBoolean("node_selection_required", false)) return
            if (act == Intent.ACTION_MY_PACKAGE_REPLACED) {
                json.optBoolean("auto_connect", true)
            } else {
                json.optBoolean("auto_start", BuildConfig.FLAVOR == "tv")
            }
        } catch (_: Throwable) {
            false
        }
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
