package com.neeovpn.android.ui

import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.Lifecycle
import com.neeovpn.android.NeeoApp
import com.neeovpn.android.core.AppStrings
import com.neeovpn.android.service.NeeoVpnService

internal class AlwaysOnVpn(private val activity: AppCompatActivity) {
    private val prefs = activity.getSharedPreferences("neeo_prefs", 0)
    private val handled = "always_on_prompt_v1"
    private fun text(ru: String, en: String) = if (AppStrings.isEnglish(activity)) en else ru

    private var settingsFailed = false

    fun canOpenSettings(): Boolean {
        if (settingsFailed) return false
        return runCatching {
            val info = activity.packageManager.resolveActivity(
                Intent(Settings.ACTION_VPN_SETTINGS), PackageManager.MATCH_DEFAULT_ONLY
            )?.activityInfo ?: return false
            info.enabled && info.exported && (info.permission.isNullOrEmpty() ||
                activity.checkSelfPermission(info.permission) == PackageManager.PERMISSION_GRANTED)
        }.getOrDefault(false)
    }

    // False means the next foreground state update may try again.
    fun offerIfReady(): Boolean {
        if (prefs.getBoolean(handled, false)) return true
        if (!activity.lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED) ||
            !activity.hasWindowFocus() || activity.isFinishing || activity.isDestroyed) return false
        val service = NeeoVpnService.activeInstance ?: return false
        if (NeeoApp.instance.runtime.lastState != "connected") return false
        val enabled = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            runCatching { service.isAlwaysOn }.getOrNull()
        } else null
        if (enabled != true) {
            if (!canOpenSettings()) return true
            AlertDialog.Builder(activity)
                .setTitle(text("Включить постоянный VPN?", "Enable always-on VPN?"))
                .setMessage(text(
                    "Android сможет запускать Neeo VPN при включении устройства и поддерживать подключение в фоне.\n\nВ настройках VPN откройте параметры Neeo VPN и включите «Постоянный VPN».",
                    "Android can start Neeo VPN when your device boots and keep it running in the background.\n\nIn VPN settings, open the settings for Neeo VPN and turn on Always-on VPN."
                ))
                .setPositiveButton(text("Настроить", "Configure")) { _, _ -> openSettings() }
                .setNegativeButton(text("Позже", "Later"), null)
                .show()
        }
        prefs.edit().putBoolean(handled, true).apply()
        return true
    }

    fun openSettings() {
        try {
            activity.startActivity(Intent(Settings.ACTION_VPN_SETTINGS))
        } catch (_: RuntimeException) {
            settingsFailed = true
            Toast.makeText(activity, text(
                "Устройство не открыло настройки VPN. Автозапуск и восстановление доступны в Neeo.",
                "VPN settings could not be opened. You can configure startup and reconnection in Neeo."
            ), Toast.LENGTH_LONG).show()
        }
    }
}
