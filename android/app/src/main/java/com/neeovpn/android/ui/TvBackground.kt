package com.neeovpn.android.ui

import android.app.ActivityManager
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import android.webkit.WebMessage
import android.webkit.WebMessagePort
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import com.neeovpn.android.NeeoApp
import com.neeovpn.android.core.AppStrings

// TV firmware often omits the standard battery panel. Keep app details
// and VPN settings independently accessible even if a panel silently exits.
internal class TvBackground(private val activity: AppCompatActivity, private val alwaysOnVpn: AlwaysOnVpn) {
    private val prefs = activity.getSharedPreferences("neeo_prefs", 0)
    private var pendingIntro: Boolean? = null
    private val introKey = "tv_background_intro_v1"
    private fun text(ru: String, en: String) = if (AppStrings.isEnglish(activity)) en else ru

    fun requestIntro(autoStart: Boolean) {
        if (!prefs.getBoolean(introKey, false)) pendingIntro = autoStart
    }

    fun showIfReady(port: WebMessagePort?) {
        val autoStart = pendingIntro ?: return
        if (port == null || !activity.hasWindowFocus() || activity.isFinishing || activity.isDestroyed) return
        pendingIntro = null
        val explanation = text(
            "При первом подключении подтвердите запрос Android на создание VPN. После этого можно выходить на главный экран телевизора.",
            "Allow the Android VPN request when you first connect. You can then return to the TV home screen."
        )
        val boot = if (autoStart) text(
            "Neeo будет запускаться при включении телевизора.",
            "Start on device boot is enabled."
        ) else text(
            "Автозапуск выключен. Его можно включить сейчас или в настройках Neeo.",
            "Start on device boot is off. You can enable it in Neeo settings."
        )
        val dialog = AlertDialog.Builder(activity)
            .setTitle(text("Работа VPN в фоне", "VPN in the background"))
            .setMessage("$explanation\n\n$boot")
            .setPositiveButton(text("Настроить", "Configure")) { _, _ -> showOptions(autoStart, port) }
            .setNegativeButton(text("Закрыть", "Close"), null)
        if (!autoStart) dialog.setNeutralButton(text("Включить автозапуск", "Enable boot start")) { _, _ ->
            port.postMessage(WebMessage("tv-enable-boot"))
        }
        dialog.show()
        prefs.edit().putBoolean(introKey, true).apply()
    }

    private fun restricted(): Boolean? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) return null
        return runCatching { activity.getSystemService(ActivityManager::class.java).isBackgroundRestricted }.getOrNull()
    }

    fun sendStatus(port: WebMessagePort?) {
        port?.postMessage(WebMessage("tv-status:${restricted()}:${alwaysOnVpn.canOpenSettings()}"))
    }

    fun showOptions(autoStart: Boolean, port: WebMessagePort) {
        val pkg = Uri.fromParts("package", activity.packageName, null)
        val details = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, pkg)
        val apps = Intent(Settings.ACTION_MANAGE_APPLICATIONS_SETTINGS)
        val power = Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)
        val options = mutableListOf<Pair<String, () -> Unit>>()
        if (!autoStart) options += text("Включить автозапуск Neeo", "Start Neeo on device boot") to {
            port.postMessage(WebMessage("tv-enable-boot"))
        }
        options += text("Энергосбережение", "Battery optimization") to {
            if (NeeoApp.instance.runtime.isIgnoringBatteryOptimizations()) open(power, details, apps)
            else open(Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, pkg), power, details, apps)
        }
        options += text("Открыть настройки приложения", "Open app settings") to { open(details, apps) }
        if (alwaysOnVpn.canOpenSettings()) {
            options += text("Постоянный VPN в Android", "Android always-on VPN") to {
                alwaysOnVpn.openSettings()
                sendStatus(port)
            }
        }
        AlertDialog.Builder(activity)
            .setTitle(if (restricted() == true) text("Android ограничивает работу в фоне", "Android restricts background activity")
                else text("Работа VPN в фоне", "VPN in the background"))
            .setItems(options.map { it.first }.toTypedArray()) { _, i -> options[i].second() }
            .setNegativeButton(text("Закрыть", "Close"), null)
            .show()
    }

    private fun open(vararg choices: Intent) {
        for (intent in choices) {
            try {
                activity.startActivity(intent)
                return
            } catch (_: RuntimeException) {
                // ActivityNotFoundException or a vendor permission restriction.
            }
        }
        Toast.makeText(activity, text(
            "Телевизор не открыл этот раздел. Проверьте настройки приложений и VPN в системном меню.",
            "This TV cannot open that panel. Check Apps and VPN in system settings."
        ), Toast.LENGTH_LONG).show()
    }
}
