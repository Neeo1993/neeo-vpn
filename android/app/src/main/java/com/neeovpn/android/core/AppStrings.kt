package com.neeovpn.android.core

import android.content.Context
import java.util.Locale

object AppStrings {
    private const val PREFS_NAME = "neeo_prefs"
    private const val KEY_UI_LANG = "ui_lang"

    fun setLanguage(context: Context, lang: String) {
        val normalized = if (lang == "en" || lang == "ru") lang else return
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_UI_LANG, normalized)
            .apply()
    }

    fun isEnglish(context: Context): Boolean {
        val saved = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString(KEY_UI_LANG, null)
        return when (saved) {
            "en" -> true
            "ru" -> false
            else -> !Locale.getDefault().language.equals("ru", ignoreCase = true)
        }
    }

    fun notifTitle(context: Context, state: String, route: String): String {
        val en = isEnglish(context)
        return when (state) {
            "connected" -> if (en) "Connected · $route" else "Подключено · $route"
            "connecting", "reloading" -> if (en) "Connecting... · $route" else "Подключение... · $route"
            "error" -> if (en) "Error · $route" else "Ошибка · $route"
            else -> if (en) "Disconnected · $route" else "Отключено · $route"
        }
    }

    fun notifContent(context: Context, node: String, route: String): String {
        val en = isEnglish(context)
        if (route == "AntiDPI" && node.isBlank()) {
            return if (en) "Local mode · Your IP is visible" else "Локальный режим · Ваш IP виден сайтам"
        }
        return if (node.isNotBlank()) {
            if (en) "Server: $node" else "Сервер: $node"
        } else {
            if (en) "No server selected" else "Сервер не выбран"
        }
    }

    fun notifAction(context: Context, active: Boolean): String {
        val en = isEnglish(context)
        return if (active) {
            if (en) "Disconnect" else "Отключить"
        } else {
            if (en) "Connect" else "Подключить"
        }
    }

    fun tileSubtitle(context: Context, state: String, node: String, route: String): String {
        val en = isEnglish(context)
        return when (state) {
            "connected" -> if (node.isNotBlank()) "$node · $route" else route
            "connecting", "reloading" -> if (en) "Connecting... · $route" else "Подключение... · $route"
            "error" -> if (en) "Error · $route" else "Ошибка · $route"
            else -> if (en) "Disconnected · $route" else "Отключено · $route"
        }
    }

    fun coreStartError(context: Context, message: String?): String =
        if (isEnglish(context)) "Failed to start core: $message" else "Ошибка запуска ядра: $message"

    fun shareReportChooser(context: Context): String =
        if (isEnglish(context)) "Save or share report" else "Сохранить или отправить отчёт"

    fun shareReportError(context: Context, message: String?): String =
        if (isEnglish(context)) "Failed to export report: $message" else "Ошибка экспорта отчёта: $message"
}
