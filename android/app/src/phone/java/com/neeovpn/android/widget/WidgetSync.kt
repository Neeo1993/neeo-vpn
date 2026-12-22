package com.neeovpn.android.widget

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.util.Log
import android.util.TypedValue
import android.widget.RemoteViews
import com.neeovpn.android.R
import com.neeovpn.android.core.AppStrings
import com.neeovpn.android.ui.MainActivity
import org.json.JSONObject
import java.io.File
import java.util.concurrent.Executors
import kotlin.math.roundToInt

class LightWidget : NeeoWidget()
class DarkWidget : NeeoWidget()

abstract class NeeoWidget : AppWidgetProvider() {
    override fun onAppWidgetOptionsChanged(
        context: Context, manager: AppWidgetManager, id: Int, options: Bundle
    ) {
        onUpdate(context, manager, intArrayOf(id))
    }

    override fun onUpdate(context: Context, manager: AppWidgetManager, ids: IntArray) {
        val pending = goAsync()
        WidgetSync.refresh(context.applicationContext) { pending.finish() }
    }
}

internal data class WidgetState(val state: String, val node: String, val route: String) {
    val active get() = state in listOf("connected", "connecting", "reloading")

    fun mode(en: Boolean) = when (route) {
        "proxy" -> "PROXY"
        "direct" -> "DIRECT"
        "antidpi" -> "AntiDPI"
        else -> if (en) "By rules" else "По правилам"
    }

    val dot get() = when (state) {
        "connected" -> R.drawable.widget_dot_connected
        "connecting", "reloading" -> R.drawable.widget_dot_connecting
        "error" -> R.drawable.widget_dot_error
        else -> R.drawable.widget_dot_idle
    }

    fun status(en: Boolean, compact: Boolean = false): String {
        fun label(ru: String, english: String) = if (en) english else ru
        return when (state) {
            "connected" -> if (compact) label("Вкл.", "On") else label("Подключено", "Connected")
            "connecting", "reloading" -> if (compact) label("Запуск…", "Starting…") else label("Подключение…", "Connecting…")
            "error" -> label("Ошибка", "Error")
            else -> if (compact) label("Выкл.", "Off") else label("Отключено", "Disconnected")
        }
    }
}

internal data class WidgetSize(val width: Int, val height: Int) {
    val narrow get() = width < 156
    val short get() = height < 140
    val inset get() = when {
        width < 132 -> 6
        narrow -> 8
        else -> (width / 12).coerceIn(12, 20)
    }

    fun compactStatus(scale: Float, pending: Boolean): Boolean {
        // Reserve the indicator, gap and switch before measuring the label.
        val available = width - 2 * inset - 11 - 48
        return available < (if (pending) 8f else 6.4f) * (if (narrow) 10 else 11) * scale
    }
}

internal object WidgetSync {
    // Never start the core, poll the network or run Binder calls on the JNI callback.
    private val worker = Executors.newSingleThreadExecutor()
    @Volatile private var current: WidgetState? = null

    fun status(context: Context, state: String, node: String, route: String) {
        val next = WidgetState(state, node, route)
        if (next == current) return
        current = next
        refresh(context)
    }

    fun refresh(context: Context, done: () -> Unit = {}) {
        worker.execute {
            try {
                val manager = AppWidgetManager.getInstance(context)
                for (provider in listOf(LightWidget::class.java, DarkWidget::class.java)) {
                    val ids = manager.getAppWidgetIds(ComponentName(context, provider))
                    if (ids.isEmpty()) continue
                    val snapshot = current ?: offline(context)
                    for (id in ids) {
                        val options = manager.getAppWidgetOptions(id)
                        fun dim(key: String) = options.getInt(key).takeIf { it > 0 } ?: 140
                        val portrait = WidgetSize(dim(AppWidgetManager.OPTION_APPWIDGET_MIN_WIDTH),
                            dim(AppWidgetManager.OPTION_APPWIDGET_MAX_HEIGHT))
                        val landscape = WidgetSize(dim(AppWidgetManager.OPTION_APPWIDGET_MAX_WIDTH),
                            dim(AppWidgetManager.OPTION_APPWIDGET_MIN_HEIGHT))
                        fun layout(size: WidgetSize) = render(context, snapshot, provider == DarkWidget::class.java, size)
                        val views = if (portrait == landscape) layout(portrait)
                            else RemoteViews(layout(landscape), layout(portrait))
                        manager.updateAppWidget(id, views)
                    }
                }
            } catch (e: Throwable) {
                Log.w("NeeoWidget", "widget refresh failed", e)
            } finally {
                done()
            }
        }
    }

    private fun offline(context: Context): WidgetState {
        val local = runCatching {
            JSONObject(File(context.filesDir, "data/antidpi.json").readText())
                .optJSONObject("Config")?.optBoolean("local")
        }.getOrNull()
        if (local == true) return WidgetState("disconnected", "", "antidpi")
        val cfg = runCatching { JSONObject(File(context.filesDir, "data/user_config.json").readText()) }.getOrNull()
        val name = if (cfg?.optBoolean("node_selection_required") == true) "" else cfg?.optString("active_node_name").orEmpty()
        return WidgetState("disconnected", name, cfg?.optString("routing_mode", "proxy") ?: "proxy")
    }

    private fun render(ctx: Context, s: WidgetState, dark: Boolean, size: WidgetSize): RemoteViews {
        val en = AppStrings.isEnglish(ctx)
        val metrics = ctx.resources.displayMetrics
        fun dp(value: Int) = (value * metrics.density).roundToInt()
        val compact = size.compactStatus(ctx.resources.configuration.fontScale, s.active && s.state != "connected")
        val label = when {
            s.route == "antidpi" -> if (en) "Local mode" else "Локальный режим"
            s.node.isNotBlank() -> s.node.take(160)
            else -> if (en) "Select a server" else "Выберите сервер"
        }
        val track = when {
            s.active && dark -> R.drawable.widget_on_dark
            s.active -> R.drawable.widget_on_light
            dark -> R.drawable.widget_off_dark
            else -> R.drawable.widget_off_light
        }
        val flags = PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        val open = Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        val toggle = Intent(ctx, WidgetSwitchActivity::class.java)
            .setAction(if (s.active) WidgetSwitchActivity.STOP else WidgetSwitchActivity.START)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        return RemoteViews(ctx.packageName, if (dark) R.layout.widget_dark else R.layout.widget_light).apply {
            val inset = dp(size.inset)
            val vertical = dp(if (size.short) 6 else 12)
            val chipX = dp(if (size.narrow) 5 else 7)
            val chipY = dp(if (size.short) 2 else 4)
            setViewPadding(R.id.widgetBody, inset, vertical, inset, 0)
            setViewPadding(R.id.widgetMode, chipX, chipY, chipX, chipY)
            setViewPadding(R.id.widgetToggle, 0, vertical, 0, vertical)
            setTextViewTextSize(R.id.widgetBrand, TypedValue.COMPLEX_UNIT_SP, if (size.narrow) 12f else 13f)
            setTextViewTextSize(R.id.widgetStatus, TypedValue.COMPLEX_UNIT_SP, if (size.narrow) 10f else 11f)
            setTextViewTextSize(R.id.widgetMode, TypedValue.COMPLEX_UNIT_SP, if (size.narrow) 10f else 11f)
            setTextViewText(R.id.widgetStatus, s.status(en, compact))
            setContentDescription(R.id.widgetStatus, s.status(en))
            setImageViewResource(R.id.widgetDot, s.dot)
            setTextViewText(R.id.widgetNode, label)
            setTextViewText(R.id.widgetMode, s.mode(en))
            setContentDescription(R.id.widgetNode, label)
            setImageViewResource(R.id.widgetToggle, track)
            setContentDescription(R.id.widgetToggle, AppStrings.notifAction(ctx, s.active))
            setOnClickPendingIntent(R.id.widgetBody, PendingIntent.getActivity(ctx, 70, open, flags))
            setOnClickPendingIntent(R.id.widgetToggle, PendingIntent.getActivity(ctx, 71, toggle, flags))
        }
    }
}
