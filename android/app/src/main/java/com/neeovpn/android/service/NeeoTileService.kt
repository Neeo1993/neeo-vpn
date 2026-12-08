package com.neeovpn.android.service

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import androidx.core.content.ContextCompat
import com.neeovpn.android.NeeoApp
import com.neeovpn.android.core.NeeoCoreBridge
import com.neeovpn.android.ui.MainActivity

class NeeoTileService : TileService() {
    companion object {
        fun requestSync(context: Context) {
            try {
                requestListeningState(
                    context,
                    ComponentName(context, NeeoTileService::class.java)
                )
            } catch (_: Throwable) {
            }
        }
    }

    override fun onStartListening() {
        super.onStartListening()
        syncTile()
    }

    override fun onClick() {
        super.onClick()
        val rt = NeeoApp.instance.runtime
        val active = rt.lastState == "connected" || rt.lastState == "connecting"
        if (active) {
            Thread {
                try {
                    NeeoCoreBridge.nativeStopVpn()
                } catch (_: Throwable) {
                }
            }.start()
            return
        }

        if (VpnService.prepare(this) != null) {
            val intent = Intent(this, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                val pi = android.app.PendingIntent.getActivity(
                    this,
                    2,
                    intent,
                    android.app.PendingIntent.FLAG_UPDATE_CURRENT or android.app.PendingIntent.FLAG_IMMUTABLE
                )
                startActivityAndCollapse(pi)
            } else {
                @Suppress("DEPRECATION")
                startActivityAndCollapse(intent)
            }
            return
        }

        val svcIntent = Intent(this, NeeoVpnService::class.java).apply {
            action = NeeoVpnService.ACTION_START_VPN
        }
        ContextCompat.startForegroundService(this, svcIntent)
    }

    private fun syncTile() {
        val tile = qsTile ?: return
        val rt = NeeoApp.instance.runtime
        val route = rt.lastMode.ifBlank { "CONFIG" }
        when (rt.lastState) {
            "connected" -> {
                tile.state = Tile.STATE_ACTIVE
                tile.label = "Neeo VPN"
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    tile.subtitle = if (rt.lastNode.isNotBlank()) "${rt.lastNode} · $route" else route
                }
            }
            "connecting", "reloading" -> {
                tile.state = Tile.STATE_ACTIVE
                tile.label = "Neeo VPN"
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    tile.subtitle = "Подключение... · $route"
                }
            }
            else -> {
                tile.state = Tile.STATE_INACTIVE
                tile.label = "Neeo VPN"
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    tile.subtitle = "Отключено · $route"
                }
            }
        }
        tile.updateTile()
    }
}
