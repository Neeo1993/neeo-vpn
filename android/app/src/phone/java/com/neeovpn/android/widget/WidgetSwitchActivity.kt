package com.neeovpn.android.widget

import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import com.neeovpn.android.service.NeeoVpnService
import com.neeovpn.android.ui.MainActivity

// Private, transparent activity owns Android's VPN consent dialog on first use.
class WidgetSwitchActivity : ComponentActivity() {
    companion object {
        const val START = "com.neeovpn.android.widget.START"
        const val STOP = "com.neeovpn.android.widget.STOP"
    }

    private val consent = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (it.resultCode == RESULT_OK && VpnService.prepare(this) == null) {
            command(NeeoVpnService.ACTION_START_VPN)
        } else finish()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (savedInstanceState != null) return
        when (intent.action) {
            STOP -> command(NeeoVpnService.ACTION_STOP_VPN)
            START -> {
                val request = VpnService.prepare(this)
                if (request == null) command(NeeoVpnService.ACTION_START_VPN)
                else consent.launch(request)
            }
            else -> finish()
        }
    }

    private fun command(action: String) {
        try {
            ContextCompat.startForegroundService(this, Intent(this, NeeoVpnService::class.java).setAction(action))
        } catch (_: RuntimeException) {
            startActivity(Intent(this, MainActivity::class.java))
        }
        finish()
    }
}
