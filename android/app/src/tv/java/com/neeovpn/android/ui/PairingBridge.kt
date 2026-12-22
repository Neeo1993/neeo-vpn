package com.neeovpn.android.ui

import android.graphics.Bitmap
import android.graphics.Color
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.util.Base64
import androidx.appcompat.app.AppCompatActivity
import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import java.io.ByteArrayOutputStream
import java.net.Inet4Address

internal class PairingBridge(private val activity: AppCompatActivity) {
    @Suppress("DEPRECATION")
    private fun localAddress(): String? {
        val cm = activity.getSystemService(ConnectivityManager::class.java)
        for (network in cm.allNetworks.sortedByDescending { it == cm.activeNetwork }) {
            val caps = cm.getNetworkCapabilities(network) ?: continue
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
            if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) &&
                !caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) continue
            val addresses = cm.getLinkProperties(network)?.linkAddresses ?: continue
            val address = addresses.map { it.address }.firstOrNull { it is Inet4Address && it.isSiteLocalAddress }
            if (address != null) return address.hostAddress
        }
        return null
    }

    fun handle(message: String, send: (String) -> Unit) {
        if (message == "pair-address") {
            send("pair-address:" + runCatching { localAddress() }.getOrNull().orEmpty())
        } else if (message.startsWith("pair-image:") && message.length <= 1100) {
            val id = message.substringAfter(':').substringBefore(':')
            val code = message.substringAfter("pair-image:$id:")
            Thread {
                val png = runCatching { encode(code) }.getOrDefault("")
                activity.runOnUiThread { send("pair-image:$id:$png") }
            }.start()
        }
    }

    private fun encode(code: String): String {
        val matrix = QRCodeWriter().encode(code, BarcodeFormat.QR_CODE, 0, 0)
        val size = matrix.width
        val pixels = IntArray(size * size) { i ->
            if (matrix[i % size, i / size]) Color.BLACK else Color.WHITE
        }
        val bitmap = Bitmap.createBitmap(pixels, size, size, Bitmap.Config.ARGB_8888)
        val bytes = ByteArrayOutputStream()
        bitmap.compress(Bitmap.CompressFormat.PNG, 100, bytes)
        return Base64.encodeToString(bytes.toByteArray(), Base64.NO_WRAP)
    }
}
