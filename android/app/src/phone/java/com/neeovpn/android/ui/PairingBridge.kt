package com.neeovpn.android.ui

import androidx.appcompat.app.AppCompatActivity
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import com.neeovpn.android.core.AppStrings

internal class PairingBridge(private val activity: AppCompatActivity) {
    private var reply: ((String) -> Unit)? = null
    private val scanner = activity.registerForActivityResult(ScanContract()) { result ->
        val callback = reply
        reply = null
        val code = result.contents.orEmpty()
        callback?.invoke("pair-scan:" + if (code.length <= 1024) code else "invalid")
    }

    fun handle(message: String, send: (String) -> Unit) {
        if (message != "pair-scan" || reply != null) return
        val prompt = if (AppStrings.isEnglish(activity)) "Scan the QR code on your TV" else "Наведите камеру на QR-код на ТВ"
        reply = send
        try {
            scanner.launch(ScanOptions().setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                .setBeepEnabled(false).setBarcodeImageEnabled(false).setPrompt(prompt))
        } catch (_: RuntimeException) {
            reply = null
            send("pair-scan:invalid")
        }
    }
}
