package com.neeovpn.android.ui

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.webkit.JavascriptInterface
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Toast
import androidx.activity.OnBackPressedCallback
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import androidx.core.view.WindowCompat
import com.neeovpn.android.NeeoApp
import com.neeovpn.android.service.NeeoVpnService
import java.io.File
import java.net.HttpURLConnection
import java.net.URL

class MainActivity : AppCompatActivity() {
    companion object {
        private const val PREFS_NAME = "neeo_prefs"
        private const val KEY_BATTERY_OPT_PROMPTED = "battery_opt_prompted"
    }

    private lateinit var webView: WebView

    private val vpnConsentLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        NeeoApp.instance.runtime.onVpnPermissionResult(result.resultCode == Activity.RESULT_OK)
    }

    private val notifPermLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        if (granted) {
            val rt = NeeoApp.instance.runtime
            NeeoVpnService.postStatusNotification(applicationContext, rt.lastState, rt.lastNode, rt.lastMode)
        }
        maybePromptBatteryOptimizationOnce()
    }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        var awaitingNotifPrompt = false
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED
            ) {
                awaitingNotifPrompt = true
                notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }

        webView = WebView(this)
        setContentView(webView)

        webView.settings.apply {
            javaScriptEnabled = true
            domStorageEnabled = true
            databaseEnabled = true
            cacheMode = WebSettings.LOAD_NO_CACHE
            allowFileAccess = false
            allowContentAccess = false
            mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
            useWideViewPort = true
            loadWithOverviewMode = true
            builtInZoomControls = false
            displayZoomControls = false
        }

        webView.webChromeClient = WebChromeClient()
        webView.webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(view: WebView?, request: WebResourceRequest?): Boolean {
                val uri = request?.url ?: return false
                val host = uri.host.orEmpty()
                if (host == "127.0.0.1" || host == "localhost") {
                    return false
                }
                return try {
                    startActivity(Intent(Intent.ACTION_VIEW, uri))
                    true
                } catch (_: Throwable) {
                    true
                }
            }
        }

        // Remove any leftover debug report from previous sessions (H09)
        try {
            File(cacheDir, "neeo-vpn-debug.txt").delete()
        } catch (_: Throwable) {}

        webView.addJavascriptInterface(object {
            @JavascriptInterface
            fun getToken(): String = NeeoApp.instance.runtime.apiToken

            @JavascriptInterface
            fun shareDebugReport() {
                val base = NeeoApp.instance.runtime.uiUrl
                if (base.isNotEmpty()) {
                    shareDebugReport("$base/api/debug-report")
                }
            }

            @JavascriptInterface
            fun setTheme(theme: String) {
                runOnUiThread {
                    applySystemBarsTheme(theme == "dark")
                }
            }
        }, "NeeoAuth")

        // Handle fallback download requests via native Android Share Sheet
        webView.setDownloadListener { url, _, _, _, _ ->
            shareDebugReport(url)
        }

        NeeoApp.instance.runtime.registerPermissionRequester { intent ->
            runOnUiThread {
                vpnConsentLauncher.launch(intent)
            }
        }

        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                webView.evaluateJavascript(
                    "(function(){ if (typeof currentView !== 'undefined' && currentView === 'config-detail') { closeConfigDetail(); return 'handled'; } if (typeof currentView !== 'undefined' && currentView !== 'home') { go('home'); return 'handled'; } return 'exit'; })()"
                ) { res ->
                    if (res == null || !res.contains("handled")) {
                        moveTaskToBack(true)
                    }
                }
            }
        })

        Thread {
            try {
                val uiUrl = NeeoApp.instance.runtime.ensureStarted()
                runOnUiThread {
                    webView.loadUrl(uiUrl)
                }
                NeeoApp.instance.runtime.maybeAutoConnectOnLaunch()
            } catch (e: Throwable) {
                runOnUiThread {
                    Toast.makeText(this, "Ошибка запуска ядра: ${e.message}", Toast.LENGTH_LONG).show()
                }
            }
        }.start()

        if (!awaitingNotifPrompt) {
            window.decorView.post {
                maybePromptBatteryOptimizationOnce()
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun applySystemBarsTheme(isDark: Boolean) {
        val statusBg = if (isDark) Color.parseColor("#0F0F10") else Color.parseColor("#FAFAFA")
        val navBg = if (isDark) Color.parseColor("#141415") else Color.parseColor("#FFFFFF")
        window.statusBarColor = statusBg
        window.navigationBarColor = navBg
        val controller = WindowCompat.getInsetsController(window, window.decorView)
        controller.isAppearanceLightStatusBars = !isDark
        controller.isAppearanceLightNavigationBars = !isDark
    }

    private fun maybePromptBatteryOptimizationOnce() {
        val prefs = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        if (prefs.getBoolean(KEY_BATTERY_OPT_PROMPTED, false)) {
            return
        }
        prefs.edit().putBoolean(KEY_BATTERY_OPT_PROMPTED, true).apply()
        val rt = NeeoApp.instance.runtime
        if (!rt.isIgnoringBatteryOptimizations()) {
            rt.requestIgnoreBatteryOptimizations()
        }
    }

    override fun onResume() {
        super.onResume()
        val rt = NeeoApp.instance.runtime
        if (rt.uiUrl.isNotEmpty()) {
            webView.evaluateJavascript("if (typeof loadState === 'function') loadState(false);", null)
            NeeoVpnService.postStatusNotification(applicationContext, rt.lastState, rt.lastNode, rt.lastMode)
        }
    }

    override fun onDestroy() {
        NeeoApp.instance.runtime.registerPermissionRequester(null)
        try {
            File(cacheDir, "neeo-vpn-debug.txt").delete()
        } catch (_: Throwable) {}
        webView.destroy()
        super.onDestroy()
    }

    private fun shareDebugReport(downloadUrl: String) {
        Thread {
            try {
                val conn = URL(downloadUrl).openConnection() as HttpURLConnection
                conn.connectTimeout = 5000
                conn.readTimeout = 10000
                val token = NeeoApp.instance.runtime.apiToken
                if (token.isNotEmpty()) {
                    conn.setRequestProperty("X-Neeo-Token", token)
                }
                val text = conn.inputStream.bufferedReader().use { it.readText() }
                conn.disconnect()

                val outFile = File(cacheDir, "neeo-vpn-debug.txt")
                outFile.writeText(text)
                val uri: Uri = FileProvider.getUriForFile(
                    this,
                    "$packageName.fileprovider",
                    outFile
                )
                val share = Intent(Intent.ACTION_SEND).apply {
                    type = "text/plain"
                    putExtra(Intent.EXTRA_STREAM, uri)
                    putExtra(Intent.EXTRA_SUBJECT, "Neeo VPN Debug Report")
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                }
                runOnUiThread {
                    startActivity(Intent.createChooser(share, "Сохранить или отправить отчёт"))
                }
            } catch (e: Throwable) {
                runOnUiThread {
                    Toast.makeText(this, "Ошибка экспорта отчёта: ${e.message}", Toast.LENGTH_SHORT).show()
                }
            }
        }.start()
    }
}
