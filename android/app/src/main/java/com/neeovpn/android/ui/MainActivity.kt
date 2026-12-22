package com.neeovpn.android.ui

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Color
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.webkit.WebChromeClient
import android.webkit.WebMessage
import android.webkit.WebMessagePort
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Toast
import androidx.activity.OnBackPressedCallback
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import androidx.core.net.toUri
import androidx.core.view.WindowCompat
import com.neeovpn.android.BuildConfig
import com.neeovpn.android.NeeoApp
import com.neeovpn.android.core.AppStrings
import com.neeovpn.android.core.UiSession
import com.neeovpn.android.service.NeeoTileService
import com.neeovpn.android.service.NeeoVpnService
import java.io.ByteArrayInputStream
import java.io.File

class MainActivity : AppCompatActivity() {
    companion object {
        private const val PREFS_NAME = "neeo_prefs"
        private const val KEY_BATTERY_OPT_PROMPTED = "battery_opt_prompted"
    }

    private lateinit var webView: WebView
    private val pairing = PairingBridge(this)
    private val alwaysOnVpn by lazy { AlwaysOnVpn(this) }
    private val tvBackground by lazy { TvBackground(this, alwaysOnVpn) }
    private var pageRecoveryUsed = false
    private var uiPort: WebMessagePort? = null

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

        // Remove any leftover debug/AntiDPI reports from previous sessions (H09)
        try {
            File(cacheDir, "neeo-vpn-debug.txt").delete()
            File(cacheDir, "neeo-antidpi.json").delete()
        } catch (_: Throwable) {}

        NeeoApp.instance.runtime.registerPermissionRequester { intent ->
            runOnUiThread {
                vpnConsentLauncher.launch(intent)
            }
        }

        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                webView.evaluateJavascript(
                    """(function() {
                        if (typeof tvBack === 'function' && tvBack()) return 'handled';
                        if (typeof closeTopModal === 'function' && closeTopModal()) return 'handled';
                        if (typeof currentView === 'undefined' || currentView === 'home') return 'exit';
                        if (currentView === 'config-detail') closeConfigDetail();
                        else go('home');
                        return 'handled';
                    })()"""
                ) { res ->
                    if (res == null || !res.contains("handled")) {
                        moveTaskToBack(true)
                    }
                }
            }
        })

        Thread {
            try {
                val session = NeeoApp.instance.runtime.ensureStarted()
                runOnUiThread {
                    if (!isDestroyed && !isFinishing) loadCorePage(session)
                }
                NeeoApp.instance.runtime.maybeAutoConnectOnLaunch()
            } catch (e: Throwable) {
                runOnUiThread {
                    Toast.makeText(this, AppStrings.coreStartError(this, e.message), Toast.LENGTH_LONG).show()
                }
            }
        }.start()

        if (!awaitingNotifPrompt) {
            window.decorView.post {
                maybePromptBatteryOptimizationOnce()
            }
        }
    }

    private fun loadCorePage(session: UiSession) {
        webView.webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
                // External links use the core's allowlisted /api/open-url handler.
                return !request.isForMainFrame || request.isRedirect || request.method != "GET" ||
                    !session.isPage(request.url.toString())
            }

            override fun shouldInterceptRequest(view: WebView, request: WebResourceRequest): WebResourceResponse? {
                if (session === NeeoApp.instance.runtime.uiSession &&
                    session.permitsRequest(request.url.toString(), request.method, request.isForMainFrame)
                ) return null
                return WebResourceResponse(
                    "text/plain", "utf-8", 403, "Forbidden", emptyMap(), ByteArrayInputStream(byteArrayOf())
                )
            }

            override fun onPageStarted(view: WebView, url: String, favicon: Bitmap?) {
                closePort()
            }

            override fun onPageFinished(view: WebView, url: String) {
                if (isDestroyed || isFinishing || uiPort != null || !session.isPage(url) ||
                    !session.isPage(view.url) || session !== NeeoApp.instance.runtime.uiSession
                ) return
                if (BuildConfig.FLAVOR == "tv") {
                    view.requestFocus()
                    view.evaluateJavascript("enableTV()", null)
                }
                connectPage(session)
            }
        }
        webView.loadUrl(session.origin + "/")
    }

    private fun closePort() {
        uiPort?.close()
        uiPort = null
    }

    private fun postToPage(port: WebMessagePort?, session: UiSession?, data: String) {
        if (port == null || session == null || isDestroyed || isFinishing ||
            uiPort !== port || session !== NeeoApp.instance.runtime.uiSession ||
            !session.isPage(webView.url)
        ) return
        runCatching { port.postMessage(WebMessage(data)) }
    }

    private fun currentPageSender(): ((String) -> Unit)? {
        val port = uiPort ?: return null
        val session = NeeoApp.instance.runtime.uiSession ?: return null
        return { data -> postToPage(port, session, data) }
    }

    private fun connectPage(session: UiSession) {
        // Available since API 23. Only the main frame at this exact origin
        // receives the port. No Java object is exposed to JavaScript.
        val (local, page) = webView.createWebMessageChannel()
        uiPort = local
        var acknowledged = false
        val send: (String) -> Unit = { response -> postToPage(local, session, response) }
        local.setWebMessageCallback(object : WebMessagePort.WebMessageCallback() {
            override fun onMessage(port: WebMessagePort, message: WebMessage) {
                if (local !== uiPort || session !== NeeoApp.instance.runtime.uiSession ||
                    !session.isPage(webView.url)
                ) return
                acknowledged = true
                when (message.data) {
                    "theme:dark" -> applySystemBarsTheme(true)
                    "theme:light" -> applySystemBarsTheme(false)
                    "lang:ru", "lang:en" -> {
                        AppStrings.setLanguage(applicationContext, message.data.removePrefix("lang:"))
                        val rt = NeeoApp.instance.runtime
                        NeeoVpnService.postStatusNotification(applicationContext, rt.lastState, rt.lastNode, rt.lastMode)
                        NeeoTileService.requestSync(applicationContext)
                        com.neeovpn.android.widget.WidgetSync.refresh(applicationContext)
                    }
                    "always-on-check" -> if (alwaysOnVpn.offerIfReady()) {
                        send("always-on-checked")
                    }
                    "always-on-settings" -> alwaysOnVpn.openSettings()
                    "tv-intro:true", "tv-intro:false" -> if (BuildConfig.FLAVOR == "tv") {
                        tvBackground.sendStatus(send)
                        tvBackground.requestIntro(message.data.endsWith(":true"))
                        tvBackground.showIfReady(send)
                    }
                    "tv-background:true", "tv-background:false" -> if (BuildConfig.FLAVOR == "tv") {
                        tvBackground.showOptions(message.data.endsWith(":true"), send)
                    }
                    "share-report" -> shareDebugReport(session)
                    "share-antidpi" -> shareDebugReport(session, antiDpi = true)
                    else -> pairing.handle(message.data.orEmpty(), send)
                }
            }
        })
        webView.postWebMessage(WebMessage("neeo-ui", arrayOf(page)), session.origin.toUri())
        local.postMessage(WebMessage(session.token))
        // The page sends its language immediately after accepting the port.
        // Recover a lost initial handshake once, without restarting the VPN.
        webView.postDelayed({
            if (!acknowledged && !pageRecoveryUsed && !isDestroyed && !isFinishing &&
                uiPort === local && session === NeeoApp.instance.runtime.uiSession &&
                session.isPage(webView.url)
            ) {
                pageRecoveryUsed = true
                closePort()
                webView.reload()
            }
        }, 5000L)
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

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus && BuildConfig.FLAVOR == "tv") tvBackground.showIfReady(currentPageSender())
    }

    private fun maybePromptBatteryOptimizationOnce() {
        if (BuildConfig.FLAVOR == "tv") return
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

    override fun onStop() {
        webView.evaluateJavascript("if (typeof setHostVisible === 'function') setHostVisible(false);", null)
        super.onStop()
    }

    override fun onResume() {
        super.onResume()
        if (BuildConfig.FLAVOR == "tv") tvBackground.sendStatus(currentPageSender())
        val rt = NeeoApp.instance.runtime
        if (rt.uiSession != null) {
            webView.evaluateJavascript("if (typeof setHostVisible === 'function') setHostVisible(true);", null)
            NeeoVpnService.postStatusNotification(applicationContext, rt.lastState, rt.lastNode, rt.lastMode)
        }
    }

    override fun onDestroy() {
        NeeoApp.instance.runtime.registerPermissionRequester(null)
        closePort()
        try {
            File(cacheDir, "neeo-vpn-debug.txt").delete()
            File(cacheDir, "neeo-antidpi.json").delete()
        } catch (_: Throwable) {}
        webView.destroy()
        super.onDestroy()
    }

    private fun shareDebugReport(session: UiSession, antiDpi: Boolean = false) {
        val requestingPort = uiPort ?: return
        Thread {
            try {
                val report = session.debugReport(antiDpi)
                val outFile = File(cacheDir, if (antiDpi) "neeo-antidpi.json" else "neeo-vpn-debug.txt")
                outFile.writeBytes(report)
                val uri: Uri = FileProvider.getUriForFile(
                    this,
                    "$packageName.fileprovider",
                    outFile
                )
                val share = Intent(Intent.ACTION_SEND).apply {
                    type = if (antiDpi) "application/json" else "text/plain"
                    putExtra(Intent.EXTRA_STREAM, uri)
                    putExtra(Intent.EXTRA_SUBJECT, if (antiDpi) "Neeo AntiDPI" else "Neeo VPN Debug Report")
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                }
                runOnUiThread {
                    if (uiPort === requestingPort && session === NeeoApp.instance.runtime.uiSession) {
                        startActivity(Intent.createChooser(share, AppStrings.shareReportChooser(this)))
                    }
                }
            } catch (e: Throwable) {
                runOnUiThread {
                    if (uiPort === requestingPort) {
                        Toast.makeText(this, AppStrings.shareReportError(this, e.message), Toast.LENGTH_SHORT).show()
                    }
                }
            }
        }.start()
    }
}
