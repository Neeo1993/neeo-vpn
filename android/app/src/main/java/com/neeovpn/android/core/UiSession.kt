package com.neeovpn.android.core

import java.net.HttpURLConnection
import java.net.Proxy
import java.net.URL

// Keep the native listener address and its token together. Never log the JNI result.
internal class UiSession private constructor(val origin: String, val token: String) {
    companion object {
        private val nativeResult = Regex("""(http://127\.0\.0\.1:([1-9][0-9]{0,4}))\|([0-9a-f]{64})""")

        fun fromNative(result: String): UiSession {
            val match = nativeResult.matchEntire(result)
            require(match != null && match.groupValues[2].toInt() <= 65535) {
                "Некорректный адрес или токен локального интерфейса"
            }
            return UiSession(match.groupValues[1], match.groupValues[3])
        }
    }

    fun isPage(url: String?): Boolean = url == origin || url == "$origin/"

    fun permitsRequest(url: String, method: String, mainFrame: Boolean): Boolean {
        if (mainFrame) return method == "GET" && isPage(url)
        if (method == "GET" && (url == "$origin/assets/logo-mark.png" || url.startsWith("data:image/"))) {
            return true
        }
        return (method == "GET" || method == "POST") && url.startsWith("$origin/api/")
    }

    private fun connection(path: String, method: String): HttpURLConnection =
        (URL(origin + path).openConnection(Proxy.NO_PROXY) as HttpURLConnection).apply {
            instanceFollowRedirects = false
            useCaches = false
            requestMethod = method
            connectTimeout = 5000
            readTimeout = if (method == "POST") 20000 else 10000
            setRequestProperty("X-Neeo-Token", token)
        }

    fun autoConnect() {
        val conn = connection("/api/auto-connect", "POST")
        try {
            conn.responseCode
        } finally {
            conn.disconnect()
        }
    }

    fun debugReport(antiDpi: Boolean = false): ByteArray {
        val conn = connection(if (antiDpi) "/api/antidpi/report" else "/api/debug-report", "GET")
        val expected = if (antiDpi) "application/json" else "text/plain"
        try {
            check(conn.responseCode == HttpURLConnection.HTTP_OK) { "HTTP ${conn.responseCode}" }
            check(conn.contentType?.substringBefore(';') == expected) { "Неверный формат отчёта" }
            return conn.inputStream.use { it.readBytes() }
        } finally {
            conn.disconnect()
        }
    }
}
