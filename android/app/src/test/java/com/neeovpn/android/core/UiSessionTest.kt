package com.neeovpn.android.core

import java.net.InetAddress
import java.net.ServerSocket
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import org.junit.Assert.*
import org.junit.Test

class UiSessionTest {
    private val token = "ab".repeat(32)
    private val origin = "http://127.0.0.1:23456"

    @Test
    fun requiresCompleteNativeSession() {
        val session = UiSession.fromNative("$origin|$token")
        assertEquals(origin, session.origin)
        assertEquals(token, session.token)
        for (invalid in listOf(
            origin, "$origin|", "$origin|abcd", "$origin|$token|extra",
            "http://127.0.0.1:0|$token", "http://127.0.0.1:65536|$token",
            "http://localhost:23456|$token", "$origin/path|$token"
        )) {
            val error = assertThrows(IllegalArgumentException::class.java) { UiSession.fromNative(invalid) }
            assertFalse(error.message.orEmpty().contains(token))
        }
    }

    @Test
    fun onlyCurrentRootCanBeTheDocument() {
        val session = UiSession.fromNative("$origin|$token")
        assertTrue(session.isPage(origin))
        assertTrue(session.permitsRequest("$origin/", "GET", true))
        assertFalse(session.permitsRequest("$origin/", "POST", true))
        assertFalse(session.permitsRequest("$origin/", "GET", false))
        assertFalse(session.permitsRequest("$origin/api/state", "GET", true))
        assertFalse(session.isPage("$origin/?token=other"))
        assertTrue(session.permitsRequest("$origin/api/state", "GET", false))
        assertTrue(session.permitsRequest("$origin/api/config", "POST", false))
        assertTrue(session.permitsRequest("$origin/assets/logo-mark.png", "GET", false))
        for (foreign in listOf(
            "http://127.0.0.1:23457", "https://127.0.0.1:23456", "http://localhost:23456",
            "http://user@127.0.0.1:23456", "http://127.0.0.1:23456@example.org", "file://"
        )) {
            assertFalse(session.isPage("$foreign/"))
            assertFalse(session.permitsRequest("$foreign/api/state", "GET", false))
        }
    }

    @Test
    fun exportPreservesReportAndRefusesRedirects() {
        val report = "DNS example.org → 192.0.2.1\n"
        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { server ->
            server.soTimeout = 3000
            val base = "http://127.0.0.1:${server.localPort}"
            val session = UiSession.fromNative("$base|$token")
            val responses = listOf(
                "200 OK\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n$report",
                "302 Found\r\nLocation: $base/other\r\n\r\n",
                "200 OK\r\nContent-Type: text/html\r\n\r\n<html/>",
                "200 OK\r\nContent-Type: application/json; charset=utf-8\r\n\r\n{}",
                "200 OK\r\nContent-Type: text/plain\r\n\r\nwrong"
            )
            val serve = FutureTask {
                for ((index, response) in responses.withIndex()) {
                    server.accept().use { client ->
                        client.soTimeout = 3000
                        val reader = client.getInputStream().bufferedReader()
                        val headers = reader.lineSequence().takeWhile { it.isNotEmpty() }.toList()
                        val path = if (index < 3) "/api/debug-report" else "/api/antidpi/report"
                        assertEquals("GET $path HTTP/1.1", headers.first())
                        assertTrue(headers.contains("X-Neeo-Token: $token"))
                        client.getOutputStream().write("HTTP/1.1 $response".toByteArray())
                    }
                }
            }
            Thread(serve).start()
            assertArrayEquals(report.toByteArray(), session.debugReport())
            val redirect = assertThrows(IllegalStateException::class.java) { session.debugReport() }
            assertEquals("HTTP 302", redirect.message)
            assertThrows(IllegalStateException::class.java) { session.debugReport() }
            assertArrayEquals("{}".toByteArray(), session.debugReport(antiDpi = true))
            assertThrows(IllegalStateException::class.java) { session.debugReport(antiDpi = true) }
            serve.get(3, TimeUnit.SECONDS)
        }
    }
}
