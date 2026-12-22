package com.neeovpn.android.widget

import org.junit.Assert.*
import org.junit.Test

class WidgetStateTest {
    @Test fun stateAndMode() {
        for (state in listOf("connecting", "connected", "reloading")) {
            assertTrue(WidgetState(state, "", "proxy").active)
        }
        assertFalse(WidgetState("disconnected", "", "direct").active)
        assertFalse(WidgetState("error", "", "config").active)
        for ((key, label) in mapOf("config" to "По правилам", "proxy" to "PROXY", "direct" to "DIRECT", "antidpi" to "AntiDPI")) {
            assertEquals(label, WidgetState("connected", "", key).mode(false))
        }
        assertEquals("By rules", WidgetState("connected", "", "config").mode(true))
    }

    @Test fun compactGridAndFontScale() {
        val small = WidgetSize(110, 110)
        assertTrue(small.short)
        assertTrue(small.compactStatus(1f, false))
        val normal = WidgetSize(160, 170)
        assertFalse(normal.short)
        assertFalse(normal.compactStatus(1f, false))
        assertTrue(normal.compactStatus(1.5f, false))
        assertTrue(normal.compactStatus(1f, true))
        assertEquals(20, WidgetSize(360, 220).inset)
    }

    @Test fun indicatorAndLabels() {
        val on = WidgetState("connected", "Long server name", "proxy")
        val off = on.copy(state = "disconnected")
        assertEquals("Подключено", on.status(false))
        assertEquals("Вкл.", on.status(false, true))
        assertEquals("Off", off.status(true, true))
        assertEquals("Отключено", off.status(false))
        assertEquals("Connecting…", on.copy(state = "reloading").status(true))
        assertEquals(4, listOf(on, off, on.copy(state = "connecting"), on.copy(state = "error"))
            .map { it.dot }.distinct().size)
    }
}
