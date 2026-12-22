package com.neeovpn.android.service

import android.net.VpnService
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class VpnServiceStartTest {
    @Test
    fun onlySystemStartsRestoreTheTunnel() {
        assertTrue(isSystemVpnStart(null))
        assertTrue(isSystemVpnStart(VpnService.SERVICE_INTERFACE))
        assertFalse(isSystemVpnStart(NeeoVpnService.ACTION_PREPARE_SERVICE))
        assertFalse(isSystemVpnStart(NeeoVpnService.ACTION_STOP_VPN))
        assertFalse(isSystemVpnStart(NeeoVpnService.ACTION_START_VPN))
    }
}
