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

    @Test
    fun localAntiDpiDoesNotRequireVpnServerSelection() {
        val localWithoutNode = StartupFlags(
            localAntiDpi = true,
            hasConfig = true,
            configCorrupt = false,
            nodeSelectionRequired = true,
            autoStart = true,
            autoConnect = true,
            autoRecover = true,
        )
        assertTrue(shouldStartSystemVpn(localWithoutNode, isStickyRestart = false))
        assertTrue(shouldStartSystemVpn(localWithoutNode, isStickyRestart = true))
        assertFalse(shouldStartSystemVpn(localWithoutNode.copy(autoRecover = false), isStickyRestart = true))
        assertTrue(shouldStartSystemVpn(localWithoutNode.copy(autoRecover = false), isStickyRestart = false))
        assertTrue(shouldStartOnBroadcast(localWithoutNode, isPackageReplaced = false))
        assertTrue(shouldStartOnBroadcast(localWithoutNode, isPackageReplaced = true))
        assertFalse(shouldStartOnBroadcast(localWithoutNode.copy(autoStart = false), isPackageReplaced = false))
        assertFalse(shouldStartOnBroadcast(localWithoutNode.copy(autoConnect = false), isPackageReplaced = true))
        assertTrue(shouldStartSystemVpn(localWithoutNode.copy(hasConfig = false), isStickyRestart = true))

        val vpnWithoutNode = localWithoutNode.copy(localAntiDpi = false)
        assertFalse(shouldStartSystemVpn(vpnWithoutNode, isStickyRestart = false))
        assertFalse(shouldStartSystemVpn(vpnWithoutNode, isStickyRestart = true))
        assertFalse(shouldStartOnBroadcast(vpnWithoutNode, isPackageReplaced = false))
        assertFalse(shouldStartOnBroadcast(vpnWithoutNode, isPackageReplaced = true))

        val corrupt = localWithoutNode.copy(configCorrupt = true)
        assertFalse(shouldStartSystemVpn(corrupt, isStickyRestart = false))
        assertFalse(shouldStartOnBroadcast(corrupt, isPackageReplaced = false))
    }
}
