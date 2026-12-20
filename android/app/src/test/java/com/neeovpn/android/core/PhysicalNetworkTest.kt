package com.neeovpn.android.core

import java.net.InetAddress
import org.junit.Assert.*
import org.junit.Test

class PhysicalNetworkTest {
    private val wifi = PhysicalLink("wifi", false, true, true, true)
    private val cell = PhysicalLink("cell", false, true, true, false)
    private val vpn = PhysicalLink("tun", true, true, true, true)

    @Test
    fun lostWifiUsesCellularEvenWhenActiveNetworkIsVpn() {
        assertEquals("cell", selectPhysicalLink(listOf(wifi, vpn, cell), "tun", null, "wifi"))
        assertNull(selectPhysicalLink(listOf(wifi, vpn), "tun", null, "wifi"))
        assertNull(selectPhysicalLink(listOf(vpn, cell.copy(internet = false)), "tun", null, null))
    }

    @Test
    fun standbyCallbacksDoNotOverrideActiveOrBestNetwork() {
        val links = listOf(cell, wifi, vpn)
        assertEquals("wifi", selectPhysicalLink(links, "tun", null, null))
        assertEquals("cell", selectPhysicalLink(links, "tun", "cell", null))
        assertEquals("cell", selectPhysicalLink(links, "cell", "wifi", null))
    }

    @Test
    fun resolverSkipsTunnelLoopbackAndUnspecifiedAddresses() {
        val invalid = listOf("127.0.0.1", "172.19.0.2", "::1", "0.0.0.0").map { InetAddress.getByName(it) }
        assertNull(physicalDns(invalid))
        assertEquals("192.0.2.53", physicalDns(invalid + InetAddress.getByName("192.0.2.53")))
    }

    @Test
    fun stableNetworkPrefixIgnoresTemporaryIPv6HostIDsAndLinkLocal() {
        val v6a = stableNetworkPrefix(InetAddress.getByName("2001:db8:abcd:12::1111"), 64)
        val v6b = stableNetworkPrefix(InetAddress.getByName("2001:db8:abcd:12:cafe:babe:1234:5678"), 128)
        assertEquals(v6a, v6b)
        assertEquals("2001:db8:abcd:12:0:0:0:0/64", v6a)
        assertEquals("192.168.1.0/24", stableNetworkPrefix(InetAddress.getByName("192.168.1.42"), 24))
        assertNull(stableNetworkPrefix(InetAddress.getByName("fe80::1"), 64))
        assertNull(stableNetworkPrefix(InetAddress.getByName("127.0.0.1"), 8))
    }
}
