package com.neeovpn.android.core

import java.net.Inet4Address
import java.net.InetAddress

// Keep selection independent of ConnectivityManager so handoffs can be
// exercised in JVM tests, including the case where activeNetwork is our VPN.
internal data class PhysicalLink<T>(
    val id: T,
    val vpn: Boolean,
    val internet: Boolean,
    val validated: Boolean,
    val unmetered: Boolean
)

internal fun <T> selectPhysicalLink(
    links: List<PhysicalLink<T>>,
    active: T?,
    best: T?,
    lost: T?
): T? = links.asSequence()
    .filter { it.id != lost && !it.vpn && it.internet }
    .maxByOrNull {
        when {
            it.id == active -> 4
            it.id == best -> 3
            it.validated && it.unmetered -> 2
            it.validated -> 1
            else -> 0
        }
    }?.id

internal fun physicalDns(servers: List<InetAddress>): String? =
    servers.firstOrNull {
        it is Inet4Address && !it.isLoopbackAddress && !it.isAnyLocalAddress &&
            it.hostAddress?.startsWith("172.19.0.") != true
    }?.hostAddress
