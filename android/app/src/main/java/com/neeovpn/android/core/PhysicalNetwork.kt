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

// Collapse host interface IDs into network prefixes so RFC 4941 IPv6 privacy
// address rotations on the same Wi-Fi/cellular link do not look like a new network.
internal fun stableNetworkPrefix(address: InetAddress, prefixLength: Int): String? {
    if (address.isLoopbackAddress || address.isLinkLocalAddress || address.isAnyLocalAddress) {
        return null
    }
    val raw = address.address.copyOf()
    val maxBits = if (raw.size == 4) 32 else 64
    val bits = prefixLength.coerceIn(0, maxBits)
    val fullBytes = bits / 8
    val remBits = bits % 8
    for (i in fullBytes until raw.size) {
        raw[i] = if (i == fullBytes && remBits > 0) {
            (raw[i].toInt() and (0xff shl (8 - remBits))).toByte()
        } else {
            0
        }
    }
    return "${InetAddress.getByAddress(raw).hostAddress}/$bits"
}
