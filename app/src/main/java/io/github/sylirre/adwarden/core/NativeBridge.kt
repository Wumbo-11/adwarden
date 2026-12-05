// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sylirre

package io.github.sylirre.adwarden.core

import android.net.ConnectivityManager
import android.os.Build
import androidx.annotation.Keep
import io.github.sylirre.adwarden.data.CaptureRepository
import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteOrder

/**
 * Upcall target the native core holds a global reference to. Methods are called
 * from the core's datapath thread, so they must be cheap and thread-safe.
 *
 * `@Keep` and the explicit signatures are load-bearing: the Rust side resolves
 * these by name/descriptor via JNI.
 *
 * @param protector wraps `VpnService.protect(fd)` so upstream sockets bypass the
 *   tunnel; supplied by the service so this class stays unit-testable.
 * @param connectivity resolves the owning app UID of a flow for the firewall.
 */
class NativeBridge(
    private val capture: CaptureRepository,
    private val connectivity: ConnectivityManager,
    private val protector: (Int) -> Boolean,
) {
    /** Receive an encoded event batch and fan it into the capture repository. */
    @Keep
    fun onEvents(batch: ByteArray) {
        capture.onEvents(NativeEventCodec.decode(batch))
    }

    /**
     * Protect an upstream socket fd so its traffic bypasses the VPN.
     *
     * `VpnService.protect()` alone is the whole mechanism: it fwmarks the socket
     * ("protectedFromVpn", bit 17 / 0x20000) so routing skips the tunnel. We
     * deliberately do NOT also call `Network.bindSocket()` afterwards — it
     * rewrites SO_MARK with the network's netId, silently clearing the
     * protection bit.
     */
    @Keep
    fun protect(fd: Int): Boolean = protector(fd)

    /**
     * Resolve the owning app UID of a connection (IPPROTO_TCP=6 / UDP=17).
     * Returns INVALID_UID (-1) when unattributable.
     */
    @Keep
    fun lookupUid(proto: Int, srcIp: ByteArray, srcPort: Int, dstIp: ByteArray, dstPort: Int): Int =
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                val local = InetSocketAddress(InetAddress.getByAddress(srcIp), srcPort)
                val remote = InetSocketAddress(InetAddress.getByAddress(dstIp), dstPort)
                connectivity.getConnectionOwnerUid(proto, local, remote)
            } else {
                ProcNetUidLookup.lookup(proto, srcIp, srcPort, dstIp, dstPort)
            }
        } catch (_: Exception) {
            -1
        }
}

/**
 * Fallback `/proc/net/{tcp,tcp6,udp,udp6}` socket-to-UID resolver for Android 9
 * (API 28), where `ConnectivityManager.getConnectionOwnerUid` does not exist yet
 * and `/proc/net` remains readable to the VPN app.
 */
internal object ProcNetUidLookup {
    private const val IPPROTO_TCP = 6
    private const val IPPROTO_UDP = 17
    private val WHITESPACE = Regex("\\s+")
    private val littleEndian = ByteOrder.nativeOrder() == ByteOrder.LITTLE_ENDIAN

    fun lookup(proto: Int, srcIp: ByteArray, srcPort: Int, dstIp: ByteArray, dstPort: Int): Int {
        if (srcPort !in 1..65535 || dstPort !in 0..65535) return -1
        val paths = when (proto) {
            IPPROTO_TCP -> if (srcIp.size == 4) {
                listOf("/proc/net/tcp", "/proc/net/tcp6")
            } else {
                listOf("/proc/net/tcp6")
            }
            IPPROTO_UDP -> if (srcIp.size == 4) {
                listOf("/proc/net/udp", "/proc/net/udp6")
            } else {
                listOf("/proc/net/udp6")
            }
            else -> return -1
        }

        var localIpFallback = -1
        var wildcardFallback = -1
        for (path in paths) {
            val lines = runCatching { File(path).readLines() }.getOrNull() ?: continue
            val match = lookupInLines(lines, srcIp, srcPort, dstIp, dstPort)
            if (match.exact >= 0) return match.exact
            if (localIpFallback < 0 && match.localIpFallback >= 0) {
                localIpFallback = match.localIpFallback
            }
            if (wildcardFallback < 0 && match.wildcardFallback >= 0) {
                wildcardFallback = match.wildcardFallback
            }
        }
        return if (localIpFallback >= 0) localIpFallback else wildcardFallback
    }

    internal data class MatchResult(
        val exact: Int = -1,
        val localIpFallback: Int = -1,
        val wildcardFallback: Int = -1,
    )

    internal fun lookupInLines(
        lines: List<String>,
        srcIp: ByteArray,
        srcPort: Int,
        dstIp: ByteArray,
        dstPort: Int,
    ): MatchResult {
        var localIpFallback = -1
        var wildcardFallback = -1

        for (i in 1 until lines.size) {
            val cols = lines[i].trim().split(WHITESPACE)
            if (cols.size < 8) continue

            val uid = cols[7].toIntOrNull() ?: continue
            if (uid < 0) continue

            val (localIp, localPort) = parseEndpoint(cols[1]) ?: continue
            if (localPort != srcPort) continue

            val (remoteIp, remotePort) = parseEndpoint(cols[2]) ?: continue
            if (remotePort == dstPort && ipEquals(localIp, srcIp) && ipEquals(remoteIp, dstIp)) {
                return MatchResult(exact = uid)
            }

            if (remotePort == 0 && isZeroIp(remoteIp)) {
                if (localIpFallback < 0 && ipEquals(localIp, srcIp)) {
                    localIpFallback = uid
                } else if (wildcardFallback < 0 && isZeroIp(localIp)) {
                    wildcardFallback = uid
                }
            }
        }
        return MatchResult(localIpFallback = localIpFallback, wildcardFallback = wildcardFallback)
    }

    internal fun parseEndpoint(token: String): Pair<ByteArray, Int>? {
        val colon = token.indexOf(':')
        if (colon <= 0 || colon >= token.length - 1) return null
        val ipHex = token.substring(0, colon)
        val port = token.substring(colon + 1).toIntOrNull(16) ?: return null
        val ipBytes = parseProcHexIp(ipHex) ?: return null
        return ipBytes to port
    }

    private fun parseProcHexIp(hex: String): ByteArray? {
        if (hex.length != 8 && hex.length != 32) return null
        val out = ByteArray(hex.length / 2)
        for (word in 0 until hex.length / 8) {
            val baseHex = word * 8
            val baseByte = word * 4
            for (b in 0 until 4) {
                val idx = if (littleEndian) baseHex + (3 - b) * 2 else baseHex + b * 2
                val v = hex.substring(idx, idx + 2).toIntOrNull(16) ?: return null
                out[baseByte + b] = v.toByte()
            }
        }
        return out
    }

    private fun ipEquals(procIp: ByteArray, targetIp: ByteArray): Boolean {
        val normProc = unwrapMappedV4(procIp)
        val normTarget = unwrapMappedV4(targetIp)
        return normProc.contentEquals(normTarget)
    }

    private fun unwrapMappedV4(ip: ByteArray): ByteArray {
        if (ip.size == 16 && isIpv4Mapped(ip)) {
            return ip.copyOfRange(12, 16)
        }
        return ip
    }

    private fun isIpv4Mapped(ip: ByteArray): Boolean {
        for (i in 0 until 10) if (ip[i].toInt() != 0) return false
        return ip[10] == 0xff.toByte() && ip[11] == 0xff.toByte()
    }

    private fun isZeroIp(ip: ByteArray): Boolean = ip.all { it.toInt() == 0 }
}
