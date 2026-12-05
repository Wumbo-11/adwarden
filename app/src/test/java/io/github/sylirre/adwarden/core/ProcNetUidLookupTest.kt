// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sylirre

package io.github.sylirre.adwarden.core

import org.junit.Assert.assertEquals
import org.junit.Test
import java.net.InetAddress

class ProcNetUidLookupTest {

    @Test
    fun matchesExactIpv4TcpFlow() {
        val lines = listOf(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
            "   0: 0200000A:C350 08080808:01BB 01 00000000:00000000 00:00000000 00000000 10123        0 12345 1",
        )
        val res = ProcNetUidLookup.lookupInLines(
            lines = lines,
            srcIp = InetAddress.getByName("10.0.0.2").address,
            srcPort = 50000,
            dstIp = InetAddress.getByName("8.8.8.8").address,
            dstPort = 443,
        )
        assertEquals(10123, res.exact)
    }

    @Test
    fun matchesDualStackIpv4MappedSocketInTcp6() {
        val lines = listOf(
            "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
            "   3: 0000000000000000FFFF00000100007F:E0E8 0000000000000000FFFF000008080808:01BB 01 00000000:00000000 00:00000000 00000000 16878        0 1690910",
        )
        val res = ProcNetUidLookup.lookupInLines(
            lines = lines,
            srcIp = InetAddress.getByName("127.0.0.1").address,
            srcPort = 0xE0E8,
            dstIp = InetAddress.getByName("8.8.8.8").address,
            dstPort = 443,
        )
        assertEquals(16878, res.exact)
    }

    @Test
    fun matchesPureIpv6Flow() {
        val lines = listOf(
            "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
            "   0: 00000000000000000000000001000000:1F90 60480120000060480000000088880000:0035 01 00000000:00000000 00:00000000 00000000 10456        0 99",
        )
        val res = ProcNetUidLookup.lookupInLines(
            lines = lines,
            srcIp = InetAddress.getByName("::1").address,
            srcPort = 8080,
            dstIp = InetAddress.getByName("2001:4860:4860::8888").address,
            dstPort = 53,
        )
        assertEquals(10456, res.exact)
    }

    @Test
    fun fallsBackToWildcardRemoteForUnconnectedUdpSocket() {
        val lines = listOf(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
            "   1: 00000000:94E2 00000000:0000 07 00000000:00000000 00:00000000 00000000  1020        0 1692461",
            "   2: 0200000A:94E3 00000000:0000 07 00000000:00000000 00:00000000 00000000 10999        0 1692462",
        )
        val wildcardRes = ProcNetUidLookup.lookupInLines(
            lines = lines,
            srcIp = InetAddress.getByName("10.0.0.2").address,
            srcPort = 0x94E2,
            dstIp = InetAddress.getByName("1.1.1.1").address,
            dstPort = 53,
        )
        assertEquals(-1, wildcardRes.exact)
        assertEquals(1020, wildcardRes.wildcardFallback)

        val localIpRes = ProcNetUidLookup.lookupInLines(
            lines = lines,
            srcIp = InetAddress.getByName("10.0.0.2").address,
            srcPort = 0x94E3,
            dstIp = InetAddress.getByName("1.1.1.1").address,
            dstPort = 53,
        )
        assertEquals(10999, localIpRes.localIpFallback)
    }

    @Test
    fun returnsNegativeOneWhenNoSocketMatches() {
        val lines = listOf(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
            "   0: 0100007F:22A3 00000000:0000 0A 00000000:00000000 00:00000000 00000000 16878        0 1691846",
        )
        val res = ProcNetUidLookup.lookupInLines(
            lines = lines,
            srcIp = InetAddress.getByName("10.0.0.2").address,
            srcPort = 12345,
            dstIp = InetAddress.getByName("1.1.1.1").address,
            dstPort = 443,
        )
        assertEquals(-1, res.exact)
        assertEquals(-1, res.localIpFallback)
        assertEquals(-1, res.wildcardFallback)
    }
}
