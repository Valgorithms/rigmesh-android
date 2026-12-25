package org.valgorithms.rigmesh

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.valgorithms.rigmesh.network.InMemoryAndroidVpnBridge
import org.valgorithms.rigmesh.network.LanTargetRule
import org.valgorithms.rigmesh.network.VpnPacketCodec
import org.valgorithms.rigmesh.network.VpnPacketInspector
import org.valgorithms.rigmesh.network.VpnTunnelConfig
import org.valgorithms.rigmesh.policy.MobileSharePolicy
import java.net.InetAddress

class Phase2VpnAndLiveClientTest {
    private fun buildIpv4Tcp(srcIp: String, dstIp: String, srcPort: Int, dstPort: Int, payload: ByteArray = ByteArray(0)): ByteArray {
        val totalLen = 20 + 20 + payload.size
        val out = ByteArray(totalLen)
        out[0] = 0x45
        out[2] = ((totalLen ushr 8) and 0xFF).toByte()
        out[3] = (totalLen and 0xFF).toByte()
        out[8] = 64
        out[9] = VpnPacketInspector.PROTO_TCP.toByte()
        System.arraycopy(InetAddress.getByName(srcIp).address, 0, out, 12, 4)
        System.arraycopy(InetAddress.getByName(dstIp).address, 0, out, 16, 4)
        out[20] = ((srcPort ushr 8) and 0xFF).toByte()
        out[21] = (srcPort and 0xFF).toByte()
        out[22] = ((dstPort ushr 8) and 0xFF).toByte()
        out[23] = (dstPort and 0xFF).toByte()
        out[32] = 0x50
        System.arraycopy(payload, 0, out, 40, payload.size)
        return out
    }

    private fun buildIpv6Udp(srcIp: String, dstIp: String, srcPort: Int, dstPort: Int, payload: ByteArray = ByteArray(0)): ByteArray {
        val udpLen = 8 + payload.size
        val out = ByteArray(40 + udpLen)
        out[0] = 0x60
        out[4] = ((udpLen ushr 8) and 0xFF).toByte()
        out[5] = (udpLen and 0xFF).toByte()
        out[6] = VpnPacketInspector.PROTO_UDP.toByte()
        out[7] = 64
        System.arraycopy(InetAddress.getByName(srcIp).address, 0, out, 8, 16)
        System.arraycopy(InetAddress.getByName(dstIp).address, 0, out, 24, 16)
        out[40] = ((srcPort ushr 8) and 0xFF).toByte()
        out[41] = (srcPort and 0xFF).toByte()
        out[42] = ((dstPort ushr 8) and 0xFF).toByte()
        out[43] = (dstPort and 0xFF).toByte()
        out[44] = ((udpLen ushr 8) and 0xFF).toByte()
        out[45] = (udpLen and 0xFF).toByte()
        System.arraycopy(payload, 0, out, 48, payload.size)
        return out
    }

    @Test
    fun testVpnPacketCodecRoundTripAndPartialDrain() {
        val p1 = buildIpv4Tcp("10.8.0.2", "93.184.216.34", 50000, 443, "hello".toByteArray())
        val p2 = buildIpv6Udp("fd00::2", "2606:4700:4700::1111", 51000, 443, "world".toByteArray())
        val combined = VpnPacketCodec.encode(p1) + VpnPacketCodec.encode(p2)

        val (first, rem1) = VpnPacketCodec.drain(combined.copyOfRange(0, 12))
        assertTrue(first.isEmpty())
        val (rest, rem2) = VpnPacketCodec.drain(rem1 + combined.copyOfRange(12, combined.size))
        assertEquals(2, rest.size)
        assertArrayEquals(p1, rest[0])
        assertArrayEquals(p2, rest[1])
        assertEquals(0, rem2.size)
    }

    @Test
    fun testVpnPacketInspectorSsrfAndAllowlist() {
        val policy = MobileSharePolicy(
            listenerEnabled = true,
            allowVpnExit = true,
            allowedLanTargets = listOf("192.168.1.50:631"),
            allowedProxyPorts = listOf(80, 443),
        )
        val lanRules = LanTargetRule.parseAll(policy.allowedLanTargets)

        val pubV4 = buildIpv4Tcp("10.8.0.2", "93.184.216.34", 50001, 443)
        assertTrue(VpnPacketInspector.isDestinationAllowed(pubV4, policy, lanRules).allowed)

        val pubV6 = buildIpv6Udp("fd00::2", "2606:4700:4700::1111", 50002, 443)
        assertTrue(VpnPacketInspector.isDestinationAllowed(pubV6, policy, lanRules).allowed)

        val ssrfMeta = buildIpv4Tcp("10.8.0.2", "169.254.169.254", 50003, 80)
        val ssrfDecision = VpnPacketInspector.isDestinationAllowed(ssrfMeta, policy, lanRules)
        assertFalse(ssrfDecision.allowed)
        assertEquals("ssrf_blocked", ssrfDecision.code)

        val ssrf6to4 = buildIpv6Udp("fd00::2", "2002:7f00:0001::1", 50004, 443)
        assertEquals("ssrf_blocked", VpnPacketInspector.isDestinationAllowed(ssrf6to4, policy, lanRules).code)

        val printer = buildIpv4Tcp("10.8.0.2", "192.168.1.50", 50005, 631)
        assertTrue(VpnPacketInspector.isDestinationAllowed(printer, policy, lanRules).allowed)

        val badPort = buildIpv4Tcp("10.8.0.2", "93.184.216.34", 50006, 22)
        assertFalse(VpnPacketInspector.isDestinationAllowed(badPort, policy, lanRules).allowed)

        val malformed = VpnPacketInspector.isDestinationAllowed(byteArrayOf(0x45, 0x00), policy, lanRules)
        assertEquals("malformed_packet", malformed.code)
    }

    @Test
    fun testInMemoryAndroidVpnBridgeLifecycle() {
        val bridge = InMemoryAndroidVpnBridge()
        assertTrue(bridge.isSupported())
        assertFalse(bridge.state().running)

        val cfg = VpnTunnelConfig(
            interfaceAddressCidr = "10.8.0.2/24",
            dnsServers = listOf("1.1.1.1", "2606:4700:4700::1111"),
            mtu = 1420,
        )
        assertTrue(bridge.startTunnel(cfg, "peer_exit_01"))
        bridge.recordTraffic(128L, 256L)
        assertTrue(bridge.state().running)
        assertEquals("peer_exit_01", bridge.state().activeExitPeerId)
        assertEquals(128L, bridge.state().bytesTx)
        assertEquals(256L, bridge.state().bytesRx)
        assertNotNull(bridge.lastConfig)

        bridge.stopTunnel()
        assertFalse(bridge.state().running)
        assertNull(bridge.state().activeExitPeerId)
    }
}
