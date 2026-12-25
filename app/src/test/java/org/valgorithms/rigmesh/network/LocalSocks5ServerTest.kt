package org.valgorithms.rigmesh.network

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import org.valgorithms.rigmesh.security.DeviceIdentity
import org.valgorithms.rigmesh.security.TrustStore

class LocalSocks5ServerTest {
    @Test
    fun rejectsNonLoopbackBindHost() {
        val client = NetworkTunnelClient(DeviceIdentity.generate(), TrustStore())
        assertThrows(IllegalArgumentException::class.java) {
            LocalSocks5Server(client, bindHost = "0.0.0.0", bindPort = 0)
        }
        assertThrows(IllegalArgumentException::class.java) {
            LocalSocks5Server(client, bindHost = "192.168.1.10", bindPort = 0)
        }
    }

    @Test
    fun validatesVpnTunnelConfigScopedRoutes() {
        val defaultCfg = VpnTunnelConfig(
            interfaceAddressCidr = "10.88.0.2/32",
            dnsServers = listOf("1.1.1.1"),
            mtu = 1280,
        )
        assertEquals(listOf("0.0.0.0/0", "::/0"), defaultCfg.routes)

        val scopedCfg = VpnTunnelConfig(
            interfaceAddressCidr = "10.88.0.2/32",
            dnsServers = listOf("1.1.1.1"),
            mtu = 1280,
            routes = listOf("93.184.216.34/32"),
        )
        assertEquals(listOf("93.184.216.34/32"), scopedCfg.routes)

        assertThrows(IllegalArgumentException::class.java) {
            VpnTunnelConfig(
                interfaceAddressCidr = "10.88.0.2/32",
                dnsServers = listOf("1.1.1.1"),
                routes = listOf("not-a-cidr"),
            )
        }
    }
}
