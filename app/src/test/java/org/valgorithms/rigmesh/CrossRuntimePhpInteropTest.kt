package org.valgorithms.rigmesh

import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.valgorithms.rigmesh.network.LanForwardTarget
import org.valgorithms.rigmesh.network.LocalTcpForwardServer
import org.valgorithms.rigmesh.network.NetworkRouteKind
import org.valgorithms.rigmesh.network.NetworkTunnelClient
import org.valgorithms.rigmesh.network.TrafficProfile
import org.valgorithms.rigmesh.network.VpnPacketCodec
import org.valgorithms.rigmesh.network.VpnPacketInspector
import org.valgorithms.rigmesh.security.DeviceIdentity
import org.valgorithms.rigmesh.security.TrustStore
import org.valgorithms.rigmesh.security.TrustedPeer
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.Base64

/**
 * Live cross-runtime Kotlin client <-> PHP 8.6 NetworkServer integration test.
 * Runs automatically in CI (`cross-runtime-interop`) and locally whenever
 * `RIGMESH_PHP_INTEROP_JSON` points to the JSON line emitted by `scripts/run-cross-runtime-interop.php`.
 */
class CrossRuntimePhpInteropTest {
    private fun buildIpv4Tcp(srcIp: String, dstIp: String, srcPort: Int, dstPort: Int, payload: ByteArray): ByteArray {
        val totalLen = 40 + payload.size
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

    @Test
    fun testLiveKotlinClientAgainstPhpNetworkServerOverTlsWithRekeyAndVpn() {
        val rawJson = System.getenv("RIGMESH_PHP_INTEROP_JSON")
        assumeTrue("RIGMESH_PHP_INTEROP_JSON not set; skipping live cross-runtime interop test.", !rawJson.isNullOrBlank())

        val cfg = JSONObject(rawJson!!)
        val dec = Base64.getDecoder()
        val serverPub = dec.decode(cfg.getString("server_pub_b64"))
        val clientSeed = dec.decode(cfg.getString("client_seed_b64"))
        val clientPub = dec.decode(cfg.getString("client_pub_b64"))
        val tlsPort = cfg.getInt("tls_port")
        val echoPort = cfg.getInt("echo_port")
        val lanRouteId = cfg.optString("lan_route_id", "lan-echo")

        val clientIdentity = DeviceIdentity(clientPub, clientSeed)
        val serverPeerId = DeviceIdentity.peerIdFromPublicKey(serverPub)
        val trustStore = TrustStore().apply {
            trust(TrustedPeer(serverPeerId, serverPub, "php-server", setOf("net_observe")))
        }

        NetworkTunnelClient(clientIdentity, trustStore, TrafficProfile.PublicWifi).use { client ->
            client.connect(
                host = "127.0.0.1",
                port = tlsPort,
                useOuterTls = true,
                paddingBucketBytes = 256,
            )
            assertTrue(client.isConnected())
            assertEquals(256, client.activePaddingBucketBytes())

            // 1. Multi-chunk (> 64 KB) loopback echo over TLS 1.3 + RIGMESH-HS-V2 padded AEAD + RMX1.
            val echoStream = client.openStream(NetworkRouteKind.Loopback, routeId = "echo")
            val payload = "KOTLIN-PHP-INTEROP-".repeat(4_000).toByteArray() // 76 KB
            echoStream.write(payload)

            val received = ByteArrayOutputStream()
            while (received.size() < payload.size) {
                val chunk = echoStream.read(5_000L) ?: break
                received.write(chunk)
            }
            assertArrayEquals(payload, received.toByteArray())

            // 2. Live directional forward-secret rekeying over the same session.
            client.triggerRekey()
            Thread.sleep(150L)
            assertTrue("Expected rekey epoch >= 1, got ${client.currentRekeyEpoch()}", client.currentRekeyEpoch() >= 1)

            val postRekey = "after-rekey-ok".toByteArray()
            echoStream.write(postRekey)
            val postBuf = ByteArrayOutputStream()
            while (postBuf.size() < postRekey.size) {
                val chunk = echoStream.read(5_000L) ?: break
                postBuf.write(chunk)
            }
            assertArrayEquals(postRekey, postBuf.toByteArray())
            echoStream.close()

            // 3. Live Phase 2 L3 VPN exit stream: public packet echoes back, SSRF metadata packet dropped.
            val vpnStream = client.openStream(NetworkRouteKind.VpnExit)
            val ssrfPkt = buildIpv4Tcp("10.8.0.2", "169.254.169.254", 51000, 80, "drop-me".toByteArray())
            val pubPkt = buildIpv4Tcp("10.8.0.2", "93.184.216.34", 51001, 443, "kotlin-vpn-ok".toByteArray())
            vpnStream.write(VpnPacketCodec.encode(ssrfPkt) + VpnPacketCodec.encode(pubPkt))

            var carry = ByteArray(0)
            val echoedPackets = mutableListOf<ByteArray>()
            val deadline = System.currentTimeMillis() + 5_000L
            while (echoedPackets.isEmpty() && System.currentTimeMillis() < deadline) {
                val chunk = vpnStream.read(500L) ?: continue
                val (pkts, rem) = VpnPacketCodec.drain(carry + chunk)
                carry = rem
                echoedPackets.addAll(pkts)
            }
            assertEquals(1, echoedPackets.size)
            assertArrayEquals(pubPkt, echoedPackets[0])
            vpnStream.close()

            // 4a. Live LanForward stream by opaque route_id.
            val lanRouteStream = client.openStream(NetworkRouteKind.LanForward, routeId = lanRouteId)
            val lanPayload = "KOTLIN-PHP-LAN-FORWARD-ROUTE-".repeat(256).toByteArray()
            lanRouteStream.write(lanPayload)
            val lanRouteBuf = ByteArrayOutputStream(lanPayload.size)
            while (lanRouteBuf.size() < lanPayload.size) {
                val chunk = lanRouteStream.read(5_000L) ?: break
                lanRouteBuf.write(chunk)
            }
            assertArrayEquals(lanPayload, lanRouteBuf.toByteArray())
            lanRouteStream.close()

            // 4b. Live LanForward by explicit host:port through loopback-only LocalTcpForwardServer.
            val hostPortTarget = LanForwardTarget.HostPort("127.0.0.1", echoPort)
            LocalTcpForwardServer(client, hostPortTarget, bindHost = "127.0.0.1", bindPort = 0).use { fwd ->
                val localPort = fwd.start()
                val tcpPayload = "KOTLIN-PHP-LAN-FORWARD-TCP-".repeat(256).toByteArray()
                Socket().use { sock ->
                    sock.soTimeout = 5_000
                    sock.connect(InetSocketAddress("127.0.0.1", localPort), 2_000)
                    sock.getOutputStream().write(tcpPayload)
                    sock.getOutputStream().flush()
                    val tcpBuf = ByteArrayOutputStream(tcpPayload.size)
                    val tmp = ByteArray(4096)
                    while (tcpBuf.size() < tcpPayload.size) {
                        val n = sock.getInputStream().read(tmp)
                        if (n < 0) break
                        tcpBuf.write(tmp, 0, n)
                    }
                    assertArrayEquals(tcpPayload, tcpBuf.toByteArray())
                }
                val settleDeadline = System.currentTimeMillis() + 2_000L
                while (fwd.activeConnections.get() > 0 && System.currentTimeMillis() < settleDeadline) {
                    Thread.sleep(15L)
                }
                assertEquals(0, fwd.activeConnections.get())
                assertEquals(tcpPayload.size.toLong(), fwd.totalBytesTx.get())
                assertEquals(tcpPayload.size.toLong(), fwd.totalBytesRx.get())
            }

            // 4c. Negative control: disallowed LanForward target must be rejected with policy_denied.
            val denied = assertThrows(SecurityException::class.java) {
                client.openStream(NetworkRouteKind.LanForward, host = "10.0.0.5", port = 9100)
            }
            assertTrue(
                "Expected policy_denied rejection, got '${denied.message}'",
                denied.message?.lowercase()?.contains("policy_denied") == true,
            )
        }
    }
}
