package org.valgorithms.rigmesh.network

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.valgorithms.rigmesh.security.DeviceIdentity
import org.valgorithms.rigmesh.security.TrustStore
import java.io.ByteArrayOutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.util.concurrent.CountDownLatch
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class LocalTcpForwardServerTest {

    private class FakeEchoChannel(
        private val responseDelayMs: Long = 0L,
    ) : ForwardStreamChannel {
        private val closed = AtomicBoolean(false)
        private val inbox = LinkedBlockingQueue<ByteArray>()
        private val eofSentinel = ByteArray(0)

        override fun write(data: ByteArray) {
            check(!closed.get()) { "Channel closed." }
            val copy = data.copyOf()
            if (responseDelayMs > 0L) {
                Thread({
                    Thread.sleep(responseDelayMs)
                    if (!closed.get()) {
                        inbox.offer(copy)
                    }
                }, "fake-echo-delay").apply {
                    isDaemon = true
                    start()
                }
            } else {
                inbox.offer(copy)
            }
        }

        override fun readOrEof(timeoutMs: Long): NetworkTunnelClient.StreamReadResult {
            if (closed.get() && inbox.isEmpty()) {
                return NetworkTunnelClient.StreamReadResult.Eof
            }
            val item = inbox.poll(timeoutMs, TimeUnit.MILLISECONDS)
                ?: return if (closed.get()) {
                    NetworkTunnelClient.StreamReadResult.Eof
                } else {
                    NetworkTunnelClient.StreamReadResult.Timeout
                }
            if (item === eofSentinel) {
                return NetworkTunnelClient.StreamReadResult.Eof
            }
            return NetworkTunnelClient.StreamReadResult.Data(item)
        }

        override fun close() {
            if (closed.compareAndSet(false, true)) {
                inbox.offer(eofSentinel)
            }
        }
    }

    @Test
    fun parsesValidHostPortIpv6AndOpaqueRouteIds() {
        val v4 = LanForwardTarget.parse("192.168.1.50:9100") as LanForwardTarget.HostPort
        assertEquals("192.168.1.50", v4.host)
        assertEquals(9100, v4.port)
        assertNull(v4.routeId)
        assertEquals("192.168.1.50:9100", v4.displayLabel())
        assertEquals("[REDACTED_IP]:9100", v4.sanitizedDisplayLabel())

        val hostname = LanForwardTarget.parse("  printer.local:631  ") as LanForwardTarget.HostPort
        assertEquals("printer.local", hostname.host)
        assertEquals(631, hostname.port)
        assertEquals("printer.local:631", hostname.displayLabel())

        val v6 = LanForwardTarget.parse("[fd00::1]:8080") as LanForwardTarget.HostPort
        assertEquals("fd00::1", v6.host)
        assertEquals(8080, v6.port)
        assertEquals("[fd00::1]:8080", v6.displayLabel())
        assertEquals("[REDACTED_IP]:8080", v6.sanitizedDisplayLabel())

        val route = LanForwardTarget.parse("office-printer_1.a") as LanForwardTarget.RouteId
        assertEquals("", route.host)
        assertEquals(0, route.port)
        assertEquals("office-printer_1.a", route.routeId)
        assertEquals("route:office-printer_1.a", route.displayLabel())
        assertEquals("route:office-printer_1.a", route.sanitizedDisplayLabel())
    }

    @Test
    fun producesWireCompatibleNetOpenFrames() {
        val hpReq = LanForwardTarget.parse("192.168.1.50:9100").toNetOpenRequest()
        val hpParsed = NetControlCodec.parseNetOpen(NetControlCodec.buildNetOpen(hpReq))
        assertEquals(NetworkRouteKind.LanForward, hpParsed.routeKind)
        assertEquals("192.168.1.50", hpParsed.host)
        assertEquals(9100, hpParsed.port)
        assertNull(hpParsed.routeId)

        val routeReq = LanForwardTarget.parse("lan-echo").toNetOpenRequest()
        val routeParsed = NetControlCodec.parseNetOpen(NetControlCodec.buildNetOpen(routeReq))
        assertEquals(NetworkRouteKind.LanForward, routeParsed.routeKind)
        assertEquals("", routeParsed.host)
        assertEquals(0, routeParsed.port)
        assertEquals("lan-echo", routeParsed.routeId)
    }

    @Test
    fun rejectsMalformedLanForwardTargets() {
        val invalidInputs = listOf(
            "",
            "   ",
            "http://192.168.1.50:80",
            "192.168.1.50",
            "fd00::1",
            "[fd00::1]",
            "[fd00::1:8080",
            "[192.168.1.50]:8080",
            ":9100",
            "192.168.1.50:0",
            "192.168.1.50:65536",
            "192.168.1.50:abc",
            "192.168.1.0/24:80",
            "bad host:80",
            "bad/route",
            "-leading-dash",
        )
        for (raw in invalidInputs) {
            assertThrows("Expected rejection for '$raw'", IllegalArgumentException::class.java) {
                LanForwardTarget.parse(raw)
            }
        }
    }

    @Test
    fun rejectsNonLoopbackBindHostAndInvalidPort() {
        val client = NetworkTunnelClient(DeviceIdentity.generate(), TrustStore())
        val target = LanForwardTarget.RouteId("lan-echo")

        assertThrows(IllegalArgumentException::class.java) {
            LocalTcpForwardServer(client, target, bindHost = "0.0.0.0", bindPort = 0)
        }
        assertThrows(IllegalArgumentException::class.java) {
            LocalTcpForwardServer(client, target, bindHost = "192.168.1.10", bindPort = 0)
        }
        assertThrows(IllegalArgumentException::class.java) {
            LocalTcpForwardServer(client, target, bindHost = "127.0.0.1", bindPort = 70_000)
        }
    }

    @Test
    fun relaysBidirectionalTrafficAcrossIdleTimeoutAndTracksCounters() {
        // Response delay (120ms) intentionally exceeds pollTimeoutMs (30ms) so Timeout does not drop the connection.
        val server = LocalTcpForwardServer(
            streamOpener = { FakeEchoChannel(responseDelayMs = 120L) },
            bindHost = "127.0.0.1",
            bindPort = 0,
            pollTimeoutMs = 30L,
        )
        server.use { fwd ->
            val port = fwd.start()
            assertTrue(port in 1..65_535)
            assertTrue(fwd.isRunning())

            val payload = "RIGMESH-LAN-FORWARD-PAYLOAD-".repeat(256).toByteArray(StandardCharsets.UTF_8)
            Socket().use { sock ->
                sock.soTimeout = 5_000
                sock.connect(InetSocketAddress("127.0.0.1", port), 2_000)
                sock.getOutputStream().write(payload)
                sock.getOutputStream().flush()

                val received = ByteArrayOutputStream(payload.size)
                val buf = ByteArray(4096)
                val inp = sock.getInputStream()
                while (received.size() < payload.size) {
                    val n = inp.read(buf)
                    if (n < 0) break
                    received.write(buf, 0, n)
                }
                assertArrayEquals(payload, received.toByteArray())
            }

            val deadline = System.currentTimeMillis() + 2_000L
            while (fwd.activeConnections.get() > 0 && System.currentTimeMillis() < deadline) {
                Thread.sleep(15L)
            }
            assertEquals(0, fwd.activeConnections.get())
            assertEquals(payload.size.toLong(), fwd.totalBytesTx.get())
            assertEquals(payload.size.toLong(), fwd.totalBytesRx.get())
            assertEquals(0, fwd.failedOpens.get())
            assertNull(fwd.lastError)
        }
        assertFalse(server.isRunning())
    }

    @Test
    fun recordsSanitizedErrorOnPolicyDeniedAndKeepsListening() {
        val attempts = AtomicInteger(0)
        val firstFailed = CountDownLatch(1)
        val server = LocalTcpForwardServer(
            streamOpener = {
                if (attempts.incrementAndGet() == 1) {
                    firstFailed.countDown()
                    throw SecurityException("policy_denied: 192.168.1.50 not allowlisted")
                }
                FakeEchoChannel()
            },
            bindHost = "127.0.0.1",
            bindPort = 0,
            pollTimeoutMs = 50L,
        )
        server.use { fwd ->
            val port = fwd.start()

            // First connection is rejected by opener -> local socket closes immediately, error is sanitized.
            Socket().use { sock ->
                sock.soTimeout = 3_000
                sock.connect(InetSocketAddress("127.0.0.1", port), 2_000)
                val n = sock.getInputStream().read()
                assertEquals(-1, n)
            }
            assertTrue(firstFailed.await(2, TimeUnit.SECONDS))
            val waitErr = System.currentTimeMillis() + 2_000L
            while (fwd.failedOpens.get() < 1 && System.currentTimeMillis() < waitErr) {
                Thread.sleep(10L)
            }
            assertEquals(1, fwd.failedOpens.get())
            val sanitizedErr = fwd.lastError.orEmpty()
            assertTrue("Expected policy_denied in '$sanitizedErr'", sanitizedErr.contains("policy_denied"))
            assertFalse("Expected IP redacted in '$sanitizedErr'", sanitizedErr.contains("192.168.1.50"))
            assertTrue("Expected [REDACTED_IP] in '$sanitizedErr'", sanitizedErr.contains("[REDACTED_IP]"))

            // Second connection succeeds cleanly.
            val msg = "after-denial-ok".toByteArray(StandardCharsets.UTF_8)
            Socket().use { sock ->
                sock.soTimeout = 3_000
                sock.connect(InetSocketAddress("127.0.0.1", port), 2_000)
                sock.getOutputStream().write(msg)
                sock.getOutputStream().flush()
                val out = ByteArray(msg.size)
                var pos = 0
                while (pos < msg.size) {
                    val n = sock.getInputStream().read(out, pos, msg.size - pos)
                    if (n < 0) break
                    pos += n
                }
                assertArrayEquals(msg, out)
            }
        }
    }
}
