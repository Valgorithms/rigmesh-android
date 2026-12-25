package org.valgorithms.rigmesh

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.valgorithms.rigmesh.hardware.HardwareSnapshot
import org.valgorithms.rigmesh.network.MuxFrame
import org.valgorithms.rigmesh.network.NetControlCodec
import org.valgorithms.rigmesh.network.NetworkRouteKind
import org.valgorithms.rigmesh.network.NetworkTunnelClient
import org.valgorithms.rigmesh.network.TrafficProfile
import org.valgorithms.rigmesh.peripherals.HidEvent
import org.valgorithms.rigmesh.peripherals.InputEventKind
import org.valgorithms.rigmesh.peripherals.PeripheralRemoteClient
import org.valgorithms.rigmesh.policy.MobileSharePolicy
import org.valgorithms.rigmesh.policy.NetworkWifiProvider
import org.valgorithms.rigmesh.protocol.Frame
import org.valgorithms.rigmesh.protocol.FrameCodec
import org.valgorithms.rigmesh.security.DeviceIdentity
import org.valgorithms.rigmesh.security.SessionHandshake
import org.valgorithms.rigmesh.security.TrustStore
import org.valgorithms.rigmesh.security.TrustedPeer
import org.valgorithms.rigmesh.service.RigmeshHostStreamService
import org.valgorithms.rigmesh.stream.EncodedMediaFrame
import org.valgorithms.rigmesh.stream.FrameReassembler
import org.valgorithms.rigmesh.stream.MediaPacketCodec
import org.valgorithms.rigmesh.stream.MediaTrack
import org.valgorithms.rigmesh.stream.ReceiverFeedbackStats
import org.valgorithms.rigmesh.stream.RollingFeedbackTracker
import org.valgorithms.rigmesh.stream.StreamReceiverClient
import org.valgorithms.rigmesh.stream.VideoViewportZoomState
import org.valgorithms.rigmesh.vgpu.AndroidPoolClient
import org.valgorithms.rigmesh.wan.AndroidUdpLoopbackServer
import org.valgorithms.rigmesh.wan.AndroidUdpTransportClient
import org.valgorithms.rigmesh.wan.LanPairingClient
import org.valgorithms.rigmesh.wan.WanInviteClient
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.SocketTimeoutException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

class WanReliabilityAbrZoomPolicyTest {

    @Test
    fun receiverFeedbackEmitsPacketLossPercentLossRatioAndLiveRollingTelemetry() {
        val raw = ReceiverFeedbackStats(
            sessionId = "strm_1",
            rttMs = 42.5,
            lossRatio = 0.125,
            jitterMs = 3.25,
            decodeQueueDepth = 2,
            requestIdr = true,
        ).toJson()
        assertEquals(0.125, raw.getDouble("loss_ratio"), 0.0001)
        assertEquals(12.5, raw.getDouble("packet_loss_percent"), 0.0001)
        assertEquals(42.5, raw.getDouble("rtt_ms"), 0.0001)
        assertEquals(3.25, raw.getDouble("jitter_ms"), 0.0001)
        assertTrue(raw.getBoolean("request_idr"))

        // Out-of-range values clamp cleanly
        val clamped = ReceiverFeedbackStats("strm_2", -5.0, 2.5, Double.NaN, -1, false).toJson()
        assertEquals(0.0, clamped.getDouble("rtt_ms"), 0.0001)
        assertEquals(1.0, clamped.getDouble("loss_ratio"), 0.0001)
        assertEquals(100.0, clamped.getDouble("packet_loss_percent"), 0.0001)
        assertEquals(0.0, clamped.getDouble("jitter_ms"), 0.0001)
        assertEquals(0, clamped.getInt("decode_queue_depth"))

        // RollingFeedbackTracker tracks live RTT, jitter, loss ratio, and sticky IDR request
        val tracker = RollingFeedbackTracker(initialRttMs = 20.0)
        tracker.recordRttSample(40.0)
        tracker.recordRttSample(30.0)
        assertTrue(tracker.currentRttMs() > 20.0)
        assertTrue(tracker.currentJitterMs() > 0.0)

        val reassembler = FrameReassembler()
        val f1 = MediaPacketCodec.fragment(
            EncodedMediaFrame(MediaTrack.VIDEO, 1L, 0L, true, "h264", byteArrayOf(1, 2, 3)),
            1152,
        )
        val f3 = MediaPacketCodec.fragment(
            EncodedMediaFrame(MediaTrack.VIDEO, 3L, 33_333L, false, "h264", byteArrayOf(4, 5, 6)),
            1152,
        )
        reassembler.ingest(f1[0])
        reassembler.ingest(f3[0]) // frame 2 dropped => 2 completed, 1 dropped
        // Simulate immediate throttled IDR consuming reassembler flag after marking sticky IDR
        tracker.markIdrRequested()
        assertTrue(reassembler.consumeIdrRecoveryFlag())
        assertTrue(tracker.isIdrPending())

        val stats = tracker.buildFeedbackStats("strm_1", reassembler, decodeQueueDepth = 1)
        assertTrue(stats.requestIdr)
        assertFalse(tracker.isIdrPending())
        assertEquals(1.0 / 3.0, stats.lossRatio, 0.001)
        assertEquals(33.333, stats.toJson().getDouble("packet_loss_percent"), 0.1)
        assertTrue(stats.jitterMs > 0.0)

        // Next clean tick clears sticky IDR and reports 0% loss
        val f4 = MediaPacketCodec.fragment(
            EncodedMediaFrame(MediaTrack.VIDEO, 4L, 50_000L, true, "h264", byteArrayOf(7, 8, 9)),
            1152,
        )
        reassembler.ingest(f4[0])
        val clean = tracker.buildFeedbackStats("strm_1", reassembler)
        assertFalse(clean.requestIdr)
        assertEquals(0.0, clean.lossRatio, 0.0001)
        assertEquals(0.0, clean.toJson().getDouble("packet_loss_percent"), 0.0001)
    }

    @Test
    fun wanMtuConstantReassemblerWindowAndUdpRetryBehaveCorrectly() {
        // 1152 + 71 + 48 = 1271 <= 1280 IPv6 minimum MTU
        assertEquals(1152, StreamReceiverClient.WAN_MAX_FRAGMENT_PAYLOAD)
        assertEquals(1152, StreamReceiverClient.maxFragmentPayloadForMode(isLan = false))
        assertEquals(1400, StreamReceiverClient.maxFragmentPayloadForMode(isLan = true))
        assertTrue(StreamReceiverClient.WAN_MAX_FRAGMENT_PAYLOAD + 71 + 48 <= 1280)

        // LAN window (2): frame 3 immediately evicts incomplete frame 1
        val lanReassembler = FrameReassembler.forNetworkMode(isLan = true)
        val f1Frags = MediaPacketCodec.fragment(
            EncodedMediaFrame(MediaTrack.VIDEO, 1L, 0L, true, "h264", ByteArray(2500) { 1 }),
            1152,
        )
        val f3Frag = MediaPacketCodec.fragment(
            EncodedMediaFrame(MediaTrack.VIDEO, 3L, 33_333L, false, "h264", byteArrayOf(9, 9)),
            1152,
        )
        lanReassembler.ingest(f1Frags[0])
        lanReassembler.ingest(f3Frag[0])
        assertEquals(1L, lanReassembler.droppedVideoFrames())

        // WAN window (4): frame 3 does NOT evict incomplete frame 1 (1 + 4 = 5 > 3),
        // so frame 1 can still complete out-of-order!
        val wanReassembler = FrameReassembler.forNetworkMode(isLan = false)
        wanReassembler.ingest(f1Frags[0])
        wanReassembler.ingest(f1Frags[1])
        wanReassembler.ingest(f3Frag[0])
        assertEquals(0L, wanReassembler.droppedVideoFrames())
        val completedF1 = wanReassembler.ingest(f1Frags[2])
        assertTrue(completedF1 != null)
        assertEquals(1L, completedF1!!.frameId)

        // Bounded UDP retry helper retries timeouts and stops on non-timeout errors
        val sleeps = mutableListOf<Long>()
        var attempts = 0
        val result = AndroidUdpTransportClient.runWithRetry(
            maxAttempts = 3,
            initialBackoffMs = 10L,
            sleepFn = { sleeps.add(it) },
        ) { attempt ->
            attempts = attempt
            if (attempt < 3) throw SocketTimeoutException("drop")
            "ok"
        }
        assertEquals("ok", result)
        assertEquals(3, attempts)
        assertEquals(listOf(10L, 20L), sleeps)

        var secAttempts = 0
        try {
            AndroidUdpTransportClient.runWithRetry(maxAttempts = 3, sleepFn = {}) {
                secAttempts++
                throw SecurityException("auth rejected")
            }
            fail("SecurityException must not be retried")
        } catch (_: SecurityException) {
            assertEquals(1, secAttempts)
        }
    }

    @Test
    fun peripheralButtonUpSendsRedundantDatagramAndProbeWorksUnderBackgroundReceiver() {
        val sent = mutableListOf<ByteArray>()
        val sleeps = mutableListOf<Long>()
        val client = PeripheralRemoteClient(
            buttonUpRedundantCopies = 1,
            buttonUpSpacingMs = 12L,
            sleepFn = { sleeps.add(it) },
        )
        val down = HidEvent(seq = 1, timestampUs = 100, kind = InputEventKind.POINTER_BUTTON, code = 0, pressed = true)
        val up = HidEvent(seq = 2, timestampUs = 200, kind = InputEventKind.POINTER_BUTTON, code = 0, pressed = false)

        client.sendDatagramEvent(down) { sent.add(it) }
        assertEquals(1, sent.size)
        assertTrue(sleeps.isEmpty())

        client.sendDatagramEvent(up) { sent.add(it) }
        assertEquals(3, sent.size) // 1 down + 2 redundant up
        assertEquals(listOf(12L), sleeps)
        assertTrue(sent[1].contentEquals(sent[2]))

        // Verify RTT probe works concurrently while background UDP receiver thread is active
        val serverId = DeviceIdentity.generate()
        val phoneId = DeviceIdentity.generate()
        val trust = TrustStore().apply {
            trust(TrustedPeer(serverId.peerId, serverId.publicKey, "srv"))
            trust(TrustedPeer(phoneId.peerId, phoneId.publicKey, "phone"))
        }
        val server = AndroidUdpLoopbackServer(
            identity = serverId,
            trustStore = trust,
            handler = { _, _ -> Frame(JSONObject().put("ok", true)) },
        )
        val port = server.start("127.0.0.1", 0)
        try {
            AndroidUdpTransportClient("127.0.0.1", port, phoneId, trust).use { udp ->
                udp.connect()
                udp.startBackgroundReceiver(keepaliveIntervalSeconds = 10L)
                val rtt = udp.probeRttMs(probeTimeoutMs = 1000, maxAttempts = 2)
                assertTrue(rtt >= 0.0)
                assertTrue(AndroidUdpTransportClient.DEFAULT_KEEPALIVE_INTERVAL_SECONDS < 60L)
            }
        } finally {
            server.close()
        }
    }

    @Test
    fun poolClientUsesExplicitConnectTimeout() {
        val id = DeviceIdentity.generate()
        val trust = TrustStore()
        val client = AndroidPoolClient(id, trust)
        // Ephemeral closed loopback port should fail promptly rather than hanging
        val tempServer = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val closedPort = tempServer.localPort
        tempServer.close()

        val startNs = System.nanoTime()
        try {
            client.request("127.0.0.1", closedPort, "ping", timeoutMs = 400)
            fail("Expected connection failure on closed port")
        } catch (_: Exception) {
            val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L
            assertTrue("Expected prompt timeout/refusal, got ${elapsedMs}ms", elapsedMs < 3_000L)
        }
    }

    @Test
    fun logicalStreamDistinguishesTimeoutFromRemoteEof() {
        val clientId = DeviceIdentity.generate()
        val serverId = DeviceIdentity.generate()
        val trust = TrustStore().apply {
            trust(TrustedPeer(clientId.peerId, clientId.publicKey, "client", setOf("observe", "net_vpn_exit")))
            trust(TrustedPeer(serverId.peerId, serverId.publicKey, "server", setOf("observe", "net_vpn_exit")))
        }
        val codec = FrameCodec()
        val serverSock = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val sendFin = CountDownLatch(1)
        val serverDone = AtomicBoolean(false)

        val serverThread = Thread({
            try {
                serverSock.accept().use { sock ->
                    val input = sock.getInputStream()
                    val output = sock.getOutputStream()
                    val buf = ByteArrayOutputStream()
                    val chunk = ByteArray(4096)
                    val hs = SessionHandshake(serverId, trust, isServer = true)
                    var session: org.valgorithms.rigmesh.security.SecureSession? = null
                    val muxBuf = ByteArrayOutputStream()
                    var streamId = 1L

                    while (!sock.isClosed && session == null) {
                        val n = input.read(chunk)
                        if (n <= 0) return@use
                        buf.write(chunk, 0, n)
                        for (f in codec.drain(buf)) {
                            if (f.header.optString("op") == "handshake_hello") {
                                session = hs.complete(f.header)
                                output.write(codec.encode(Frame(hs.createHello().put("op", "handshake_hello"))))
                                output.flush()
                            }
                        }
                    }
                    val activeSession = session ?: return@use
                    var readySent = false
                    while (!readySent) {
                        val n = input.read(chunk)
                        if (n <= 0) return@use
                        buf.write(chunk, 0, n)
                        for (f in codec.drain(buf)) {
                            val inner = codec.decodeSingle(activeSession.decrypt(f.payload))
                            if (inner.header.optString("op") == NetControlCodec.OP_NET_MUX) {
                                muxBuf.write(inner.payload)
                                for (mf in MuxFrame.drain(muxBuf)) {
                                    if (mf.hasFlag(MuxFrame.FLAG_SYN)) {
                                        streamId = mf.streamId
                                    }
                                    if (mf.hasFlag(MuxFrame.FLAG_DATA)) {
                                        val readyBytes = codec.encode(NetControlCodec.buildNetReady())
                                        val muxOut = MuxFrame.data(streamId, readyBytes).encode()
                                        val enc = activeSession.encrypt(codec.encode(Frame(JSONObject().put("op", NetControlCodec.OP_NET_MUX), muxOut)))
                                        output.write(codec.encode(Frame(JSONObject().put("op", "aead"), enc)))
                                        output.flush()
                                        readySent = true
                                    }
                                }
                            }
                        }
                    }
                    sendFin.await(2, TimeUnit.SECONDS)
                    val finMux = MuxFrame.fin(streamId).encode()
                    val encFin = activeSession.encrypt(codec.encode(Frame(JSONObject().put("op", NetControlCodec.OP_NET_MUX), finMux)))
                    output.write(codec.encode(Frame(JSONObject().put("op", "aead"), encFin)))
                    output.flush()
                    serverDone.set(true)
                }
            } catch (_: Exception) {
            } finally {
                runCatching { serverSock.close() }
            }
        }, "test-eof-server").apply {
            isDaemon = true
            start()
        }

        NetworkTunnelClient(clientId, trust, profile = TrafficProfile.DirectLan).use { client ->
            client.connect("127.0.0.1", serverSock.localPort, useOuterTls = false)
            val stream = client.openStream(NetworkRouteKind.VpnExit)

            // Before FIN, readOrEof returns Timeout (NOT Eof)
            val first = stream.readOrEof(100L)
            assertTrue(first === NetworkTunnelClient.StreamReadResult.Timeout)
            assertFalse(stream.isEof)
            assertFalse(stream.isClosed)

            // After remote FIN, readOrEof returns Eof promptly
            sendFin.countDown()
            val second = stream.readOrEof(1500L)
            assertTrue(second === NetworkTunnelClient.StreamReadResult.Eof)
            assertTrue(stream.isEof)
            assertTrue(stream.isClosed)
            serverThread.join(1000L)
            assertTrue(serverDone.get())
        }
    }

    @Test
    fun videoViewportZoomStateClampsScalePanAndResets() {
        val zoom = VideoViewportZoomState()
        assertFalse(zoom.isZoomed)

        // Cannot zoom below 1.0f
        val minT = zoom.zoomBy(0.5f, 1000f, 500f)
        assertEquals(1.0f, minT.scale, 0.001f)
        assertEquals(0.0f, minT.translateX, 0.001f)
        assertEquals(0.0f, minT.translateY, 0.001f)

        // Pan at 1.0x is clamped to 0
        val noPan = zoom.panBy(200f, -200f, 1000f, 500f)
        assertEquals(0.0f, noPan.translateX, 0.001f)
        assertEquals(0.0f, noPan.translateY, 0.001f)

        // Cannot zoom above 4.0f
        val maxT = zoom.zoomBy(10.0f, 1000f, 500f)
        assertEquals(4.0f, maxT.scale, 0.001f)
        assertTrue(zoom.isZoomed)

        // At 4.0x on 1000x500, max pan X = 1000 * 3 / 2 = 1500, max pan Y = 500 * 3 / 2 = 750
        val clampedPos = zoom.panBy(9999f, -9999f, 1000f, 500f)
        assertEquals(1500f, clampedPos.translateX, 0.01f)
        assertEquals(-750f, clampedPos.translateY, 0.01f)

        // Pointer delta scales inversely with zoom factor
        assertEquals(5f, zoom.scalePointerDelta(20f), 0.001f)

        // Reset restores 1.0x and zero translation
        val resetT = zoom.reset()
        assertEquals(1.0f, resetT.scale, 0.001f)
        assertEquals(0.0f, resetT.translateX, 0.001f)
        assertEquals(0.0f, resetT.translateY, 0.001f)
        assertFalse(zoom.isZoomed)
    }

    @Test
    fun mobileSharePolicyUsesInjectableWifiProviderAndAlignsThermalThresholds() {
        val policy = MobileSharePolicy(listenerEnabled = true, allowOnBattery = true, wifiOnly = true, pauseOnThermalModerate = true)
        assertFalse(policy.evaluateSharing(90, true, 0, NetworkWifiProvider { false }).allowed)
        assertTrue(policy.evaluateSharing(90, true, 0, NetworkWifiProvider { true }).allowed)
        assertFalse(MobileSharePolicy.isUnmeteredWifiState(hasWifiTransport = true, isNotMetered = false))
        assertFalse(MobileSharePolicy.isUnmeteredWifiState(hasWifiTransport = false, isNotMetered = true))
        assertTrue(MobileSharePolicy.isUnmeteredWifiState(hasWifiTransport = true, isNotMetered = true))

        // pauseOnThermalModerate = false allows MODERATE (2) but still blocks SEVERE (3)
        val severeOnly = MobileSharePolicy(listenerEnabled = true, allowOnBattery = true, wifiOnly = true, pauseOnThermalModerate = false)
        assertTrue(severeOnly.evaluateSharing(90, true, MobileSharePolicy.THERMAL_STATUS_MODERATE, true).allowed)
        assertFalse(severeOnly.evaluateSharing(90, true, MobileSharePolicy.THERMAL_STATUS_SEVERE, true).allowed)

        // RigmeshHostStreamService enforces policy on cellular/metered and thermal
        val wifiOk = HardwareSnapshot(8, "arm64-v8a", 35, true, 1, "3.2", true, 8_000_000_000L, 80, true, 0, "simulated", onWifi = true)
        val cellular = wifiOk.copy(onWifi = false)
        val hot = wifiOk.copy(thermalStatus = MobileSharePolicy.THERMAL_STATUS_MODERATE)
        assertTrue(RigmeshHostStreamService.evaluateHostSharePolicy(wifiOk).allowed)
        assertFalse(RigmeshHostStreamService.evaluateHostSharePolicy(cellular).allowed)
        assertFalse(RigmeshHostStreamService.evaluateHostSharePolicy(hot).allowed)
    }

    @Test
    fun ownerLanPairingRequestsLifecycleWhileWanInviteStripsLifecycle() {
        assertTrue("lifecycle" in LanPairingClient.DEFAULT_ANDROID_SCOPES)
        val stripped = WanInviteClient.stripForbiddenGuestScopes(LanPairingClient.DEFAULT_ANDROID_SCOPES)
        assertFalse("lifecycle" in stripped)
        assertTrue("stream_view" in stripped)
    }
}
