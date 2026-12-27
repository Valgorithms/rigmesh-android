package org.valgorithms.rigmesh

import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.valgorithms.rigmesh.network.BluetoothRfcommTransport
import org.valgorithms.rigmesh.network.CipherSuite
import org.valgorithms.rigmesh.network.ExitCandidate
import org.valgorithms.rigmesh.network.ExitNodePool
import org.valgorithms.rigmesh.network.MuxFrame
import org.valgorithms.rigmesh.network.NetControlCodec
import org.valgorithms.rigmesh.network.NetReadyResponse
import org.valgorithms.rigmesh.network.NetworkConditionDetector
import org.valgorithms.rigmesh.network.NetworkExitDescriptor
import org.valgorithms.rigmesh.network.NetworkPathKind
import org.valgorithms.rigmesh.network.NetworkRouteKind
import org.valgorithms.rigmesh.network.NetworkTunnelClient
import org.valgorithms.rigmesh.network.NetworkTunnelDescriptor
import org.valgorithms.rigmesh.network.ObservedNetworkConditions
import org.valgorithms.rigmesh.network.PairedBluetoothPeer
import org.valgorithms.rigmesh.network.TrafficProfile
import org.valgorithms.rigmesh.network.TrafficProfileConfig
import org.valgorithms.rigmesh.protocol.Frame
import org.valgorithms.rigmesh.protocol.FrameCodec
import org.valgorithms.rigmesh.protocol.PrivacySanitizer
import org.valgorithms.rigmesh.security.DeviceIdentity
import org.valgorithms.rigmesh.security.SecureSession
import org.valgorithms.rigmesh.security.SessionHandshake
import org.valgorithms.rigmesh.security.TrustStore
import org.valgorithms.rigmesh.security.TrustedPeer
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.PipedInputStream
import java.io.PipedOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

class BluetoothTransportTest {

    @Test
    fun bluetoothEnumsWireNamesDtoRoundTripsAndExitPoolOrdering() {
        assertEquals("bluetooth", TrafficProfile.Bluetooth.wireName)
        assertEquals(TrafficProfile.Bluetooth, TrafficProfile.fromWireName("bluetooth"))
        assertEquals(TrafficProfile.Bluetooth, TrafficProfile.fromWireName(" BLUETOOTH "))

        assertEquals("bluetooth_pan", NetworkPathKind.BluetoothPan.wireName)
        assertEquals(NetworkPathKind.BluetoothPan, NetworkPathKind.fromWireName("bluetooth_pan"))
        assertEquals("bluetooth_rfcomm", NetworkPathKind.BluetoothRfcomm.wireName)
        assertEquals(NetworkPathKind.BluetoothRfcomm, NetworkPathKind.fromWireName("bluetooth_rfcomm"))

        val exitDesc = NetworkExitDescriptor(
            peerId = "peer_bt_exit",
            loopbackTunnelEnabled = true,
            supportedCiphers = listOf(CipherSuite.XChaCha20Poly1305, CipherSuite.Aes256Gcm),
            supportedPaths = listOf(NetworkPathKind.BluetoothPan, NetworkPathKind.BluetoothRfcomm),
            defaultProfile = TrafficProfile.Bluetooth,
        )
        val exitJson = exitDesc.toJson()
        assertEquals("bluetooth", exitJson.getString("default_profile"))
        assertEquals("bluetooth_pan", exitJson.getJSONArray("supported_paths").getString(0))
        assertEquals("bluetooth_rfcomm", exitJson.getJSONArray("supported_paths").getString(1))
        assertEquals(exitDesc, NetworkExitDescriptor.fromJson(exitJson))

        val tunnelDesc = NetworkTunnelDescriptor(
            tunnelId = "tun_bt_1",
            kind = NetworkRouteKind.Loopback,
            localPort = 10_808,
            remotePeerId = "peer_bt_exit",
            cipherSuite = CipherSuite.XChaCha20Poly1305,
            trafficProfile = TrafficProfile.Bluetooth,
            activePathKind = NetworkPathKind.BluetoothRfcomm,
        )
        val tunnelJson = tunnelDesc.toJson()
        assertEquals("bluetooth", tunnelJson.getString("traffic_profile"))
        assertEquals("bluetooth_rfcomm", tunnelJson.getString("active_path_kind"))
        assertEquals(tunnelDesc, NetworkTunnelDescriptor.fromJson(tunnelJson))

        // ExitNodePool prefers BluetoothPan over BluetoothRfcomm at equal priority and fails over cleanly.
        val pool = ExitNodePool(failureThreshold = 2, circuitCooldownMs = 30_000L, switchCooldownMs = 5_000L)
        val pan = ExitCandidate("peer_bt_exit", NetworkPathKind.BluetoothPan, "bt-pan", priority = 0)
        val rfcomm = ExitCandidate("peer_bt_exit", NetworkPathKind.BluetoothRfcomm, "bt-rfcomm", priority = 0)
        pool.register(rfcomm)
        pool.register(pan)
        assertEquals(pan.key, pool.selectActive(nowMs = 1_000L)?.key)
        pool.recordFailure(pan.peerId, pan.pathKind, "bt_pan_down", nowMs = 2_000L)
        val failover = pool.recordFailure(pan.peerId, pan.pathKind, "bt_pan_down", nowMs = 3_000L)
        assertEquals(rfcomm.key, failover?.key)
    }

    @Test
    fun bluetoothTrafficProfileConfigMatchesExpectedParameters() {
        val cfg = TrafficProfileConfig.forProfile(TrafficProfile.Bluetooth)
        assertEquals(TrafficProfile.Bluetooth, cfg.profile)
        assertEquals(0, cfg.paddingBucketBytes)
        assertEquals(1_024, cfg.maxChunkBytes)
        assertEquals(45, cfg.keepaliveSeconds)
        assertFalse(cfg.requireOuterTls)
        assertEquals(
            listOf(
                NetworkPathKind.BluetoothPan,
                NetworkPathKind.BluetoothRfcomm,
                NetworkPathKind.DirectLanTcp,
                NetworkPathKind.TlsTcp,
                NetworkPathKind.BlindRelayTls,
            ),
            cfg.preferredPaths,
        )
        assertEquals(
            listOf(CipherSuite.XChaCha20Poly1305, CipherSuite.Aes256Gcm),
            cfg.preferredCiphers,
        )
    }

    @Test
    fun networkConditionDetectorSelectsBluetoothAndPreservesExistingPrecedence() {
        val btOnly = NetworkConditionDetector.resolveConfig(
            TrafficProfile.Auto,
            ObservedNetworkConditions(isBluetooth = true),
        )
        assertEquals(TrafficProfile.Bluetooth, btOnly.profile)
        assertEquals(1_024, btOnly.maxChunkBytes)
        assertEquals(0, btOnly.paddingBucketBytes)
        assertFalse(btOnly.requireOuterTls)

        // Metered Bluetooth PAN still resolves to Bluetooth when no Wi-Fi/LAN/cellular is active.
        assertEquals(
            TrafficProfile.Bluetooth,
            NetworkConditionDetector.detectProfile(ObservedNetworkConditions(isBluetooth = true, isMetered = true)),
        )

        // Strict firewall, public Wi-Fi, LAN, and cellular precedence remain intact.
        assertEquals(
            TrafficProfile.StrictFirewall,
            NetworkConditionDetector.detectProfile(ObservedNetworkConditions(isBluetooth = true, udpBlocked = true)),
        )
        assertEquals(
            TrafficProfile.StrictFirewall,
            NetworkConditionDetector.detectProfile(ObservedNetworkConditions(isBluetooth = true, directTcpBlocked = true)),
        )
        assertEquals(
            TrafficProfile.PublicWifi,
            NetworkConditionDetector.detectProfile(ObservedNetworkConditions(isBluetooth = true, isPublicOrCaptiveWifi = true)),
        )
        assertEquals(
            TrafficProfile.DirectLan,
            NetworkConditionDetector.detectProfile(ObservedNetworkConditions(isBluetooth = true, isWifi = true, isLanReachable = true)),
        )
        assertEquals(
            TrafficProfile.CellularMetered,
            NetworkConditionDetector.detectProfile(ObservedNetworkConditions(isBluetooth = true, isCellular = true)),
        )
    }

    @Test
    fun privacySanitizerRedactsBluetoothAddressKeysAndRawMacs() {
        assertTrue(PrivacySanitizer.isSensitiveKey("bdaddr"))
        assertTrue(PrivacySanitizer.isSensitiveKey("bt_addr"))
        assertTrue(PrivacySanitizer.isSensitiveKey("bluetooth_addr"))
        assertTrue(PrivacySanitizer.isSensitiveKey("bluetooth_address"))
        assertTrue(PrivacySanitizer.isSensitiveKey("peer_bt_addr"))

        val raw = JSONObject()
            .put("bdaddr", "aa:bb:cc:dd:ee:ff")
            .put("bt_addr", "11-22-33-44-55-66")
            .put("bluetooth_address", "de:ad:be:ef:00:01")
            .put("status", "connected to aa:bb:cc:dd:ee:ff")
        val sanitized = PrivacySanitizer.sanitizeJson(raw)
        assertEquals(PrivacySanitizer.REDACTED, sanitized.getString("bdaddr"))
        assertEquals(PrivacySanitizer.REDACTED, sanitized.getString("bt_addr"))
        assertEquals(PrivacySanitizer.REDACTED, sanitized.getString("bluetooth_address"))
        assertEquals("connected to [REDACTED_MAC]", sanitized.getString("status"))
        assertFalse(sanitized.toString().contains("aa:bb:cc:dd:ee:ff", ignoreCase = true))
        assertFalse(sanitized.toString().contains("11-22-33-44-55-66", ignoreCase = true))
        assertFalse(sanitized.toString().contains("de:ad:be:ef:00:01", ignoreCase = true))
    }

    @Test
    fun bluetoothRfcommHelpersNormalizeRedactAndProtectPairedPeerMac() {
        assertEquals("7a4b9c10-5e2d-4c8a-9b3f-1d6e8f0a2c41", BluetoothRfcommTransport.RIGMESH_SPP_UUID.toString())
        assertTrue(BluetoothRfcommTransport.isValidUuid("7a4b9c10-5e2d-4c8a-9b3f-1d6e8f0a2c41"))
        assertTrue(BluetoothRfcommTransport.isValidUuid("7A4B9C10-5E2D-4C8A-9B3F-1D6E8F0A2C41"))
        assertFalse(BluetoothRfcommTransport.isValidUuid("not-a-valid-uuid"))
        assertFalse(BluetoothRfcommTransport.isValidUuid(""))

        assertEquals("AA:BB:CC:DD:EE:FF", BluetoothRfcommTransport.normalizeMac("aa:bb:cc:dd:ee:ff"))
        assertEquals("11:22:33:44:55:66", BluetoothRfcommTransport.normalizeMac("  11-22-33-44-55-66  "))
        assertNull(BluetoothRfcommTransport.normalizeMac(""))
        assertNull(BluetoothRfcommTransport.normalizeMac("AA:BB:CC"))
        assertNull(BluetoothRfcommTransport.normalizeMac("GG:HH:II:JJ:KK:LL"))
        assertNull(BluetoothRfcommTransport.normalizeMac("192.168.1.1"))

        assertEquals("[REDACTED_MAC]", BluetoothRfcommTransport.redactMac("aa:bb:cc:dd:ee:ff"))
        assertEquals("[REDACTED_MAC]", BluetoothRfcommTransport.redactMac("11-22-33-44-55-66"))
        assertEquals("Peer [REDACTED_MAC]", BluetoothRfcommTransport.redactMac("Peer aa:bb:cc:dd:ee:ff"))

        val peer = PairedBluetoothPeer(
            displayName = "Rigmesh PC aa:bb:cc:dd:ee:ff",
            address = "12:34:56:78:9A:BC",
        )
        val summary = peer.toSafeSummary()
        assertEquals("Rigmesh PC [REDACTED_MAC]", summary)
        assertFalse(summary.contains("12:34:56:78:9A:BC", ignoreCase = true))
        assertFalse(summary.contains("aa:bb:cc:dd:ee:ff", ignoreCase = true))
        assertFalse(peer.toString().contains("12:34:56:78:9A:BC", ignoreCase = true))

        val unnamed = PairedBluetoothPeer(displayName = "   ", address = "12:34:56:78:9A:BC")
        assertEquals("Bluetooth Device", unnamed.toSafeSummary())
        assertFalse(unnamed.toSafeSummary().contains("12:34:56:78:9A:BC", ignoreCase = true))
    }

    @Test
    fun connectStreamsRunsFullEncryptedMuxEchoAndRekeyOverInMemoryPipes() {
        val clientId = DeviceIdentity.generate()
        val serverId = DeviceIdentity.generate()
        val trust = TrustStore().apply {
            trust(TrustedPeer(clientId.peerId, clientId.publicKey, "android-bt-client", setOf("observe")))
            trust(TrustedPeer(serverId.peerId, serverId.publicKey, "pc-bt-server", setOf("observe")))
        }

        val clientToServerIn = PipedInputStream(65_536)
        val clientToServerOut = PipedOutputStream(clientToServerIn)
        val serverToClientIn = PipedInputStream(65_536)
        val serverToClientOut = PipedOutputStream(serverToClientIn)

        val transportClosed = AtomicBoolean(false)
        val transportCloseable = Closeable {
            transportClosed.set(true)
            runCatching { serverToClientIn.close() }
            runCatching { clientToServerOut.close() }
        }

        val codec = FrameCodec()
        val btCfg = TrafficProfileConfig.forProfile(TrafficProfile.Bluetooth)
        val serverError = AtomicReference<Throwable?>(null)
        val maxDataChunkObserved = AtomicInteger(0)
        val observedRouteId = AtomicReference<String?>(null)
        val serverRekeyEpochs = AtomicInteger(0)

        val serverThread = Thread({
            try {
                fun readFully(inp: InputStream, dst: ByteArray, offset: Int = 0, len: Int = dst.size) {
                    var pos = offset
                    val end = offset + len
                    while (pos < end) {
                        val n = inp.read(dst, pos, end - pos)
                        if (n < 0) throw EOFException("Pipe closed")
                        pos += n
                    }
                }

                fun readExactFrame(inp: InputStream): Frame {
                    val prefix = ByteArray(FrameCodec.PREFIX_BYTES)
                    readFully(inp, prefix)
                    val bb = ByteBuffer.wrap(prefix, 4, 8).order(ByteOrder.BIG_ENDIAN)
                    val hdrLen = bb.int
                    val payLen = bb.int
                    val full = ByteArray(FrameCodec.PREFIX_BYTES + hdrLen + payLen)
                    System.arraycopy(prefix, 0, full, 0, FrameCodec.PREFIX_BYTES)
                    readFully(inp, full, FrameCodec.PREFIX_BYTES, hdrLen + payLen)
                    return codec.decodeSingle(full)
                }

                val serverHs = SessionHandshake(
                    identity = serverId,
                    trustStore = trust,
                    isServer = true,
                    preferredCiphers = btCfg.preferredCiphers,
                    paddingBucketBytes = btCfg.paddingBucketBytes,
                )
                val clientHello = readExactFrame(clientToServerIn)
                if (clientHello.header.optString("op") != "handshake_hello") {
                    throw SecurityException("Expected handshake_hello")
                }
                val serverHello = serverHs.createHello().put("op", "handshake_hello")
                serverToClientOut.write(codec.encode(Frame(serverHello)))
                serverToClientOut.flush()

                val initialSession = serverHs.complete(clientHello.header)
                var rxSession: SecureSession = initialSession
                var txSession: SecureSession = initialSession

                fun sendEncrypted(inner: Frame) {
                    val encrypted = txSession.encrypt(codec.encode(inner))
                    serverToClientOut.write(codec.encode(Frame(JSONObject().put("op", "aead"), encrypted)))
                    serverToClientOut.flush()
                }

                val muxBuf = ByteArrayOutputStream()
                val openedStreams = mutableSetOf<Long>()
                val pendingCtrl = mutableMapOf<Long, ByteArrayOutputStream>()

                while (true) {
                    val outer = try {
                        readExactFrame(clientToServerIn)
                    } catch (_: EOFException) {
                        break
                    } catch (_: IOException) {
                        break
                    }
                    if (outer.header.optString("op") != "aead") {
                        throw SecurityException("Expected aead frame")
                    }
                    val inner = codec.decodeSingle(rxSession.decrypt(outer.payload))
                    when (inner.header.optString("op")) {
                        NetControlCodec.OP_NET_MUX -> {
                            muxBuf.write(inner.payload)
                            for (mf in MuxFrame.drain(muxBuf)) {
                                if (mf.hasFlag(MuxFrame.FLAG_SYN)) {
                                    pendingCtrl[mf.streamId] = ByteArrayOutputStream()
                                }
                                if (mf.hasFlag(MuxFrame.FLAG_DATA) && mf.payload.isNotEmpty()) {
                                    if (mf.streamId !in openedStreams) {
                                        val cbuf = pendingCtrl.getOrPut(mf.streamId) { ByteArrayOutputStream() }
                                        cbuf.write(mf.payload)
                                        val frames = codec.drain(cbuf)
                                        if (frames.isNotEmpty()) {
                                            val openReq = NetControlCodec.parseNetOpen(frames[0])
                                            observedRouteId.set(openReq.routeId)
                                            openedStreams.add(mf.streamId)
                                            val readyBytes = codec.encode(
                                                NetControlCodec.buildNetReady(NetReadyResponse(openReq.routeId)),
                                            )
                                            sendEncrypted(
                                                NetControlCodec.buildMuxData(MuxFrame.data(mf.streamId, readyBytes).encode()),
                                            )
                                            val trailing = cbuf.toByteArray()
                                            if (trailing.isNotEmpty()) {
                                                sendEncrypted(
                                                    NetControlCodec.buildMuxData(MuxFrame.data(mf.streamId, trailing).encode()),
                                                )
                                            }
                                            pendingCtrl.remove(mf.streamId)
                                        }
                                    } else {
                                        maxDataChunkObserved.updateAndGet { prev -> maxOf(prev, mf.payload.size) }
                                        sendEncrypted(
                                            NetControlCodec.buildMuxData(MuxFrame.data(mf.streamId, mf.payload).encode()),
                                        )
                                    }
                                }
                                if (mf.hasFlag(MuxFrame.FLAG_FIN)) {
                                    openedStreams.remove(mf.streamId)
                                    pendingCtrl.remove(mf.streamId)
                                    sendEncrypted(NetControlCodec.buildMuxData(MuxFrame.fin(mf.streamId).encode()))
                                }
                            }
                        }

                        NetControlCodec.OP_NET_REKEY -> {
                            val nextEpoch = inner.header.getInt("epoch")
                            // Client switched TX to nextEpoch immediately after sending net.rekey;
                            // switch server RX first, send ACK on current TX, then switch server TX.
                            rxSession = rxSession.rekey(nextEpoch)
                            sendEncrypted(NetControlCodec.buildRekeyAck(nextEpoch))
                            txSession = txSession.rekey(nextEpoch)
                            serverRekeyEpochs.set(nextEpoch)
                        }

                        NetControlCodec.OP_NET_KEEPALIVE -> {
                            sendEncrypted(NetControlCodec.buildKeepaliveAck(inner.header.optLong("seq", 0L)))
                        }

                        else -> throw SecurityException("Unexpected inner op: ${inner.header.optString("op")}")
                    }
                }
            } catch (t: Throwable) {
                if (!(t is IOException && transportClosed.get())) {
                    serverError.set(t)
                }
            } finally {
                runCatching { serverToClientOut.close() }
                runCatching { clientToServerIn.close() }
            }
        }, "test-bt-pipe-server").apply {
            isDaemon = true
            start()
        }

        val handshakeHookCalled = AtomicBoolean(false)
        val client = NetworkTunnelClient(clientId, trust, profile = TrafficProfile.Bluetooth)
        client.use { c ->
            c.connectStreams(
                inStream = serverToClientIn,
                outStream = clientToServerOut,
                transportCloseable = transportCloseable,
                preferredCiphers = btCfg.preferredCiphers,
                paddingBucketBytes = btCfg.paddingBucketBytes,
                onHandshakeComplete = { handshakeHookCalled.set(true) },
            )
            assertTrue(handshakeHookCalled.get())
            assertTrue(c.isConnected())
            assertEquals(CipherSuite.XChaCha20Poly1305, c.activeCipherSuite())
            assertEquals(0, c.activePaddingBucketBytes())

            // Open logical stream and verify 1024-byte Bluetooth chunking over multi-chunk echo.
            val stream = c.openStream(NetworkRouteKind.Loopback, routeId = "bt-echo")
            assertEquals("bt-echo", observedRouteId.get())

            val payload = ByteArray(3_500) { idx -> ((idx * 29 + 7) and 0xFF).toByte() }
            stream.write(payload)
            val echoed = ByteArrayOutputStream(payload.size)
            while (echoed.size() < payload.size) {
                val chunk = stream.read(3_000L) ?: break
                echoed.write(chunk)
            }
            assertArrayEquals(payload, echoed.toByteArray())
            assertEquals(1_024, maxDataChunkObserved.get())

            // Trigger directional forward-secret rekey and verify post-rekey traffic on epoch 1.
            c.triggerRekey()
            val deadline = System.currentTimeMillis() + 2_000L
            while (c.currentRekeyEpoch() < 1 && System.currentTimeMillis() < deadline) {
                Thread.sleep(20L)
            }
            assertEquals(1, c.currentRekeyEpoch())
            assertEquals(1, serverRekeyEpochs.get())

            val postRekey = "bluetooth-rfcomm-post-rekey-ok".toByteArray(StandardCharsets.UTF_8)
            stream.write(postRekey)
            val postBuf = ByteArrayOutputStream(postRekey.size)
            while (postBuf.size() < postRekey.size) {
                val chunk = stream.read(3_000L) ?: break
                postBuf.write(chunk)
            }
            assertArrayEquals(postRekey, postBuf.toByteArray())
            stream.close()
        }

        assertFalse(client.isConnected())
        assertTrue(transportClosed.get())
        serverThread.join(2_000L)
        assertFalse("Server thread did not exit cleanly", serverThread.isAlive)
        assertNull("Unexpected server error: ${serverError.get()}", serverError.get())
    }
}
