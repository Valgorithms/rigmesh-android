package org.valgorithms.rigmesh

import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.digests.Blake2bDigest
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.valgorithms.rigmesh.hardware.AndroidHardwareDiscovery
import org.valgorithms.rigmesh.hardware.HardwareSnapshot
import org.valgorithms.rigmesh.policy.MobileSharePolicy
import org.valgorithms.rigmesh.protocol.Frame
import org.valgorithms.rigmesh.protocol.FrameCodec
import org.valgorithms.rigmesh.protocol.PrivacySanitizer
import org.valgorithms.rigmesh.security.DeviceIdentity
import org.valgorithms.rigmesh.security.SecureSession
import org.valgorithms.rigmesh.security.SessionHandshake
import org.valgorithms.rigmesh.security.TrustStore
import org.valgorithms.rigmesh.security.TrustedPeer
import org.valgorithms.rigmesh.updater.GitHubApkUpdater
import org.valgorithms.rigmesh.vgpu.AndroidPoolClient
import org.valgorithms.rigmesh.vgpu.AndroidWorkerServer
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Base64

class RigmeshAndroidTest {

    @Test
    fun phpLibsodiumInteropVectorDecryptsAndVerifiesByteForByte() {
        val dec = Base64.getDecoder()
        val clientEdPub = dec.decode("+ZpyGZWiHWbe456CJqUXu33aQcSbzUQuLCa8CzzWYlE=")
        val serverEdPub = dec.decode("hbwfgvZ1R2KZtuv6ViI6ZtUSkahmTkuqLArZEmv28Zo=")
        assertEquals("peer_8816591065a4cc8a3df4acbc", DeviceIdentity.peerIdFromPublicKey(clientEdPub))
        assertEquals("peer_9dc2098834a674990eb228b1", DeviceIdentity.peerIdFromPublicKey(serverEdPub))

        val clientKxPub = dec.decode("UBBf6Z9QR2HgtiFUJskJ/ChU7NBANGaBOYAuoPZnfHM=")
        val serverKxPub = dec.decode("1NImPbf3HDjvoGMaCHDjGgCh3Ys/uFr50GuAs6WlnUk=")
        val clientSalt = dec.decode("eE2uaLeJY/QLvSg+ihhaSQ==")
        val serverSalt = dec.decode("tCpHgAbuWonJ8wdSHID0Zg==")
        val clientSig = dec.decode("C6Inp5rc9zF8vZH4kXQnsCnnyTfh4d9bVT6qfUnuHPWMn593adSwLHBIV5JrEblPnE1rvi5yanV2rh80H01cCQ==")
        val serverSig = dec.decode("9lUN3p5u2Bpi3jReCNVY6oKdl1V3AvDgcKMPqoHnp4xJtUWe8z2x5VsWYsr/I8JSNhT/lReRo/TY1s4wtNrRDQ==")

        assertTrue(
            DeviceIdentity.verify(
                SessionHandshake.helloTranscript("client", clientEdPub, clientKxPub, clientSalt),
                clientSig,
                clientEdPub,
            )
        )
        assertTrue(
            DeviceIdentity.verify(
                SessionHandshake.helloTranscript("server", serverEdPub, serverKxPub, serverSalt),
                serverSig,
                serverEdPub,
            )
        )

        val clientKxSk = dec.decode("OgUI+5mnjkZGm0sNcY2u+lYMJFNsm1bm3+bJs7RGPcU=")
        val shared = ByteArray(32)
        val ag = X25519Agreement()
        ag.init(X25519PrivateKeyParameters(clientKxSk, 0))
        ag.calculateAgreement(X25519PublicKeyParameters(serverKxPub, 0), shared, 0)

        val blake = Blake2bDigest(512)
        blake.update(shared, 0, shared.size)
        blake.update(clientKxPub, 0, clientKxPub.size)
        blake.update(serverKxPub, 0, serverKxPub.size)
        val keys = ByteArray(64)
        blake.doFinal(keys, 0)
        val clientRx = keys.copyOfRange(0, 32)
        val clientTx = keys.copyOfRange(32, 64)

        val clientSession = SecureSession("peer_9dc2098834a674990eb228b1", clientTx, clientRx, clientSalt, serverSalt, "C2S", "S2C")
        val s2cPlain = clientSession.decrypt(dec.decode("AAAAAAAAAAEOH/qJwwbUmi0RG/pz+G/0zuOMWZsf3E2VP+v+86o="))
        assertEquals("reply-from-php", String(s2cPlain, StandardCharsets.UTF_8))

        val serverSession = SecureSession("peer_8816591065a4cc8a3df4acbc", clientRx, clientTx, serverSalt, clientSalt, "S2C", "C2S")
        val c2sPlain = serverSession.decrypt(dec.decode("AAAAAAAAAAFgHhlTxbYa//x1TmYNhYLG1E2qt7TK7r3gwkVc48nsrVQcQiOVZh1O/29nNlO9J8bkVACqk84Wbi3+8nIx5aaWtY+YX8b7VvQ="))
        val expectedPlain = dec.decode("Uk0wMQAAABwAAAAQeyJvcCI6InBvb2xfc3RhdHVzIiwic2VxIjoxfXJtMDEtcGhwLXBheWxvYWQ=")
        assertArrayEquals(expectedPlain, c2sPlain)

        val decoded = FrameCodec().decodeSingle(c2sPlain)
        assertEquals("pool_status", decoded.header.getString("op"))
        assertEquals("rm01-php-payload", String(decoded.payload, StandardCharsets.UTF_8))
    }

    @Test
    fun frameCodecHandlesChunkedStreamAndRejectsInvalidMagic() {
        val codec = FrameCodec(maxHeaderBytes = 128, maxPayloadBytes = 64)
        val f1 = Frame(JSONObject().put("op", "ping").put("seq", 1), byteArrayOf(0, 1, 2, 3))
        val f2 = Frame(JSONObject().put("op", "pong").put("seq", 2), ByteArray(0))
        val wire = codec.encode(f1) + codec.encode(f2)

        val buf = ByteArrayOutputStream()
        val out = mutableListOf<Frame>()
        var i = 0
        while (i < wire.size) {
            val end = minOf(wire.size, i + 3)
            buf.write(wire, i, end - i)
            out.addAll(codec.drain(buf))
            i = end
        }
        assertEquals(0, buf.size())
        assertEquals(2, out.size)
        assertArrayEquals(f1.payload, out[0].payload)
        assertEquals("pong", out[1].header.getString("op"))

        try {
            codec.decodeSingle("BAD!".toByteArray() + ByteArray(12))
            fail("Expected invalid magic error")
        } catch (_: IllegalArgumentException) {
        }
    }

    @Test
    fun privacySanitizerRedactsSecretsNetworkIdsAndAndroidPaths() {
        val raw = JSONObject()
            .put("discord_token", "secret-123")
            .put("ssid", "MyHomeWifi")
            .put("bssid", "aa:bb:cc:dd:ee:ff")
            .put("host", "my-phone")
            .put("note", "addr 192.168.1.25 /data/user/0/org.valgorithms.rigmesh/files /storage/emulated/0/Download/a.apk")
            .put("gpu", "Adreno 750")

        val clean = PrivacySanitizer.sanitizeJson(raw)
        assertEquals(PrivacySanitizer.REDACTED, clean.getString("discord_token"))
        assertEquals(PrivacySanitizer.REDACTED, clean.getString("ssid"))
        assertEquals(PrivacySanitizer.REDACTED, clean.getString("bssid"))
        assertEquals(PrivacySanitizer.REDACTED, clean.getString("host"))
        assertFalse(clean.getString("note").contains("192.168.1.25"))
        assertFalse(clean.getString("note").contains("org.valgorithms.rigmesh"))
        assertFalse(clean.getString("note").contains("/emulated/0/"))
        assertEquals("Adreno 750", clean.getString("gpu"))
    }

    @Test
    fun mobileSharePolicyAndHardwareDiscoveryEnforceGuardrails() {
        val defaultOff = MobileSharePolicy()
        assertFalse(defaultOff.evaluateSharing(100, true, 0, true).allowed)

        val enabled = MobileSharePolicy(minBatteryPercent = 30, allowOnBattery = true, wifiOnly = true, listenerEnabled = true)
        assertFalse(enabled.evaluateSharing(90, true, 0, false).allowed)
        assertFalse(enabled.evaluateSharing(90, true, 2, true).allowed)
        assertFalse(enabled.evaluateSharing(20, false, 0, true).allowed)
        assertTrue(enabled.evaluateSharing(45, false, 0, true).allowed)
        assertTrue(enabled.evaluateSharing(15, true, 0, true).allowed)

        val inv = AndroidHardwareDiscovery.discoverFromSnapshot(
            HardwareSnapshot(
                cpuCores = 8,
                abi = "arm64-v8a",
                apiLevel = 35,
                hasVulkan = true,
                vulkanVersion = 4206592,
                glesVersion = "3.2",
                hasNnapi = true,
                totalRamBytes = 8L * 1024L * 1024L * 1024L,
                batteryPercent = 82,
                isCharging = true,
                thermalStatus = 0,
                provenance = "simulated",
            )
        )
        assertEquals("android", inv.getString("os_env"))
        assertEquals("simulated", inv.getString("provenance"))
        assertEquals(3, inv.getInt("device_count"))
    }

    @Test
    fun workerServerAndPoolClientExchangeEncryptedRm01MessagesAndBlockUntrustedPeers() {
        val serverId = DeviceIdentity.generate()
        val clientId = DeviceIdentity.generate()
        val rogueId = DeviceIdentity.generate()

        val serverTrust = TrustStore().apply {
            trust(TrustedPeer(clientId.peerId, clientId.publicKey, "paired-client", setOf("observe", "compute")))
        }
        val clientTrust = TrustStore().apply {
            trust(TrustedPeer(serverId.peerId, serverId.publicKey, "paired-server", setOf("observe", "compute")))
        }

        val server = AndroidWorkerServer(
            identity = serverId,
            trustStore = serverTrust,
            inventoryProvider = { JSONObject().put("os_env", "android").put("device_count", 2) },
        )
        val port = server.start("127.0.0.1", 0)
        try {
            val client = AndroidPoolClient(clientId, clientTrust)
            val invReply = client.request("127.0.0.1", port, "inventory")
            assertTrue(invReply.header.getBoolean("ok"))
            assertEquals("android", invReply.header.getJSONObject("inventory").getString("os_env"))

            val computeReply = client.request("127.0.0.1", port, "compute", payload = "tensor".toByteArray())
            assertTrue(computeReply.header.getBoolean("ok"))
            assertEquals("tensor", String(computeReply.payload, StandardCharsets.UTF_8))

            val rogue = AndroidPoolClient(rogueId, clientTrust)
            try {
                rogue.request("127.0.0.1", port, "inventory")
                fail("Untrusted peer must be rejected")
            } catch (_: SecurityException) {
            }
        } finally {
            server.stop()
        }
    }

    @Test
    fun replayAttackIsRejectedBySecureSession() {
        val a = DeviceIdentity.generate()
        val b = DeviceIdentity.generate()
        val store = TrustStore().apply {
            trust(TrustedPeer(a.peerId, a.publicKey, "a"))
            trust(TrustedPeer(b.peerId, b.publicKey, "b"))
        }
        val hsA = SessionHandshake(a, store, isServer = false)
        val hsB = SessionHandshake(b, store, isServer = true)
        val hA = hsA.createHello()
        val hB = hsB.createHello()
        val sA = hsA.complete(hB)
        val sB = hsB.complete(hA)

        val pkt = sA.encrypt("secret".toByteArray())
        assertEquals("secret", String(sB.decrypt(pkt), StandardCharsets.UTF_8))
        try {
            sB.decrypt(pkt)
            fail("Replay must be rejected")
        } catch (_: SecurityException) {
        }
    }

    @Test
    fun githubApkUpdaterVerifiesSemVerAndSha256Sums() {
        assertTrue(GitHubApkUpdater.isNewer("v0.2.0", "0.1.0"))
        assertFalse(GitHubApkUpdater.isNewer("0.1.0", "v0.1.0"))

        val tmp = File.createTempFile("rigmesh-test-", ".apk")
        try {
            tmp.writeBytes("apk-payload".toByteArray())
            val digest = MessageDigest.getInstance("SHA-256").digest(tmp.readBytes()).joinToString("") { "%02x".format(it) }
            val sums = GitHubApkUpdater.parseSha256Sums("$digest  rigmesh-android-v0.2.0-release.apk\n")
            assertEquals(digest, sums["rigmesh-android-v0.2.0-release.apk"])
            assertTrue(GitHubApkUpdater.verifyFileSha256(tmp, digest))
            assertFalse(GitHubApkUpdater.verifyFileSha256(tmp, "0".repeat(64)))

            val bad = File.createTempFile("rigmesh-bad-", ".apk")
            bad.writeBytes("tampered".toByteArray())
            try {
                GitHubApkUpdater.verifyDownloadedApk(bad, digest)
                fail("Tampered APK must throw SecurityException")
            } catch (_: SecurityException) {
                assertFalse(bad.exists())
            }
        } finally {
            tmp.delete()
        }
    }

    @Test
    fun selectPreferredApkAssetFollowsReleasePriorityAndDebugOverride() {
        val allAssets = org.json.JSONArray()
            .put(JSONObject().put("name", "rigmesh-android-v0.2.0-debug.apk").put("browser_download_url", "https://example.invalid/debug.apk"))
            .put(JSONObject().put("name", "rigmesh-android-v0.2.0-release-unsigned.apk").put("browser_download_url", "https://example.invalid/unsigned.apk"))
            .put(JSONObject().put("name", "rigmesh-android-v0.2.0-release.apk").put("browser_download_url", "https://example.invalid/signed.apk"))
        assertEquals("rigmesh-android-v0.2.0-release.apk", GitHubApkUpdater.selectPreferredApkAsset(allAssets)?.first)
        assertEquals("rigmesh-android-v0.2.0-debug.apk", GitHubApkUpdater.selectPreferredApkAsset(allAssets, preferDebug = true)?.first)

        val noSigned = org.json.JSONArray()
            .put(JSONObject().put("name", "rigmesh-android-v0.2.0-debug.apk").put("browser_download_url", "https://example.invalid/debug.apk"))
            .put(JSONObject().put("name", "rigmesh-android-v0.2.0-release-unsigned.apk").put("browser_download_url", "https://example.invalid/unsigned.apk"))
        assertEquals("rigmesh-android-v0.2.0-debug.apk", GitHubApkUpdater.selectPreferredApkAsset(noSigned)?.first)

        val onlyUnsigned = org.json.JSONArray()
            .put(JSONObject().put("name", "rigmesh-android-v0.2.0-release-unsigned.apk").put("browser_download_url", "https://example.invalid/unsigned.apk"))
        assertEquals(null, GitHubApkUpdater.selectPreferredApkAsset(onlyUnsigned))
        assertEquals("rigmesh-android-v0.2.0-release-unsigned.apk", GitHubApkUpdater.selectPreferredApkAsset(onlyUnsigned, allowUnsigned = true)?.first)

        val onlyDebug = org.json.JSONArray()
            .put(JSONObject().put("name", "rigmesh-android-v0.2.0-debug.apk").put("browser_download_url", "https://example.invalid/debug.apk"))
        assertEquals("rigmesh-android-v0.2.0-debug.apk", GitHubApkUpdater.selectPreferredApkAsset(onlyDebug)?.first)
    }

    @Test
    fun downloadAndVerifyApkMovesAtomicallyAndCleansUpTamperedPartFile() {
        val destDir = java.nio.file.Files.createTempDirectory("rigmesh-upd-").toFile()
        try {
            val payload = "verified-apk-bytes".toByteArray()
            val goodSha = MessageDigest.getInstance("SHA-256").digest(payload).joinToString("") { "%02x".format(it) }
            val goodRel = org.valgorithms.rigmesh.updater.ApkReleaseInfo(
                repository = "Valgorithms/rigmesh-android",
                tagName = "v0.2.0",
                version = "0.2.0",
                apkName = "rigmesh-android-v0.2.0-release.apk",
                apkUrl = "https://example.invalid/good.apk",
                sha256 = goodSha,
                releaseUrl = null,
            )
            val verified = GitHubApkUpdater.downloadAndVerifyApk(goodRel, destDir) { _, out ->
                out.writeBytes(payload)
            }
            assertTrue(verified.isFile)
            assertArrayEquals(payload, verified.readBytes())
            assertFalse(File(destDir, "rigmesh-android-v0.2.0-release.apk.part").exists())

            val unsignedRel = goodRel.copy(apkName = "rigmesh-android-v0.2.0-release-unsigned.apk")
            try {
                GitHubApkUpdater.downloadAndVerifyApk(unsignedRel, destDir) { _, _ ->
                    fail("Unsigned APK must be rejected before download")
                }
                fail("Expected IllegalArgumentException for unsigned APK")
            } catch (_: IllegalArgumentException) {
            }

            val badRel = goodRel.copy(apkName = "rigmesh-android-v0.2.0-bad.apk")
            try {
                GitHubApkUpdater.downloadAndVerifyApk(badRel, destDir) { _, out ->
                    out.writeBytes("corrupted".toByteArray())
                }
                fail("Tampered download must throw SecurityException")
            } catch (_: SecurityException) {
                assertFalse(File(destDir, "rigmesh-android-v0.2.0-bad.apk.part").exists())
                assertFalse(File(destDir, "rigmesh-android-v0.2.0-bad.apk").exists())
            }
        } finally {
            destDir.deleteRecursively()
        }
    }

    @Test
    fun pairingManagerAndPersistentNodeStorePersistAndRejectSpoofedPeerId() {
        val storeDir = java.nio.file.Files.createTempDirectory("rigmesh-store-").toFile()
        try {
            val store = org.valgorithms.rigmesh.security.PersistentNodeStore(storeDir)
            val id1 = store.loadOrCreateIdentity()
            val id2 = store.loadOrCreateIdentity()
            assertEquals(id1.peerId, id2.peerId)

            val peer = DeviceIdentity.generate()
            val offer = org.valgorithms.rigmesh.security.PairingManager.createPairingOffer(peer, "desktop-rig", setOf("observe", "compute"))
            val trust = store.loadTrustStore()
            val imported = org.valgorithms.rigmesh.security.PairingManager.parseAndTrustPeer(offer.toString(), trust)
            assertEquals(peer.peerId, imported.peerId)
            store.saveTrustStore(trust)

            val reloaded = store.loadTrustStore()
            assertEquals("desktop-rig", reloaded.get(peer.peerId)?.label)
            assertTrue(reloaded.get(peer.peerId)?.scopes?.contains("compute") == true)

            val spoofed = JSONObject(offer.toString()).put("peer_id", "peer_000000000000000000000000")
            try {
                org.valgorithms.rigmesh.security.PairingManager.parseAndTrustPeer(spoofed.toString(), reloaded)
                fail("Spoofed peer_id must be rejected")
            } catch (_: SecurityException) {
            }
        } finally {
            storeDir.deleteRecursively()
        }
    }

    @Test
    fun workerServerEnforcesRuntimeGuardrailsAndRunsSyncResourceAdd100Compute() {
        val serverId = DeviceIdentity.generate()
        val clientId = DeviceIdentity.generate()
        val trust = TrustStore().apply {
            trust(TrustedPeer(clientId.peerId, clientId.publicKey, "paired-client", setOf("observe", "compute")))
            trust(TrustedPeer(serverId.peerId, serverId.publicKey, "paired-server", setOf("observe", "compute")))
        }

        var batteryPct = 90
        var thermal = 0
        val server = AndroidWorkerServer(
            identity = serverId,
            trustStore = trust,
            inventoryProvider = { JSONObject().put("os_env", "android") },
            policyProvider = { MobileSharePolicy(minBatteryPercent = 30, allowOnBattery = true, wifiOnly = true, listenerEnabled = true) },
            snapshotProvider = {
                HardwareSnapshot(8, "arm64-v8a", 35, true, 4206592, "3.2", true, 8L * 1024 * 1024 * 1024, batteryPct, false, thermal, "simulated")
            },
        )
        val port = server.start("127.0.0.1", 0)
        try {
            val client = AndroidPoolClient(clientId, trust)
            val inputBuf = java.nio.ByteBuffer.allocate(16).order(java.nio.ByteOrder.LITTLE_ENDIAN)
            for (v in listOf(1, 2, 3, 4)) inputBuf.putInt(v)

            val syncReply = client.request(
                "127.0.0.1",
                port,
                "sync_resource",
                extraHeader = JSONObject().put("handle_id", "buf-0"),
                payload = inputBuf.array(),
            )
            assertTrue(syncReply.header.getBoolean("ok"))
            assertEquals(1, server.shadowResourceCount())

            val compReply = client.request(
                "127.0.0.1",
                port,
                "compute",
                extraHeader = JSONObject().put("handle_id", "buf-0").put("mode", "add100_u32le"),
            )
            assertTrue(compReply.header.getBoolean("ok"))
            val outBuf = java.nio.ByteBuffer.wrap(compReply.payload).order(java.nio.ByteOrder.LITTLE_ENDIAN)
            assertEquals(listOf(101, 102, 103, 104), listOf(outBuf.int, outBuf.int, outBuf.int, outBuf.int))

            // Low battery blocks compute
            batteryPct = 15
            val lowBat = client.request("127.0.0.1", port, "compute", extraHeader = JSONObject().put("handle_id", "buf-0").put("mode", "add100_u32le"))
            assertFalse(lowBat.header.getBoolean("ok"))
            assertEquals("guardrail_blocked", lowBat.header.getString("error"))

            // Moderate thermal blocks sync_resource
            batteryPct = 90
            thermal = 2
            val hot = client.request("127.0.0.1", port, "sync_resource", extraHeader = JSONObject().put("handle_id", "buf-1"), payload = inputBuf.array())
            assertFalse(hot.header.getBoolean("ok"))
            assertEquals("guardrail_blocked", hot.header.getString("error"))
        } finally {
            server.stop()
        }
    }

    @Test
    fun phpRmhiAndRmmsBinaryInteropVectorsMatchByteForByte() {
        val dec = Base64.getDecoder()

        val phpPtr = dec.decode("Uk1ISQEBAAAAAAAAACoAAAAAB1vNFQAAAAD////xAAAAKgAAAAAAAAAAAAAAAAAAAAAAAAAA")
        val phpGp = dec.decode("Uk1ISQEHAAAAAAAAAE0AAAAAOt5osQAAAQIAAAAAAAAAAAAAAAAAAQAFgAFAAAAA/5x//zA5")
        val phpRel = dec.decode("Uk1ISQEIAAAAAAAAAGMAAAAAIR7NWQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")

        val ptrEv = org.valgorithms.rigmesh.peripherals.HidEvent(
            seq = 42,
            timestampUs = 123456789,
            kind = org.valgorithms.rigmesh.peripherals.InputEventKind.POINTER_MOVE_REL,
            dx = -15,
            dy = 42,
        )
        assertArrayEquals(phpPtr, org.valgorithms.rigmesh.peripherals.InputPacketCodec.encode(ptrEv))
        val ptrDecoded = org.valgorithms.rigmesh.peripherals.InputPacketCodec.decode(phpPtr)
        assertEquals(org.valgorithms.rigmesh.peripherals.InputEventKind.POINTER_MOVE_REL, ptrDecoded.kind)
        assertEquals(-15, ptrDecoded.dx)
        assertEquals(42, ptrDecoded.dy)

        val gpEv = org.valgorithms.rigmesh.peripherals.HidEvent(
            seq = 77,
            timestampUs = 987654321,
            kind = org.valgorithms.rigmesh.peripherals.InputEventKind.GAMEPAD_STATE,
            pressed = true,
            gamepadSlot = 2,
            gamepadButtons = 0x00010005,
            axes = listOf(-32767, 16384, 0, -100, 32767, 12345),
        )
        assertArrayEquals(phpGp, org.valgorithms.rigmesh.peripherals.InputPacketCodec.encode(gpEv))
        val gpDecoded = org.valgorithms.rigmesh.peripherals.InputPacketCodec.decode(phpGp)
        assertEquals(2, gpDecoded.gamepadSlot)
        assertEquals(0x00010005, gpDecoded.gamepadButtons)
        assertEquals(listOf(-32767, 16384, 0, -100, 32767, 12345), gpDecoded.axes)

        val relEv = org.valgorithms.rigmesh.peripherals.HidEvent(
            seq = 99,
            timestampUs = 555666777,
            kind = org.valgorithms.rigmesh.peripherals.InputEventKind.RELEASE_ALL,
        )
        assertArrayEquals(phpRel, org.valgorithms.rigmesh.peripherals.InputPacketCodec.encode(relEv))

        val videoPayload = ByteArray(3200) { i -> ((i * 37 + 13) and 0xFF).toByte() }
        val vidFrags = org.valgorithms.rigmesh.stream.MediaPacketCodec.fragment(
            org.valgorithms.rigmesh.stream.EncodedMediaFrame(
                track = org.valgorithms.rigmesh.stream.MediaTrack.VIDEO,
                frameId = 7L,
                ptsUs = 16667L,
                isKeyframe = true,
                codec = "h265",
                payload = videoPayload,
            ),
            1170,
        )
        val phpVid = listOf(
            dec.decode("Uk1NUwEBAQAAAAAHAAAAAwAAAAAAAEEbAAAEkmJoDTJXfKHG6xA1Wn+kye4TOF2Cp8zxFjtgharP9Bk+Y4it0vccQWaLsNX6H0RpjrPY/SJHbJG22wAlSm+Uud4DKE1yl7zhBitQdZq/5AkuU3idwucMMVZ7oMXqDzRZfqPI7RI3XIGmy/AVOl+Eqc7zGD1ih6zR9htAZYqv1PkeQ2iNstf8IUZrkLXa/yRJbpO43QInTHGWu+AFKk90mb7jCC1Sd5zB5gswVXqfxOkOM1h9osfsETZbgKXK7xQ5XoOozfIXPGGGq9D1Gj9kia7T+B1CZ4yx1vsgRWqPtNn+I0htkrfcASZLcJW63wQpTnOYveIHLFF2m8DlCi9UeZ7D6A0yV3yhxusQNVp/pMnuEzhdgqfM8RY7YIWqz/QZPmOIrdL3HEFmi7DV+h9EaY6z2P0iR2yRttsAJUpvlLneAyhNcpe84QYrUHWav+QJLlN4ncLnDDFWe6DF6g80WX6jyO0SN1yBpsvwFTpfhKnO8xg9Yoes0fYbQGWKr9T5HkNojbLX/CFGa5C12v8kSW6TuN0CJ0xxlrvgBSpPdJm+4wgtUnecweYLMFV6n8TpDjNYfaLH7BE2W4Clyu8UOV6DqM3yFzxhhqvQ9Ro/ZImu0/gdQmeMsdb7IEVqj7TZ/iNIbZK33AEmS3CVut8EKU5zmL3iByxRdpvA5QovVHmew+gNMld8ocbrEDVaf6TJ7hM4XYKnzPEWO2CFqs/0GT5jiK3S9xxBZouw1fofRGmOs9j9IkdskbbbACVKb5S53gMoTXKXvOEGK1B1mr/kCS5TeJ3C5wwxVnugxeoPNFl+o8jtEjdcgabL8BU6X4SpzvMYPWKHrNH2G0Bliq/U+R5DaI2y1/whRmuQtdr/JEluk7jdAidMcZa74AUqT3SZvuMILVJ3nMHmCzBVep/E6Q4zWH2ix+wRNluApcrvFDleg6jN8hc8YYar0PUaP2SJrtP4HUJnjLHW+yBFao+02f4jSG2St9wBJktwlbrfBClOc5i94gcsUXabwOUKL1R5nsPoDTJXfKHG6xA1Wn+kye4TOF2Cp8zxFjtgharP9Bk+Y4it0vccQWaLsNX6H0RpjrPY/SJHbJG22wAlSm+Uud4DKE1yl7zhBitQdZq/5AkuU3idwucMMVZ7oMXqDzRZfqPI7RI3XIGmy/AVOl+Eqc7zGD1ih6zR9htAZYqv1PkeQ2iNstf8IUZrkLXa/yRJbpO43QInTHGWu+AFKk90mb7jCC1Sd5zB5gswVXqfxOkOM1h9osfsETZbgKXK7xQ5XoOozfIXPGGGq9D1Gj9kia7T+B1CZ4yx1vsgRWqPtNn+I0htkrfcASZLcJW63wQpTnOYveIHLFF2m8DlCi9UeZ7D6A0yV3yhxusQNVp/pMnuEzhdgqfM8RY7YIWqz/QZPmOIrdL3HEFmi7DV+h9EaY6z2P0iR2yRttsAJUpvlLneAyhNcpe84QYrUHWav+QJLlN4ncLnDDFWe6DF6g80WX6jyO0SN1yBpsvwFTpfhKnO8xg9Yoes0fYbQGWKr9T5HkNojbLX/CFGa5C12v8kSW6TuN0C"),
            dec.decode("Uk1NUwEBAQAAAAAHAAEAAwAAAAAAAEEbAAAEkpc0J0xxlrvgBSpPdJm+4wgtUnecweYLMFV6n8TpDjNYfaLH7BE2W4Clyu8UOV6DqM3yFzxhhqvQ9Ro/ZImu0/gdQmeMsdb7IEVqj7TZ/iNIbZK33AEmS3CVut8EKU5zmL3iByxRdpvA5QovVHmew+gNMld8ocbrEDVaf6TJ7hM4XYKnzPEWO2CFqs/0GT5jiK3S9xxBZouw1fofRGmOs9j9IkdskbbbACVKb5S53gMoTXKXvOEGK1B1mr/kCS5TeJ3C5wwxVnugxeoPNFl+o8jtEjdcgabL8BU6X4SpzvMYPWKHrNH2G0Bliq/U+R5DaI2y1/whRmuQtdr/JEluk7jdAidMcZa74AUqT3SZvuMILVJ3nMHmCzBVep/E6Q4zWH2ix+wRNluApcrvFDleg6jN8hc8YYar0PUaP2SJrtP4HUJnjLHW+yBFao+02f4jSG2St9wBJktwlbrfBClOc5i94gcsUXabwOUKL1R5nsPoDTJXfKHG6xA1Wn+kye4TOF2Cp8zxFjtgharP9Bk+Y4it0vccQWaLsNX6H0RpjrPY/SJHbJG22wAlSm+Uud4DKE1yl7zhBitQdZq/5AkuU3idwucMMVZ7oMXqDzRZfqPI7RI3XIGmy/AVOl+Eqc7zGD1ih6zR9htAZYqv1PkeQ2iNstf8IUZrkLXa/yRJbpO43QInTHGWu+AFKk90mb7jCC1Sd5zB5gswVXqfxOkOM1h9osfsETZbgKXK7xQ5XoOozfIXPGGGq9D1Gj9kia7T+B1CZ4yx1vsgRWqPtNn+I0htkrfcASZLcJW63wQpTnOYveIHLFF2m8DlCi9UeZ7D6A0yV3yhxusQNVp/pMnuEzhdgqfM8RY7YIWqz/QZPmOIrdL3HEFmi7DV+h9EaY6z2P0iR2yRttsAJUpvlLneAyhNcpe84QYrUHWav+QJLlN4ncLnDDFWe6DF6g80WX6jyO0SN1yBpsvwFTpfhKnO8xg9Yoes0fYbQGWKr9T5HkNojbLX/CFGa5C12v8kSW6TuN0CJ0xxlrvgBSpPdJm+4wgtUnecweYLMFV6n8TpDjNYfaLH7BE2W4Clyu8UOV6DqM3yFzxhhqvQ9Ro/ZImu0/gdQmeMsdb7IEVqj7TZ/iNIbZK33AEmS3CVut8EKU5zmL3iByxRdpvA5QovVHmew+gNMld8ocbrEDVaf6TJ7hM4XYKnzPEWO2CFqs/0GT5jiK3S9xxBZouw1fofRGmOs9j9IkdskbbbACVKb5S53gMoTXKXvOEGK1B1mr/kCS5TeJ3C5wwxVnugxeoPNFl+o8jtEjdcgabL8BU6X4SpzvMYPWKHrNH2G0Bliq/U+R5DaI2y1/whRmuQtdr/JEluk7jdAidMcZa74AUqT3SZvuMILVJ3nMHmCzBVep/E6Q4zWH2ix+wRNluApcrvFDleg6jN8hc8YYar0PUaP2SJrtP4HUJnjLHW+yBFao+02f4jSG2St9wBJktwlbrfBClOc5i94gcsUXabwOUKL1R5nsPoDTJXfKHG6xA1Wn+kye4TOF2Cp8zxFjtgharP9Bk+Y4it0vcc"),
            dec.decode("Uk1NUwEBAwAAAAAHAAIAAwAAAAAAAEEbAAADXBeGQWaLsNX6H0RpjrPY/SJHbJG22wAlSm+Uud4DKE1yl7zhBitQdZq/5AkuU3idwucMMVZ7oMXqDzRZfqPI7RI3XIGmy/AVOl+Eqc7zGD1ih6zR9htAZYqv1PkeQ2iNstf8IUZrkLXa/yRJbpO43QInTHGWu+AFKk90mb7jCC1Sd5zB5gswVXqfxOkOM1h9osfsETZbgKXK7xQ5XoOozfIXPGGGq9D1Gj9kia7T+B1CZ4yx1vsgRWqPtNn+I0htkrfcASZLcJW63wQpTnOYveIHLFF2m8DlCi9UeZ7D6A0yV3yhxusQNVp/pMnuEzhdgqfM8RY7YIWqz/QZPmOIrdL3HEFmi7DV+h9EaY6z2P0iR2yRttsAJUpvlLneAyhNcpe84QYrUHWav+QJLlN4ncLnDDFWe6DF6g80WX6jyO0SN1yBpsvwFTpfhKnO8xg9Yoes0fYbQGWKr9T5HkNojbLX/CFGa5C12v8kSW6TuN0CJ0xxlrvgBSpPdJm+4wgtUnecweYLMFV6n8TpDjNYfaLH7BE2W4Clyu8UOV6DqM3yFzxhhqvQ9Ro/ZImu0/gdQmeMsdb7IEVqj7TZ/iNIbZK33AEmS3CVut8EKU5zmL3iByxRdpvA5QovVHmew+gNMld8ocbrEDVaf6TJ7hM4XYKnzPEWO2CFqs/0GT5jiK3S9xxBZouw1fofRGmOs9j9IkdskbbbACVKb5S53gMoTXKXvOEGK1B1mr/kCS5TeJ3C5wwxVnugxeoPNFl+o8jtEjdcgabL8BU6X4SpzvMYPWKHrNH2G0Bliq/U+R5DaI2y1/whRmuQtdr/JEluk7jdAidMcZa74AUqT3SZvuMILVJ3nMHmCzBVep/E6Q4zWH2ix+wRNluApcrvFDleg6jN8hc8YYar0PUaP2SJrtP4HUJnjLHW+yBFao+02f4jSG2St9wBJktwlbrfBClOc5i94gcsUXabwOUKL1R5nsPoDTJXfKHG6xA1Wn+kye4TOF2Cp8zxFjtgharP9Bk+Y4it0vccQWaLsNX6H0RpjrPY/SJHbJG22wAlSm+Uud4DKE1yl7zhBitQdZq/5AkuU3idwucMMVZ7oMXqDzRZfqPI7RI3XIGmy/AVOl+Eqc7zGD1ih6zR9htAZYqv1PkeQ2g="),
        )
        assertEquals(3, vidFrags.size)
        for (i in 0 until 3) {
            assertArrayEquals(phpVid[i], vidFrags[i])
        }

        val phpAud = dec.decode("Uk1NUwECAgAAAAAMAAAAAQAAAAAAAE4gAAAAF646b3B1cy1mcmFtZS1ieXRlcy0wMTIzNDU=")
        val audFrags = org.valgorithms.rigmesh.stream.MediaPacketCodec.fragment(
            org.valgorithms.rigmesh.stream.EncodedMediaFrame(
                track = org.valgorithms.rigmesh.stream.MediaTrack.AUDIO,
                frameId = 12L,
                ptsUs = 20000L,
                isKeyframe = false,
                codec = "opus",
                payload = "opus-frame-bytes-012345".toByteArray(StandardCharsets.US_ASCII),
            ),
            1170,
        )
        assertArrayEquals(phpAud, audFrags[0])

        val tampered = phpAud.copyOf()
        tampered[tampered.size - 1] = (tampered[tampered.size - 1].toInt() xor 0x01).toByte()
        try {
            org.valgorithms.rigmesh.stream.MediaPacketCodec.decode(tampered)
            fail("Tampered RMMS packet must fail CRC-16 check")
        } catch (_: IllegalArgumentException) {
        }
    }

    @Test
    fun frameReassemblerHandlesOutOfOrderAndSignalsIdrRecoveryOnDrop() {
        val reassembler = org.valgorithms.rigmesh.stream.FrameReassembler()
        val f1Payload = ByteArray(2500) { i -> (i and 0xFF).toByte() }
        val f1Frags = org.valgorithms.rigmesh.stream.MediaPacketCodec.fragment(
            org.valgorithms.rigmesh.stream.EncodedMediaFrame(org.valgorithms.rigmesh.stream.MediaTrack.VIDEO, 1L, 0L, true, "h265", f1Payload),
            1170,
        )
        // Out-of-order delivery
        assertEquals(null, reassembler.ingest(f1Frags[2]))
        assertEquals(null, reassembler.ingest(f1Frags[0]))
        val assembled1 = reassembler.ingest(f1Frags[1])
        assertTrue(assembled1 != null)
        assertArrayEquals(f1Payload, assembled1!!.payload)
        assertFalse(reassembler.needsIdrRecovery())

        // Skip frame 2 -> frame 3 triggers IDR recovery
        val f3Frag = org.valgorithms.rigmesh.stream.MediaPacketCodec.fragment(
            org.valgorithms.rigmesh.stream.EncodedMediaFrame(org.valgorithms.rigmesh.stream.MediaTrack.VIDEO, 3L, 33333L, false, "h265", byteArrayOf(1, 2, 3, 4)),
            1170,
        )
        assertTrue(reassembler.ingest(f3Frag[0]) != null)
        assertTrue(reassembler.needsIdrRecovery())
        assertEquals(1L, reassembler.droppedVideoFrames())

        // Keyframe 4 clears IDR recovery flag
        val f4Frag = org.valgorithms.rigmesh.stream.MediaPacketCodec.fragment(
            org.valgorithms.rigmesh.stream.EncodedMediaFrame(org.valgorithms.rigmesh.stream.MediaTrack.VIDEO, 4L, 50000L, true, "h265", byteArrayOf(5, 6, 7, 8)),
            1170,
        )
        assertTrue(reassembler.ingest(f4Frag[0]) != null)
        assertFalse(reassembler.needsIdrRecovery())
    }

    @Test
    fun wanInviteClientValidatesSignatureExpiryAndStripsForbiddenGuestScopes() {
        val host = DeviceIdentity.generate()
        val guest = DeviceIdentity.generate()
        val now = 1_800_000_000L
        val bundleJson = JSONObject()
            .put("invite_code", "abcd-1234-ef56-7890")
            .put("host_peer_id", host.peerId)
            .put("host_public_key_b64", Base64.getEncoder().encodeToString(host.publicKey))
            .put("host_label", "gaming-rig")
            .put("endpoint", "203.0.113.10:45820")
            .put("scopes", org.json.JSONArray().put("stream_view").put("input_gamepad").put("lifecycle").put("control").put("storage_write"))
            .put("allowed_applications", org.json.JSONArray().put("brawlhalla"))
            .put("max_bitrate_kbps", 12000)
            .put("expires_at_unix", now + 3600L)
            .put("wan_allowed", true)
            .toString()

        val parsed = org.valgorithms.rigmesh.wan.WanInviteClient.parseInviteBundle(bundleJson, nowUnix = now)
        assertEquals("ABCD-1234-EF56-7890", parsed.inviteCode)
        assertEquals(setOf("stream_view", "input_gamepad"), parsed.scopes)

        val trust = TrustStore()
        val trusted = org.valgorithms.rigmesh.wan.WanInviteClient.trustHostFromInvite(parsed, trust, nowUnix = now)
        assertEquals(host.peerId, trusted.peerId)
        assertEquals(setOf("stream_view", "input_gamepad"), trusted.scopes)

        val redeemReq = org.valgorithms.rigmesh.wan.WanInviteClient.buildRedeemRequest(parsed.inviteCode, guest, "android-phone")
        assertEquals("guest_redeem", redeemReq.getString("op"))
        assertEquals(guest.peerId, redeemReq.getString("peer_id"))

        // Expired invite rejected
        try {
            org.valgorithms.rigmesh.wan.WanInviteClient.parseInviteBundle(bundleJson, nowUnix = now + 4000L)
            fail("Expired invite must be rejected")
        } catch (_: SecurityException) {
        }

        // Spoofed peer_id rejected
        val spoofed = JSONObject(bundleJson).put("host_peer_id", "peer_000000000000000000000000").toString()
        try {
            org.valgorithms.rigmesh.wan.WanInviteClient.parseInviteBundle(spoofed, nowUnix = now)
            fail("Spoofed host_peer_id must be rejected")
        } catch (_: SecurityException) {
        }
    }

    @Test
    fun udpTransportClientStreamAndPeripheralRoundTripWithOutOfOrderWindowAndReplayProtection() {
        // 1. Sliding 64-packet UDP anti-replay window unit verification
        val a = DeviceIdentity.generate()
        val b = DeviceIdentity.generate()
        val pairTrust = TrustStore().apply {
            trust(TrustedPeer(a.peerId, a.publicKey, "a"))
            trust(TrustedPeer(b.peerId, b.publicKey, "b"))
        }
        val hsA = SessionHandshake(a, pairTrust, isServer = false)
        val hsB = SessionHandshake(b, pairTrust, isServer = true)
        val hA = hsA.createHello()
        val hB = hsB.createHello()
        val sA = hsA.complete(hB, allowOutOfOrderWindow = true)
        val sB = hsB.complete(hA, allowOutOfOrderWindow = true)

        val p1 = sA.encrypt("pkt1".toByteArray())
        val p2 = sA.encrypt("pkt2".toByteArray())
        val p3 = sA.encrypt("pkt3".toByteArray())
        assertEquals("pkt3", String(sB.decrypt(p3), StandardCharsets.UTF_8))
        assertEquals("pkt1", String(sB.decrypt(p1), StandardCharsets.UTF_8))
        assertEquals("pkt2", String(sB.decrypt(p2), StandardCharsets.UTF_8))
        try {
            sB.decrypt(p1)
            fail("Replayed UDP packet must be rejected")
        } catch (_: SecurityException) {
        }

        // 2. Full loopback encrypted UDP StreamReceiverClient + PeripheralRemoteClient round-trip
        val receivedHid = mutableListOf<org.valgorithms.rigmesh.peripherals.HidEvent>()
        var feedbackSeen = false
        var releaseAllSeen = false

        val server = org.valgorithms.rigmesh.wan.AndroidUdpLoopbackServer(
            identity = b,
            trustStore = pairTrust,
            handler = { frame, _ ->
                when (frame.header.optString("op")) {
                    "stream_open" -> Frame(
                        JSONObject()
                            .put("ok", true)
                            .put(
                                "session",
                                JSONObject()
                                    .put("session_id", "strm_udp_1")
                                    .put("profile", JSONObject().put("video_codec", "h265").put("audio_codec", "opus")),
                            )
                    )
                    "stream_feedback" -> {
                        feedbackSeen = true
                        Frame(JSONObject().put("ok", true).put("action", "hold"))
                    }
                    "peripheral_lease_acquire" -> Frame(
                        JSONObject()
                            .put("ok", true)
                            .put("lease", JSONObject().put("lease_id", "lease_udp_1")),
                    )
                    "peripheral_release_all" -> {
                        releaseAllSeen = true
                        Frame(JSONObject().put("ok", true).put("released_events", 2))
                    }
                    else -> Frame(JSONObject().put("ok", false))
                }
            },
            datagramHandler = { bytes, _ ->
                receivedHid.add(org.valgorithms.rigmesh.peripherals.InputPacketCodec.decode(bytes))
            },
            enableStunResponder = true,
        )

        val port = server.start("127.0.0.1", 0)
        try {
            org.valgorithms.rigmesh.wan.AndroidUdpTransportClient("127.0.0.1", port, a, pairTrust).use { udp ->
                assertTrue(udp.probeRttMs() >= 0.0)
                val streamClient = org.valgorithms.rigmesh.stream.StreamReceiverClient(udpClient = udp)
                val assembledFrames = mutableListOf<org.valgorithms.rigmesh.stream.EncodedMediaFrame>()
                streamClient.onFrame { assembledFrames.add(it) }

                val session = streamClient.openSession("desktop")
                assertEquals("strm_udp_1", session.getString("session_id"))

                val idrPayload = ByteArray(2800) { i -> ((i * 19 + 3) and 0xFF).toByte() }
                val frags = org.valgorithms.rigmesh.stream.MediaPacketCodec.fragment(
                    org.valgorithms.rigmesh.stream.EncodedMediaFrame(
                        org.valgorithms.rigmesh.stream.MediaTrack.VIDEO,
                        1L,
                        0L,
                        true,
                        "h265",
                        idrPayload,
                    ),
                    1170,
                )
                for (frag in frags) {
                    assertTrue(server.sendDatagramToFirstPeer(frag))
                }
                repeat(frags.size) {
                    udp.receiveDatagram(1500)
                }
                assertEquals(1, assembledFrames.size)
                assertArrayEquals(idrPayload, assembledFrames[0].payload)

                val fb = streamClient.sendFeedback(
                    org.valgorithms.rigmesh.stream.ReceiverFeedbackStats("strm_udp_1", 12.5, 0.0, 1.2),
                )
                assertTrue(fb.getBoolean("ok"))
                assertTrue(feedbackSeen)

                val peripherals = org.valgorithms.rigmesh.peripherals.PeripheralRemoteClient(udpClient = udp)
                val lease = peripherals.acquireLease(listOf("input_pointer", "input_gamepad"))
                assertEquals("lease_udp_1", lease.getString("lease_id"))

                val mapper = org.valgorithms.rigmesh.peripherals.TouchGamepadMapper()
                peripherals.sendEvent(mapper.pointerMoveRel(12, -8), preferDatagram = true)
                peripherals.sendEvent(mapper.gamepadState(0x03, 0.5f, -0.5f, 0f, 0f, 1.0f, 0f), preferDatagram = true)
                val relRes = peripherals.releaseAll()
                assertTrue(relRes.getBoolean("ok"))
                assertTrue(releaseAllSeen)

                val deadline = System.currentTimeMillis() + 1500L
                while (receivedHid.size < 2 && System.currentTimeMillis() < deadline) {
                    Thread.sleep(10)
                }
                assertEquals(2, receivedHid.size)
                assertEquals(12, receivedHid[0].dx)
                assertEquals(-8, receivedHid[0].dy)
                assertEquals(0x03, receivedHid[1].gamepadButtons)
            }
        } finally {
            server.close()
        }
    }

    @Test
    fun stunProbeClientDecodesXorMappedAddressAndRedactsIp() {
        val txnId = ByteArray(12) { (it + 1).toByte() }
        val encoded = org.valgorithms.rigmesh.wan.StunProbeClient.encodeXorBindingResponse(
            txnId,
            byteArrayOf(203.toByte(), 0, 113, 42),
            45820,
        )
        val decoded = org.valgorithms.rigmesh.wan.StunProbeClient.decodeBindingResponse(encoded, txnId)
        assertTrue(decoded.reachable)
        assertEquals(PrivacySanitizer.REDACTED, decoded.mappedAddress)
        assertEquals(45820, decoded.mappedPort)

        val same = decoded.copy(mappedPort = 45820)
        val diff = decoded.copy(mappedPort = 51000)
        assertFalse(org.valgorithms.rigmesh.wan.StunProbeClient.isSymmetricNat(decoded, same))
        assertTrue(org.valgorithms.rigmesh.wan.StunProbeClient.isSymmetricNat(decoded, diff))
    }

    @Test
    fun workerServerServesCapabilityProfileAndEnforcesRunRequirements() {
        val serverId = DeviceIdentity.generate()
        val clientId = DeviceIdentity.generate()
        var currentServerTrust = TrustStore()
        val clientTrust = TrustStore().apply {
            trust(TrustedPeer(serverId.peerId, serverId.publicKey, "android-server", setOf("observe", "compute")))
        }
        val snapshot = HardwareSnapshot(
            cpuCores = 8,
            abi = "arm64-v8a",
            apiLevel = 35,
            hasVulkan = true,
            vulkanVersion = 4206592,
            glesVersion = "3.2",
            hasNnapi = true,
            totalRamBytes = 8L * 1024L * 1024L * 1024L,
            batteryPercent = 85,
            isCharging = true,
            thermalStatus = 0,
            provenance = "simulated",
        )
        val server = AndroidWorkerServer(
            identity = serverId,
            trustStore = currentServerTrust,
            inventoryProvider = { AndroidHardwareDiscovery.discoverFromSnapshot(snapshot) },
            policyProvider = { MobileSharePolicy(listenerEnabled = true, allowOnBattery = true, minBatteryPercent = 25, wifiOnly = true) },
            snapshotProvider = { snapshot },
            trustStoreProvider = { currentServerTrust },
        )
        val port = server.start("127.0.0.1", 0)
        try {
            val client = AndroidPoolClient(clientId, clientTrust)
            // Dynamically trust client without restarting server
            currentServerTrust = TrustStore().apply {
                trust(TrustedPeer(clientId.peerId, clientId.publicKey, "desktop-caller", setOf("observe", "compute")))
            }

            val capReply = client.request("127.0.0.1", port, "capabilities")
            assertTrue(capReply.header.getBoolean("ok"))
            val profile = capReply.header.getJSONObject("profile")
            assertEquals("android", profile.getString("os_env"))
            assertTrue(profile.getJSONArray("devices").length() >= 3)
            val featureList = (0 until profile.getJSONArray("features").length())
                .map { profile.getJSONArray("features").getString(it) }
            assertTrue(featureList.contains("nnapi"))
            assertTrue(featureList.contains("vulkan"))

            val matchReq = JSONObject()
                .put("required_os_envs", org.json.JSONArray(listOf("android")))
                .put("required_features", org.json.JSONArray(listOf("nnapi")))
            val okRun = client.request(
                "127.0.0.1",
                port,
                "run",
                extraHeader = JSONObject().put("workload_id", "npu.infer").put("capability_requirement", matchReq),
                payload = "hello".toByteArray(StandardCharsets.UTF_8),
            )
            assertTrue(okRun.header.getBoolean("ok"))
            assertEquals("android", okRun.header.getString("executed_on"))
            assertEquals("android:hello", String(okRun.payload, StandardCharsets.UTF_8))

            val missReq = JSONObject()
                .put("required_features", org.json.JSONArray(listOf("av1_nvenc")))
            val missRun = client.request(
                "127.0.0.1",
                port,
                "run",
                extraHeader = JSONObject().put("workload_id", "enc.av1").put("capability_requirement", missReq),
                payload = "frame".toByteArray(StandardCharsets.UTF_8),
            )
            assertEquals("capability_unsupported", missRun.header.getString("error"))
            assertTrue(missRun.header.getJSONArray("missing_requirements").length() > 0)
        } finally {
            server.stop()
        }
    }

    @Test
    fun phpLanPairingInteropVectorMatchesByteForByte() {
        val dec = Base64.getDecoder()
        val enc = Base64.getEncoder()

        val clientPub = dec.decode("0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc=")
        val hostPub = dec.decode("oJql9HpnWYAv+VX43C0qFKXJnSO+l/hkEn/5ODRVpPA=")
        val clientPeerId = "peer_10ba682c8ad13513971e8b56"
        val hostPeerId = "peer_1325b850c2871916eae203f0"
        assertEquals(clientPeerId, DeviceIdentity.peerIdFromPublicKey(clientPub))
        assertEquals(hostPeerId, DeviceIdentity.peerIdFromPublicKey(hostPub))

        val clientNonce = dec.decode("MzMzMzMzMzMzMzMzMzMzMw==")
        val hostNonce = dec.decode("RERERERERERERERERERERA==")
        val challengeId = "0123456789abcdef"

        val announce = JSONObject()
            .put("v", 1)
            .put("type", "discover_announce")
            .put("nonce_b64", enc.encodeToString(clientNonce))
            .put("peer_id", hostPeerId)
            .put("public_key_b64", enc.encodeToString(hostPub))
            .put("label", "desktop-rig")
            .put("os_env", "windows")
            .put("service_port", 45120)
            .put("pairing_open", true)
            .put("pairing_expires_in_sec", 300)
            .put("sig_b64", "YVjaeMTqgCTFOLTFR6F/6fgNm6EKbE4hXxZSe1C8Z2aYb2Jq0JJ+J+TGJdfnFdCBDQ/TXw4NnKeN+QKyBn8wCQ==")
        assertTrue(org.valgorithms.rigmesh.wan.LanPairingCrypto.verifyDiscoverAnnounce(announce, enc.encodeToString(clientNonce)))

        val pairKey = org.valgorithms.rigmesh.wan.LanPairingCrypto.derivePairKey(
            pin = "482 917",
            clientPeerId = clientPeerId,
            hostPeerId = hostPeerId,
            clientNonceRaw = clientNonce,
            hostNonceRaw = hostNonce,
        )
        assertEquals("EjE8jbK1pR7e0lFYfoJOS7Ah6yx71Az/OGsxC4XGOGU=", enc.encodeToString(pairKey))

        val clientProof = org.valgorithms.rigmesh.wan.LanPairingCrypto.computeClientProof(pairKey, challengeId, clientPeerId, hostPeerId)
        assertEquals("4XA3RQuvNwAUMsgRpJJm5SqHn838RAi6Ra5hEVHJ1kI=", enc.encodeToString(clientProof))

        val hostProof = org.valgorithms.rigmesh.wan.LanPairingCrypto.computeHostProof(pairKey, challengeId, hostPeerId, clientPeerId)
        val hostProofB64 = enc.encodeToString(hostProof)
        assertEquals("EMhsy9sv1plfIKKN/wEoZgyOEAfNSNb1f+DsUMPq3sk=", hostProofB64)

        val ackSig = dec.decode("SJYtn1gxqm7sVVwdfmzStZOt6SAVUo3mXEAaaSmxbPv06kffHkGuiPv+q1JDmiNgPEdGiilRJ5zxRrMM9NdGBQ==")
        val ackTx = org.valgorithms.rigmesh.wan.LanPairingCrypto.pairAckTranscript(challengeId, hostPeerId, hostProofB64)
        assertTrue(DeviceIdentity.verify(ackTx, ackSig, hostPub))

        val initSig = dec.decode("d/nBrHw19uBGL3kH8OPJGox+0xRT32C/NkLi0uLRP2PnwL9/edeUouSTUWijFBYnGD7l0aTfgATMhZXV5P3JCw==")
        val initTx = org.valgorithms.rigmesh.wan.LanPairingCrypto.pairInitTranscript(
            clientPeerId,
            enc.encodeToString(clientPub),
            "android-phone",
            "android",
            45120,
            listOf("observe", "compute", "stream_view"),
            enc.encodeToString(clientNonce),
        )
        assertTrue(DeviceIdentity.verify(initTx, initSig, clientPub))
    }

    @Test
    fun lanDiscoveryAndSixDigitPinPairingLoopbackAndLockout() {
        val storeDir = java.nio.file.Files.createTempDirectory("rigmesh-lan-store-").toFile()
        val hostId = DeviceIdentity.generate()
        val clientId = DeviceIdentity.generate()
        val hostTrust = TrustStore()
        val clientTrust = TrustStore()
        val responder = org.valgorithms.rigmesh.wan.LanPairingLoopbackResponder(
            identity = hostId,
            trustStore = hostTrust,
            label = "desktop-rig",
            osEnv = "windows",
            servicePort = 45120,
        )
        val port = responder.start("127.0.0.1", 0)
        try {
            val closedList = org.valgorithms.rigmesh.wan.LanPairingClient.discover(
                identity = clientId,
                discoveryPort = port,
                timeoutMs = 500,
                explicitTargets = listOf("127.0.0.1"),
            )
            assertEquals(1, closedList.size)
            assertFalse(closedList[0].pairingOpen)

            responder.openPairingWindow("482917", ttlSeconds = 120L, maxAttempts = 5)
            val openList = org.valgorithms.rigmesh.wan.LanPairingClient.discover(
                identity = clientId,
                discoveryPort = port,
                timeoutMs = 500,
                explicitTargets = listOf("127.0.0.1"),
            )
            assertEquals(1, openList.size)
            assertTrue(openList[0].pairingOpen)

            // Valid PIN (with space) mutually trusts both peers and persists endpoint
            val res = org.valgorithms.rigmesh.wan.LanPairingClient.pairWithPin(
                identity = clientId,
                trustStore = clientTrust,
                targetHost = "127.0.0.1",
                discoveryPort = port,
                pin = "482 917",
                expectedHostPeerId = hostId.peerId,
            )
            assertEquals(hostId.peerId, res.peer.peerId)
            assertEquals("127.0.0.1:45120", res.hostEndpoint)
            assertTrue(clientTrust.get(hostId.peerId) != null)
            assertTrue(hostTrust.get(clientId.peerId) != null)

            val store = org.valgorithms.rigmesh.security.PersistentNodeStore(storeDir)
            store.saveTrustStore(clientTrust)
            store.savePeerEndpoint(res.peer.peerId, res.hostEndpoint)
            assertEquals("127.0.0.1:45120", store.loadLastHostEndpoint())
            assertEquals("127.0.0.1:45120", store.loadPeerEndpoints()[hostId.peerId])

            // 5 consecutive wrong PINs lock out the pairing window
            responder.openPairingWindow("135790", ttlSeconds = 120L, maxAttempts = 5)
            val freshTrust = TrustStore()
            for (i in 1..4) {
                try {
                    org.valgorithms.rigmesh.wan.LanPairingClient.pairWithPin(
                        identity = clientId,
                        trustStore = freshTrust,
                        targetHost = "127.0.0.1",
                        discoveryPort = port,
                        pin = "000000",
                    )
                    fail("Wrong PIN must fail")
                } catch (e: SecurityException) {
                    assertTrue(e.message.orEmpty().contains("Wrong 6-digit PIN"))
                }
            }
            try {
                org.valgorithms.rigmesh.wan.LanPairingClient.pairWithPin(
                    identity = clientId,
                    trustStore = freshTrust,
                    targetHost = "127.0.0.1",
                    discoveryPort = port,
                    pin = "000000",
                )
                fail("5th wrong PIN must lock out")
            } catch (e: SecurityException) {
                assertTrue(e.message.orEmpty().contains("too many wrong PIN"))
            }
            assertFalse(responder.isPairingOpen())
            assertEquals(null, freshTrust.get(hostId.peerId))
        } finally {
            responder.close()
            storeDir.deleteRecursively()
        }
    }

    @Test
    fun inviteAndPairingOfferParserHandlesWrappedWhitespaceAndPhpSchema() {
        val host = DeviceIdentity.generate()
        val pubB64 = Base64.getEncoder().encodeToString(host.publicKey)
        val wrappedPubB64 = pubB64.substring(0, 16) + "\n  " + pubB64.substring(16)
        val now = 1_800_000_000L

        val phpInviteJson = JSONObject()
            .put("invite_code", "A1B2-C3D4-E5F6-0708")
            .put("host_peer_id", host.peerId)
            .put("host_public_key_b64", wrappedPubB64)
            .put("host_label", "rigmesh-host")
            .put("endpoint", "192.0.2.10:45120")
            .put("scopes", org.json.JSONArray(listOf("observe", "compute", "stream_view", "input_pointer", "input_gamepad")))
            .put("allowed_applications", org.json.JSONArray())
            .put("max_bitrate_kbps", 12000)
            .put("expires_at_unix", now + 86400L)
            .put("wan_allowed", true)
            .toString()

        val parsed = org.valgorithms.rigmesh.wan.WanInviteClient.parseInviteBundle(phpInviteJson, nowUnix = now)
        assertEquals(host.peerId, parsed.hostPeerId)
        assertEquals("192.0.2.10:45120", parsed.endpoint)

        val phpOfferJson = JSONObject()
            .put("schema", "rigmesh.pairing.offer.v1")
            .put("peer_id", host.peerId)
            .put("public_key_b64", wrappedPubB64)
            .put("label", "desktop-node")
            .put("scopes", org.json.JSONArray(listOf("observe", "compute")))
            .toString()
        val trust = TrustStore()
        val paired = org.valgorithms.rigmesh.security.PairingManager.parseAndTrustPeer(phpOfferJson, trust)
        assertEquals(host.peerId, paired.peerId)
        assertEquals("desktop-node", paired.label)
    }

    @Test
    fun streamAndPeripheralClientsSurfaceServerErrorsAndReportHidStatus() {
        val clientId = DeviceIdentity.generate()
        val serverId = DeviceIdentity.generate()
        val pairTrust = TrustStore().apply {
            trust(TrustedPeer(clientId.peerId, clientId.publicKey, "phone", setOf("observe", "stream_view", "input_pointer")))
            trust(TrustedPeer(serverId.peerId, serverId.publicKey, "pc", setOf("observe", "stream_view", "input_pointer")))
        }
        val received = mutableListOf<org.valgorithms.rigmesh.peripherals.HidEvent>()
        val server = org.valgorithms.rigmesh.wan.AndroidUdpLoopbackServer(
            identity = serverId,
            trustStore = pairTrust,
            handler = { frame, _ ->
                when (frame.header.optString("op")) {
                    "stream_open" -> Frame(JSONObject().put("error", "policy_denied"))
                    "peripheral_lease_acquire" -> Frame(JSONObject().put("error", "scope_denied"))
                    "peripheral_status" -> Frame(JSONObject().put("ok", true).put("driver", "native-hid-bridge"))
                    else -> Frame(JSONObject().put("ok", false))
                }
            },
            datagramHandler = { bytes, _ ->
                received.add(org.valgorithms.rigmesh.peripherals.InputPacketCodec.decode(bytes))
            },
        )
        val port = server.start("127.0.0.1", 0)
        try {
            org.valgorithms.rigmesh.wan.AndroidUdpTransportClient("127.0.0.1", port, clientId, pairTrust).use { udp ->
                val stream = org.valgorithms.rigmesh.stream.StreamReceiverClient(udpClient = udp)
                val peripherals = org.valgorithms.rigmesh.peripherals.PeripheralRemoteClient(udpClient = udp)

                try {
                    stream.openSession("desktop")
                    fail("Expected stream_open error to throw SecurityException")
                } catch (e: SecurityException) {
                    assertEquals("policy_denied", e.message)
                }

                try {
                    peripherals.acquireLease(listOf("input_pointer"))
                    fail("Expected peripheral_lease_acquire error to throw SecurityException")
                } catch (e: SecurityException) {
                    assertEquals("scope_denied", e.message)
                }

                val st = peripherals.status()
                assertEquals("native-hid-bridge", st.getString("driver"))

                val mapper = org.valgorithms.rigmesh.peripherals.TouchGamepadMapper()
                peripherals.sendEvent(mapper.pointerButton(0, true), preferDatagram = true)
                peripherals.sendEvent(mapper.pointerButton(0, false), preferDatagram = true)
                peripherals.sendEvent(mapper.pointerButton(1, true), preferDatagram = true)
                peripherals.sendEvent(mapper.pointerButton(1, false), preferDatagram = true)

                val deadline = System.currentTimeMillis() + 1500L
                while (received.size < 6 && System.currentTimeMillis() < deadline) {
                    Thread.sleep(10)
                }
                assertEquals(6, received.size)
                assertEquals(org.valgorithms.rigmesh.peripherals.InputEventKind.POINTER_BUTTON, received[0].kind)
                assertEquals(0, received[0].code)
                assertTrue(received[0].pressed)
                assertEquals(0, received[1].code)
                assertFalse(received[1].pressed)
                assertEquals(0, received[2].code)
                assertFalse(received[2].pressed)
                assertEquals(1, received[3].code)
                assertTrue(received[3].pressed)
                assertEquals(1, received[4].code)
                assertFalse(received[4].pressed)
                assertEquals(1, received[5].code)
                assertFalse(received[5].pressed)
            }
        } finally {
            server.close()
        }
    }

    @Test
    fun annexBParserExtractsSpsPpsAndKeyframes() {
        val sps = byteArrayOf(0x67, 0x42, 0xC0.toByte(), 0x14, 0x95.toByte())
        val pps = byteArrayOf(0x68, 0xCE.toByte(), 0x3C, 0x80.toByte())
        val idr = byteArrayOf(0x65, 0x88.toByte(), 0x84.toByte(), 0x00)
        val pSlice = byteArrayOf(0x41, 0x9A.toByte(), 0x24)

        val keyAu = byteArrayOf(0, 0, 0, 1) + sps +
            byteArrayOf(0, 0, 1) + pps +
            byteArrayOf(0, 0, 0, 1) + idr
        val nals = org.valgorithms.rigmesh.stream.AnnexBParser.splitNalUnits(keyAu)
        assertEquals(3, nals.size)
        assertEquals(7, org.valgorithms.rigmesh.stream.AnnexBParser.h264NalType(nals[0]))
        assertEquals(8, org.valgorithms.rigmesh.stream.AnnexBParser.h264NalType(nals[1]))
        assertEquals(5, org.valgorithms.rigmesh.stream.AnnexBParser.h264NalType(nals[2]))

        val spsPps = org.valgorithms.rigmesh.stream.AnnexBParser.extractH264SpsPps(keyAu)
        assertTrue(spsPps != null)
        assertArrayEquals(byteArrayOf(0, 0, 0, 1) + sps, spsPps!!.first)
        assertArrayEquals(byteArrayOf(0, 0, 0, 1) + pps, spsPps.second)
        assertTrue(org.valgorithms.rigmesh.stream.AnnexBParser.containsH264Keyframe(keyAu))

        val pAu = byteArrayOf(0, 0, 0, 1) + pSlice
        assertFalse(org.valgorithms.rigmesh.stream.AnnexBParser.containsH264Keyframe(pAu))
        assertEquals(null, org.valgorithms.rigmesh.stream.AnnexBParser.extractH264SpsPps(pAu))
    }

    @Test
    fun fullDuplexBackgroundUdpReceiverStreamsVideoWhileSendingHidAndRpcs() {
        val clientId = DeviceIdentity.generate()
        val serverId = DeviceIdentity.generate()
        val pairTrust = TrustStore().apply {
            trust(TrustedPeer(clientId.peerId, clientId.publicKey, "phone", setOf("observe", "stream_view", "input_pointer")))
            trust(TrustedPeer(serverId.peerId, serverId.publicKey, "pc", setOf("observe", "stream_view", "input_pointer")))
        }
        val receivedHid = mutableListOf<org.valgorithms.rigmesh.peripherals.HidEvent>()
        val server = org.valgorithms.rigmesh.wan.AndroidUdpLoopbackServer(
            identity = serverId,
            trustStore = pairTrust,
            handler = { frame, _ ->
                when (frame.header.optString("op")) {
                    "peripheral_status" -> Frame(JSONObject().put("ok", true).put("driver", "native-hid-bridge"))
                    else -> Frame(JSONObject().put("ok", true))
                }
            },
            datagramHandler = { bytes, _ ->
                receivedHid.add(org.valgorithms.rigmesh.peripherals.InputPacketCodec.decode(bytes))
            },
        )
        val port = server.start("127.0.0.1", 0)
        try {
            org.valgorithms.rigmesh.wan.AndroidUdpTransportClient("127.0.0.1", port, clientId, pairTrust).use { udp ->
                udp.connect()
                val stream = org.valgorithms.rigmesh.stream.StreamReceiverClient(udpClient = udp)
                val frames = mutableListOf<org.valgorithms.rigmesh.stream.EncodedMediaFrame>()
                val latch = java.util.concurrent.CountDownLatch(2)
                stream.onFrame { frame ->
                    synchronized(frames) { frames.add(frame) }
                    latch.countDown()
                }
                udp.startBackgroundReceiver()

                val videoPayload = ByteArray(2400) { i -> ((i * 13 + 7) and 0xFF).toByte() }
                val f1Frags = org.valgorithms.rigmesh.stream.MediaPacketCodec.fragment(
                    org.valgorithms.rigmesh.stream.EncodedMediaFrame(
                        org.valgorithms.rigmesh.stream.MediaTrack.VIDEO, 1L, 1000L, true, "h264", videoPayload
                    ),
                    1170,
                )
                val f2Frags = org.valgorithms.rigmesh.stream.MediaPacketCodec.fragment(
                    org.valgorithms.rigmesh.stream.EncodedMediaFrame(
                        org.valgorithms.rigmesh.stream.MediaTrack.VIDEO, 2L, 34000L, false, "h264", byteArrayOf(0, 0, 0, 1, 0x41, 1, 2, 3)
                    ),
                    1170,
                )
                f1Frags.forEach { assertTrue(server.sendDatagramToFirstPeer(it)) }

                val peripherals = org.valgorithms.rigmesh.peripherals.PeripheralRemoteClient(udpClient = udp)
                val mapper = org.valgorithms.rigmesh.peripherals.TouchGamepadMapper()
                peripherals.sendEvent(mapper.pointerMoveRel(25, -10), preferDatagram = true)
                val st = peripherals.status()
                assertEquals("native-hid-bridge", st.getString("driver"))

                f2Frags.forEach { assertTrue(server.sendDatagramToFirstPeer(it)) }
                assertTrue(latch.await(3, java.util.concurrent.TimeUnit.SECONDS))
                synchronized(frames) {
                    assertEquals(2, frames.size)
                    assertTrue(frames[0].isKeyframe)
                    assertArrayEquals(videoPayload, frames[0].payload)
                }

                val deadline = System.currentTimeMillis() + 1500L
                while (receivedHid.isEmpty() && System.currentTimeMillis() < deadline) {
                    Thread.sleep(10)
                }
                assertEquals(1, receivedHid.size)
                assertEquals(25, receivedHid[0].dx)
                assertEquals(-10, receivedHid[0].dy)
            }
        } finally {
            server.close()
        }
    }

    @Test
    fun videoViewportLayoutPreservesAspectRatioAndSupportsFill() {
        val fitLandscape = org.valgorithms.rigmesh.stream.VideoViewportLayout.computeSurfaceSize(
            containerWidth = 2400,
            containerHeight = 1080,
            videoWidth = 1280,
            videoHeight = 720,
            scaleMode = org.valgorithms.rigmesh.stream.VideoScaleMode.FIT,
        )
        assertEquals(org.valgorithms.rigmesh.stream.ViewportSize(1920, 1080), fitLandscape)

        val fitPortrait = org.valgorithms.rigmesh.stream.VideoViewportLayout.computeSurfaceSize(
            containerWidth = 1080,
            containerHeight = 2400,
            videoWidth = 1280,
            videoHeight = 720,
            scaleMode = org.valgorithms.rigmesh.stream.VideoScaleMode.FIT,
        )
        assertEquals(org.valgorithms.rigmesh.stream.ViewportSize(1080, 607), fitPortrait)

        val fillLandscape = org.valgorithms.rigmesh.stream.VideoViewportLayout.computeSurfaceSize(
            containerWidth = 2400,
            containerHeight = 1080,
            videoWidth = 1280,
            videoHeight = 720,
            scaleMode = org.valgorithms.rigmesh.stream.VideoScaleMode.FILL,
        )
        assertEquals(org.valgorithms.rigmesh.stream.ViewportSize(2400, 1080), fillLandscape)

        assertEquals(
            org.valgorithms.rigmesh.stream.ViewportSize(0, 0),
            org.valgorithms.rigmesh.stream.VideoViewportLayout.computeSurfaceSize(0, 1080, 1280, 720),
        )
        assertEquals(
            org.valgorithms.rigmesh.stream.ViewportSize(0, 0),
            org.valgorithms.rigmesh.stream.VideoViewportLayout.computeSurfaceSize(1920, -5, 1280, 720),
        )
        assertEquals(
            org.valgorithms.rigmesh.stream.ViewportSize(2400, 1080),
            org.valgorithms.rigmesh.stream.VideoViewportLayout.computeSurfaceSize(2400, 1080, 0, 720),
        )
    }

    @Test
    fun touchGestureClassifierDistinguishesSingleTapTwoFingerTapAndDrag() {
        assertEquals(
            org.valgorithms.rigmesh.stream.TouchTapAction.LEFT_CLICK,
            org.valgorithms.rigmesh.stream.TouchGestureClassifier.classifyTap(1, 5f, 120L),
        )
        assertEquals(
            org.valgorithms.rigmesh.stream.TouchTapAction.RIGHT_CLICK,
            org.valgorithms.rigmesh.stream.TouchGestureClassifier.classifyTap(2, 12f, 200L),
        )
        assertEquals(
            org.valgorithms.rigmesh.stream.TouchTapAction.NONE,
            org.valgorithms.rigmesh.stream.TouchGestureClassifier.classifyTap(1, 24f, 120L),
        )
        assertEquals(
            org.valgorithms.rigmesh.stream.TouchTapAction.NONE,
            org.valgorithms.rigmesh.stream.TouchGestureClassifier.classifyTap(1, 5f, 300L),
        )
        assertEquals(
            org.valgorithms.rigmesh.stream.TouchTapAction.NONE,
            org.valgorithms.rigmesh.stream.TouchGestureClassifier.classifyTap(2, 35f, 200L),
        )
        assertEquals(
            org.valgorithms.rigmesh.stream.TouchTapAction.NONE,
            org.valgorithms.rigmesh.stream.TouchGestureClassifier.classifyTap(2, 10f, 350L),
        )
        assertEquals(
            org.valgorithms.rigmesh.stream.TouchTapAction.NONE,
            org.valgorithms.rigmesh.stream.TouchGestureClassifier.classifyTap(3, 4f, 100L),
        )
    }

    @Test
    fun screenCaptureGeometryComputesEvenDivisibleBy16Dimensions() {
        val portrait = org.valgorithms.rigmesh.stream.ScreenCaptureGeometry.computeEncodedSize(1080, 2400, 1280)
        assertEquals(0, portrait.width % 16)
        assertEquals(0, portrait.height % 16)
        assertTrue(portrait.height <= 1280)
        assertTrue(portrait.width < portrait.height)

        val landscape = org.valgorithms.rigmesh.stream.ScreenCaptureGeometry.computeEncodedSize(2400, 1080, 1280)
        assertEquals(0, landscape.width % 16)
        assertEquals(0, landscape.height % 16)
        assertEquals(1280, landscape.width)
        assertTrue(landscape.width > landscape.height)

        val small = org.valgorithms.rigmesh.stream.ScreenCaptureGeometry.computeEncodedSize(640, 360, 1280)
        assertEquals(org.valgorithms.rigmesh.stream.CaptureSize(640, 352), small)

        val fallback = org.valgorithms.rigmesh.stream.ScreenCaptureGeometry.computeEncodedSize(0, -1, 1280)
        assertEquals(org.valgorithms.rigmesh.stream.CaptureSize(720, 1280), fallback)
    }

    @Test
    fun androidTouchGestureTranslatorMapsAbsTapsSwipesWheelAndNavKeys() {
        var clock = 1000L
        val translator = org.valgorithms.rigmesh.peripherals.AndroidTouchGestureTranslator(
            screenWidthProvider = { 1080 },
            screenHeightProvider = { 2400 },
            clockMsProvider = { clock },
        )

        translator.translate(
            org.valgorithms.rigmesh.peripherals.HidEvent(
                seq = 1,
                timestampUs = 1,
                kind = org.valgorithms.rigmesh.peripherals.InputEventKind.POINTER_MOVE_ABS,
                dx = 32767,
                dy = 32767,
            )
        )
        assertEquals(
            null,
            translator.translate(
                org.valgorithms.rigmesh.peripherals.HidEvent(
                    seq = 2,
                    timestampUs = 2,
                    kind = org.valgorithms.rigmesh.peripherals.InputEventKind.POINTER_BUTTON,
                    code = 0,
                    pressed = true,
                )
            ),
        )
        clock = 1120L
        translator.translate(
            org.valgorithms.rigmesh.peripherals.HidEvent(
                seq = 3,
                timestampUs = 3,
                kind = org.valgorithms.rigmesh.peripherals.InputEventKind.POINTER_MOVE_ABS,
                dx = 32767,
                dy = 16384,
            )
        )
        val swipe = translator.translate(
            org.valgorithms.rigmesh.peripherals.HidEvent(
                seq = 4,
                timestampUs = 4,
                kind = org.valgorithms.rigmesh.peripherals.InputEventKind.POINTER_BUTTON,
                code = 0,
                pressed = false,
            )
        ) as org.valgorithms.rigmesh.peripherals.TranslatedAndroidAction.TouchStroke
        assertEquals(120L, swipe.durationMs)
        assertTrue(swipe.points.size >= 2)
        assertTrue(swipe.points.last().y < swipe.points.first().y)

        val scroll = translator.translate(
            org.valgorithms.rigmesh.peripherals.HidEvent(
                seq = 5,
                timestampUs = 5,
                kind = org.valgorithms.rigmesh.peripherals.InputEventKind.POINTER_WHEEL,
                wheelY = -1,
            )
        ) as org.valgorithms.rigmesh.peripherals.TranslatedAndroidAction.TouchStroke
        assertEquals(220L, scroll.durationMs)
        assertTrue(scroll.points[1].y < scroll.points[0].y)

        val rightBack = translator.translate(
            org.valgorithms.rigmesh.peripherals.HidEvent(
                seq = 6,
                timestampUs = 6,
                kind = org.valgorithms.rigmesh.peripherals.InputEventKind.POINTER_BUTTON,
                code = 1,
                pressed = true,
            )
        ) as org.valgorithms.rigmesh.peripherals.TranslatedAndroidAction.GlobalNav
        assertEquals(org.valgorithms.rigmesh.peripherals.AndroidGlobalAction.BACK, rightBack.action)

        val homeKey = translator.translate(
            org.valgorithms.rigmesh.peripherals.HidEvent(
                seq = 7,
                timestampUs = 7,
                kind = org.valgorithms.rigmesh.peripherals.InputEventKind.KEY_DOWN,
                code = 0x4A,
                pressed = true,
            )
        ) as org.valgorithms.rigmesh.peripherals.TranslatedAndroidAction.GlobalNav
        assertEquals(org.valgorithms.rigmesh.peripherals.AndroidGlobalAction.HOME, homeKey.action)

        val recentsKey = translator.translate(
            org.valgorithms.rigmesh.peripherals.HidEvent(
                seq = 8,
                timestampUs = 8,
                kind = org.valgorithms.rigmesh.peripherals.InputEventKind.KEY_DOWN,
                code = 0x65,
                pressed = true,
            )
        ) as org.valgorithms.rigmesh.peripherals.TranslatedAndroidAction.GlobalNav
        assertEquals(org.valgorithms.rigmesh.peripherals.AndroidGlobalAction.RECENTS, recentsKey.action)
    }

    @Test
    fun androidHostSessionControllerStreamsRmmsFramesAndEnforcesInputLease() {
        val pcId = DeviceIdentity.generate()
        val rogueId = DeviceIdentity.generate()
        val trust = TrustStore().apply {
            trust(TrustedPeer(pcId.peerId, pcId.publicKey, "pc", setOf("observe", "stream_view", "input_pointer")))
        }
        val actions = mutableListOf<org.valgorithms.rigmesh.peripherals.TranslatedAndroidAction>()
        var keyframeRequests = 0
        val translator = org.valgorithms.rigmesh.peripherals.AndroidTouchGestureTranslator(
            screenWidthProvider = { 1080 },
            screenHeightProvider = { 2400 },
        )
        val controller = org.valgorithms.rigmesh.service.AndroidHostSessionController(
            localPeerId = "peer_android_host",
            trustStoreProvider = { trust },
            videoWidthProvider = { 720 },
            videoHeightProvider = { 1280 },
            isInputLiveProvider = { true },
            gestureTranslator = translator,
            onAction = { actions.add(it) },
            onRequestKeyFrame = { keyframeRequests++ },
        )

        val rogueOpen = controller.handleFrame(Frame(JSONObject().put("op", "stream_open")), rogueId.peerId)
        assertFalse(rogueOpen.header.optBoolean("ok", true))

        val tapDatagram = org.valgorithms.rigmesh.peripherals.InputPacketCodec.encode(
            org.valgorithms.rigmesh.peripherals.HidEvent(
                seq = 1,
                timestampUs = 10,
                kind = org.valgorithms.rigmesh.peripherals.InputEventKind.POINTER_BUTTON,
                code = 1,
                pressed = true,
            )
        )
        assertFalse(controller.handleDatagram(tapDatagram, pcId.peerId))
        assertTrue(actions.isEmpty())

        val openReply = controller.handleFrame(Frame(JSONObject().put("op", "stream_open")), pcId.peerId)
        assertTrue(openReply.header.getBoolean("ok"))
        assertEquals(1, keyframeRequests)
        val sessionId = openReply.header.getJSONObject("session").getString("session_id")
        assertTrue(controller.activeStreamPeerIds().contains(pcId.peerId))

        val sentFrags = mutableListOf<ByteArray>()
        val payload = ByteArray(1800) { i -> (i and 0xFF).toByte() }
        val sentCount = controller.broadcastVideoFrame(
            org.valgorithms.rigmesh.stream.EncodedMediaFrame(
                track = org.valgorithms.rigmesh.stream.MediaTrack.VIDEO,
                frameId = 1L,
                ptsUs = 5000L,
                isKeyframe = true,
                codec = "h264",
                payload = payload,
                width = 720,
                height = 1280,
            )
        ) { peerId, bytes ->
            if (peerId == pcId.peerId) {
                sentFrags.add(bytes)
                true
            } else {
                false
            }
        }
        assertEquals(2, sentCount)
        val reassembler = org.valgorithms.rigmesh.stream.FrameReassembler()
        var decoded: org.valgorithms.rigmesh.stream.EncodedMediaFrame? = null
        for (frag in sentFrags) {
            decoded = reassembler.ingest(frag, "h264", "opus") ?: decoded
        }
        assertTrue(decoded != null)
        assertArrayEquals(payload, decoded!!.payload)

        val leaseReply = controller.handleFrame(
            Frame(JSONObject().put("op", "peripheral_lease_acquire").put("scopes", org.json.JSONArray(listOf("input_pointer")))),
            pcId.peerId,
        )
        assertTrue(leaseReply.header.getBoolean("ok"))
        val statusReply = controller.handleFrame(Frame(JSONObject().put("op", "peripheral_status")), pcId.peerId)
        assertEquals("android-accessibility", statusReply.header.getString("driver"))
        assertTrue(statusReply.header.getBoolean("live_input"))

        assertTrue(controller.handleDatagram(tapDatagram, pcId.peerId))
        assertEquals(1, actions.size)
        val navDatagram = org.valgorithms.rigmesh.peripherals.InputPacketCodec.encode(
            org.valgorithms.rigmesh.peripherals.HidEvent(
                seq = 2,
                timestampUs = 20,
                kind = org.valgorithms.rigmesh.peripherals.InputEventKind.KEY_DOWN,
                code = 0x4A,
                pressed = true,
            )
        )
        assertTrue(controller.handleDatagram(navDatagram, pcId.peerId))
        assertEquals(2, actions.size)

        controller.handleFrame(Frame(JSONObject().put("op", "stream_close").put("session_id", sessionId)), pcId.peerId)
        assertTrue(controller.activeStreamPeerIds().isEmpty())
    }

    @Test
    fun githubApkUpdaterReusesVerifiedCacheAndCleansOldApks() {
        val dir = java.nio.file.Files.createTempDirectory("rigmesh-apk-cache-").toFile()
        try {
            val goodApk = File(dir, "rigmesh-android-v0.9.0-release.apk")
            goodApk.writeBytes("signed-release-bytes".toByteArray())
            val sha = MessageDigest.getInstance("SHA-256").digest(goodApk.readBytes()).joinToString("") { "%02x".format(it) }
            val oldApk = File(dir, "rigmesh-android-v0.8.0-release.apk").apply { writeBytes("old".toByteArray()) }
            val partFile = File(dir, "rigmesh-android-v0.9.0-release.apk.part").apply { writeBytes("partial".toByteArray()) }
            val rel = org.valgorithms.rigmesh.updater.ApkReleaseInfo(
                repository = GitHubApkUpdater.DEFAULT_REPO,
                tagName = "v0.9.0",
                version = "0.9.0",
                apkName = goodApk.name,
                apkUrl = "https://example.invalid/app.apk",
                sha256 = sha,
                releaseUrl = null,
            )

            val hit = GitHubApkUpdater.cachedVerifiedApk(dir, rel)
            assertTrue(hit != null && hit.absolutePath == goodApk.absolutePath)

            GitHubApkUpdater.cleanupOldApks(dir, goodApk.name)
            assertTrue(goodApk.exists())
            assertFalse(oldApk.exists())
            assertFalse(partFile.exists())

            goodApk.writeBytes("corrupted".toByteArray())
            assertEquals(null, GitHubApkUpdater.cachedVerifiedApk(dir, rel))
            assertFalse(goodApk.exists())

            val unsignedCheck = org.valgorithms.rigmesh.updater.ApkUpdateCheck(
                currentVersion = "0.8.0",
                latestVersion = "0.9.0",
                updateAvailable = true,
                release = rel.copy(apkName = "rigmesh-android-v0.9.0-unsigned.apk"),
                message = "Update available",
            )
            assertEquals(null, GitHubApkUpdater.isInstallableSignedRelease(unsignedCheck))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun autoUpdateCoordinatorThrottlesAndDefersWhileStreaming() {
        val coord = org.valgorithms.rigmesh.updater.AutoUpdateCoordinator
        assertTrue(coord.shouldPollNow(nowMs = 1000L, lastCheckMs = 0L, minIntervalMs = 120_000L))
        assertFalse(coord.shouldPollNow(nowMs = 60_000L, lastCheckMs = 10_000L, minIntervalMs = 120_000L))
        assertTrue(coord.shouldPollNow(nowMs = 130_000L, lastCheckMs = 10_000L, minIntervalMs = 120_000L))

        assertTrue(coord.shouldLaunchInstallerNow(true, false, false, "v0.9.0", null))
        assertFalse(coord.shouldLaunchInstallerNow(false, false, false, "v0.9.0", null))
        assertFalse(coord.shouldLaunchInstallerNow(true, true, false, "v0.9.0", null))
        assertFalse(coord.shouldLaunchInstallerNow(true, false, true, "v0.9.0", null))
        assertFalse(coord.shouldLaunchInstallerNow(true, false, false, "v0.9.0", "v0.9.0"))
        assertTrue(coord.shouldLaunchInstallerNow(true, false, false, "v0.9.1", "v0.9.0"))
    }

    @Test
    fun workerServerTriggerUpdateRpcRequiresTrustedPeer() {
        val serverId = DeviceIdentity.generate()
        val clientId = DeviceIdentity.generate()
        val rogueId = DeviceIdentity.generate()
        val serverTrust = TrustStore().apply {
            trust(TrustedPeer(clientId.peerId, clientId.publicKey, "pc", setOf("observe")))
        }
        val clientTrust = TrustStore().apply {
            trust(TrustedPeer(serverId.peerId, serverId.publicKey, "phone", setOf("observe")))
        }
        var triggered = 0
        val server = AndroidWorkerServer(
            identity = serverId,
            trustStore = serverTrust,
            inventoryProvider = { JSONObject().put("os_env", "android") },
            updateTriggerHandler = {
                triggered++
                JSONObject().put("ok", true).put("action", "update_check_started")
            },
        )
        val port = server.start("127.0.0.1", 0)
        try {
            val reply = AndroidPoolClient(clientId, clientTrust).request("127.0.0.1", port, "trigger_update")
            assertTrue(reply.header.getBoolean("ok"))
            assertEquals("update_check_started", reply.header.getString("action"))
            assertEquals(1, triggered)

            try {
                AndroidPoolClient(rogueId, clientTrust).request("127.0.0.1", port, "trigger_update")
                fail("Untrusted peer must be rejected")
            } catch (_: SecurityException) {
            }
            assertEquals(1, triggered)
        } finally {
            server.stop()
        }
    }

    @Test
    fun mediaPacketSkipCrcLutAndSingleAllocReassemblerWork() {
        val sample = "hello-rigmesh-crc-check".toByteArray(StandardCharsets.UTF_8)
        // Verify CRC-16/CCITT (poly 0x1021, init 0xFFFF) matches classic reference value for "123456789" -> 0x29B1
        assertEquals(0x29B1, org.valgorithms.rigmesh.stream.MediaPacketCodec.crc16Ccitt("123456789".toByteArray(StandardCharsets.US_ASCII)))
        assertEquals(
            org.valgorithms.rigmesh.stream.MediaPacketCodec.crc16Ccitt(sample),
            org.valgorithms.rigmesh.stream.MediaPacketCodec.crc16Ccitt(ByteArray(4) + sample + ByteArray(3), 4, sample.size),
        )

        val payload = ByteArray(5000) { i -> ((i * 31 + 7) and 0xFF).toByte() }
        val frame = org.valgorithms.rigmesh.stream.EncodedMediaFrame(
            org.valgorithms.rigmesh.stream.MediaTrack.VIDEO,
            42L,
            987654L,
            true,
            "h264",
            payload,
            1920,
            1080,
        )
        val skipFrags = org.valgorithms.rigmesh.stream.MediaPacketCodec.fragment(frame, 1400, skipCrc = true)
        assertEquals(4, skipFrags.size)
        for (pkt in skipFrags) {
            val flags = pkt[6].toInt() and 0xFF
            assertTrue((flags and org.valgorithms.rigmesh.stream.MediaPacketCodec.FLAG_AEAD_AUTHENTICATED) != 0)
            assertEquals(0, pkt[28].toInt())
            assertEquals(0, pkt[29].toInt())
        }

        // Feed out-of-order into flat-array FrameReassembler
        val reasm = org.valgorithms.rigmesh.stream.FrameReassembler()
        var completed: org.valgorithms.rigmesh.stream.EncodedMediaFrame? = null
        for (pkt in skipFrags.reversed()) {
            val res = reasm.ingest(pkt, "h264")
            if (res != null) completed = res
        }
        assertNotNull(completed)
        assertEquals(42L, completed!!.frameId)
        assertArrayEquals(payload, completed.payload)

        // Single-pass AnnexB header scan finds SPS/PPS/IDR without copying P-slices
        val sps = byteArrayOf(0, 0, 0, 1, 0x67, 0x42, 0xC0.toByte(), 0x1F)
        val pps = byteArrayOf(0, 0, 0, 1, 0x68, 0xCE.toByte(), 0x3C, 0x80.toByte())
        val idr = byteArrayOf(0, 0, 0, 1, 0x65, 0x88.toByte(), 0x11, 0x22)
        val scanIdr = org.valgorithms.rigmesh.stream.AnnexBParser.scanH264Header(sps + pps + idr)
        assertTrue(scanIdr.hasKeyframe)
        assertArrayEquals(sps, scanIdr.sps)
        assertArrayEquals(pps, scanIdr.pps)
        val scanP = org.valgorithms.rigmesh.stream.AnnexBParser.scanH264Header(byteArrayOf(0, 0, 0, 1, 0x41, 0x9A.toByte(), 0x55))
        assertFalse(scanP.hasKeyframe)
        assertNull(scanP.sps)
        assertNull(scanP.pps)
    }

    @Test
    fun hostSessionNegotiatesSkipCrcAndMtuAndBatchSendsOverUdp() {
        val hostId = DeviceIdentity.generate()
        val peerId = DeviceIdentity.generate()
        val trust = TrustStore().apply {
            trust(TrustedPeer(peerId.peerId, peerId.publicKey, "pc", setOf("stream_view")))
        }
        val controller = org.valgorithms.rigmesh.service.AndroidHostSessionController(
            localPeerId = hostId.peerId,
            trustStoreProvider = { trust },
            videoWidthProvider = { 1280 },
            videoHeightProvider = { 720 },
            isInputLiveProvider = { false },
            gestureTranslator = org.valgorithms.rigmesh.peripherals.AndroidTouchGestureTranslator({ 1280 }, { 720 }),
            onAction = {},
            onRequestKeyFrame = {},
        )
        val openReply = controller.handleFrame(
            Frame(
                JSONObject()
                    .put("op", "stream_open")
                    .put("application_id", "android-screen")
                    .put("rmms_skip_crc", true)
                    .put("max_fragment_payload", 1400),
            ),
            peerId.peerId,
        )
        assertTrue(openReply.header.getBoolean("ok"))

        val frame = org.valgorithms.rigmesh.stream.EncodedMediaFrame(
            org.valgorithms.rigmesh.stream.MediaTrack.VIDEO,
            1L,
            1000L,
            true,
            "h264",
            ByteArray(3000) { 0x42 },
            1280,
            720,
        )
        val capturedFrags = mutableListOf<ByteArray>()
        val sent = controller.broadcastVideoFrameBatch(frame) { _, frags ->
            capturedFrags.addAll(frags)
            frags.size
        }
        assertEquals(3, sent)
        assertEquals(3, capturedFrags.size)
        assertTrue((capturedFrags[0][6].toInt() and org.valgorithms.rigmesh.stream.MediaPacketCodec.FLAG_AEAD_AUTHENTICATED) != 0)
        assertTrue(capturedFrags[0].size <= 1430)

        // Also exercise AndroidUdpLoopbackServer::sendDatagramsToPeer()
        val server = org.valgorithms.rigmesh.wan.AndroidUdpLoopbackServer(
            identity = hostId,
            trustStore = trust,
            handler = { f, pid -> controller.handleFrame(f, pid) },
        )
        val port = server.start("127.0.0.1", 0)
        val clientTrust = TrustStore().apply {
            trust(TrustedPeer(hostId.peerId, hostId.publicKey, "phone", setOf("stream_view")))
        }
        try {
            org.valgorithms.rigmesh.wan.AndroidUdpTransportClient("127.0.0.1", port, peerId, clientTrust).use { udp ->
                udp.connect()
                val batchSent = server.sendDatagramsToPeer(peerId.peerId, capturedFrags)
                assertEquals(3, batchSent)
                val received = mutableListOf<ByteArray>()
                repeat(3) {
                    udp.receiveDatagram(1500)?.let { received.add(it) }
                }
                assertEquals(3, received.size)
            }
        } finally {
            server.close()
        }
    }

    @Test
    fun imaAdpcmDecoderMatchesNativeVector() {
        val encoded = byteArrayOf(0, 0, 0, 0, 0, 0, 0, 0, 0, -9, -9, -9, -9, -9, -9, 127)
        val expectedPcm = shortArrayOf(0, 0, 11, -11, 41, -41, 104, -104, 240, -240, 533, -533, 1164, -1164, -193, 193)
        val decoded = org.valgorithms.rigmesh.stream.ImaAdpcmDecoder.decodeStereoBlock(encoded)
        assertNotNull(decoded)
        assertEquals(expectedPcm.size, decoded!!.size)
        for (i in expectedPcm.indices) {
            assertEquals("sample $i", expectedPcm[i], decoded[i])
        }
        assertNull(org.valgorithms.rigmesh.stream.ImaAdpcmDecoder.decodeStereoBlock(byteArrayOf(1, 2, 3)))
    }

    @Test
    fun acquireViewerInputLeaseFallsBackWhenHostRejectsKeyboardScope() {
        val hostId = DeviceIdentity.generate()
        val clientId = DeviceIdentity.generate()
        val hostTrust = TrustStore().apply {
            trust(TrustedPeer(clientId.peerId, clientId.publicKey, "phone", setOf("input_pointer", "input_gamepad")))
        }
        val clientTrust = TrustStore().apply {
            trust(TrustedPeer(hostId.peerId, hostId.publicKey, "legacy-pc", setOf("input_pointer", "input_gamepad")))
        }

        val requestedScopes = mutableListOf<List<String>>()
        val server = org.valgorithms.rigmesh.wan.AndroidUdpLoopbackServer(
            identity = hostId,
            trustStore = hostTrust,
            handler = { frame, _ ->
                if (frame.header.optString("op") == "peripheral_lease_acquire") {
                    val arr = frame.header.getJSONArray("scopes")
                    val scopes = (0 until arr.length()).map { arr.getString(it) }
                    requestedScopes.add(scopes)
                    if (scopes.contains("input_keyboard")) {
                        Frame(org.json.JSONObject().put("ok", false).put("error", "unauthorized scope: input_keyboard"))
                    } else {
                        Frame(
                            org.json.JSONObject()
                                .put("ok", true)
                                .put(
                                    "lease",
                                    org.json.JSONObject()
                                        .put("lease_id", "lease_legacy_1")
                                        .put("granted_scopes", org.json.JSONArray(scopes)),
                                ),
                        )
                    }
                } else {
                    Frame(org.json.JSONObject().put("ok", false).put("error", "unexpected op"))
                }
            },
        )
        val port = server.start("127.0.0.1", 0)
        try {
            org.valgorithms.rigmesh.wan.AndroidUdpTransportClient("127.0.0.1", port, clientId, clientTrust).use { udp ->
                udp.connect()
                val peripherals = org.valgorithms.rigmesh.peripherals.PeripheralRemoteClient(udpClient = udp)
                val lease = peripherals.acquireViewerInputLease()
                assertEquals("lease_legacy_1", lease.getString("lease_id"))
                assertEquals(2, requestedScopes.size)
                assertEquals(listOf("input_pointer", "input_keyboard", "input_gamepad"), requestedScopes[0])
                assertEquals(listOf("input_pointer", "input_gamepad"), requestedScopes[1])
            }
        } finally {
            server.close()
        }
    }
}
