package org.valgorithms.rigmesh

import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.digests.Blake2bDigest
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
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
}
