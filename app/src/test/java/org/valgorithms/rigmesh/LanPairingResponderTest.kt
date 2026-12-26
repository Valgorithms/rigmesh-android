package org.valgorithms.rigmesh

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.valgorithms.rigmesh.security.DeviceIdentity
import org.valgorithms.rigmesh.security.PairingManager
import org.valgorithms.rigmesh.security.PersistentNodeStore
import org.valgorithms.rigmesh.security.TrustStore
import org.valgorithms.rigmesh.security.TrustedPeer
import org.valgorithms.rigmesh.wan.LanPairingClient
import org.valgorithms.rigmesh.wan.LanPairingCrypto
import org.valgorithms.rigmesh.wan.LanPairingResponder
import org.valgorithms.rigmesh.wan.LanPairingWindowStatus
import java.nio.file.Files
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

class LanPairingResponderTest {

    @Test
    fun defaultAndroidScopesIncludeKeyboardPointerAndGamepad() {
        assertTrue(LanPairingClient.DEFAULT_ANDROID_SCOPES.contains("input_keyboard"))
        assertTrue(LanPairingClient.DEFAULT_ANDROID_SCOPES.contains("input_pointer"))
        assertTrue(LanPairingClient.DEFAULT_ANDROID_SCOPES.contains("input_gamepad"))
        assertTrue(LanPairingCrypto.DEFAULT_HOST_SCOPES.contains("input_keyboard"))

        val identity = DeviceIdentity.generate()
        val offer = PairingManager.createPairingOffer(
            identity = identity,
            label = "android-phone",
            scopes = LanPairingClient.DEFAULT_ANDROID_SCOPES,
        )
        val arr = offer.getJSONArray("scopes")
        val offerScopes = (0 until arr.length()).map { arr.getString(it) }.toSet()
        assertTrue(offerScopes.contains("input_keyboard"))
        assertTrue(offerScopes.contains("input_pointer"))
        assertTrue(offerScopes.contains("input_gamepad"))
    }

    @Test
    fun generateAndFormatPinProduceSixDigits() {
        val rng = SecureRandom()
        repeat(20) {
            val pin = LanPairingCrypto.generatePin(rng)
            assertEquals(6, pin.length)
            assertTrue(pin.all { it in '0'..'9' })
            val formatted = LanPairingCrypto.formatPin(pin)
            assertEquals(7, formatted.length)
            assertEquals(' ', formatted[3])
            assertEquals(pin, LanPairingCrypto.normalizePin(formatted))
        }
    }

    @Test
    fun androidResponderDiscoversDynamicPortSanitizedLabelAndSelfFilters() {
        val hostId = DeviceIdentity.generate()
        val clientId = DeviceIdentity.generate()
        val portRef = AtomicInteger(45120)
        val responder = LanPairingResponder(
            identity = hostId,
            trustStoreProvider = { TrustStore() },
            label = "pixel|phone\nnode",
            osEnv = "android",
            servicePortProvider = { portRef.get() },
        )
        val discPort = responder.start("127.0.0.1", 0)
        try {
            val closed = LanPairingClient.discover(
                identity = clientId,
                discoveryPort = discPort,
                timeoutMs = 400,
                explicitTargets = listOf("127.0.0.1"),
            )
            assertEquals(1, closed.size)
            assertEquals("android", closed[0].osEnv)
            assertEquals("pixel-phone-node", closed[0].label)
            assertEquals(45120, closed[0].servicePort)
            assertFalse(closed[0].pairingOpen)

            // Dynamic service port updates reflected in announce.
            portRef.set(45200)
            val window = responder.openPairingWindow(ttlSeconds = 120L)
            assertTrue(window.open)
            assertNotNull(window.formattedPin)
            assertEquals(5, window.attemptsLeft)

            val open = LanPairingClient.discover(
                identity = clientId,
                discoveryPort = discPort,
                timeoutMs = 400,
                explicitTargets = listOf("127.0.0.1"),
            )
            assertEquals(1, open.size)
            assertEquals(45200, open[0].servicePort)
            assertTrue(open[0].pairingOpen)
            assertTrue(open[0].pairingExpiresInSec in 1..120)

            // Self-probe is ignored by responder.
            val selfProbe = LanPairingCrypto.encodePacket(
                LanPairingCrypto.buildDiscoverProbe(hostId, "self", "android", Base64.getEncoder().encodeToString(ByteArray(16) { 1 }))
            )
            assertNull(responder.handlePacket(selfProbe, selfProbe.size, "127.0.0.1"))

            // Closing window immediately flips pairingOpen back to false.
            val afterClose = responder.closePairingWindow()
            assertFalse(afterClose.open)
            assertNull(afterClose.formattedPin)
            assertFalse(responder.isPairingOpen())
        } finally {
            responder.close()
        }
    }

    @Test
    fun androidResponderPairsPersistsTrustAndFiresCallbacks() {
        val tempDir = Files.createTempDirectory("rigmesh-android-responder-").toFile()
        try {
            val hostStore = PersistentNodeStore(tempDir)
            val hostId = hostStore.loadOrCreateIdentity()
            val clientId = DeviceIdentity.generate()
            val clientTrust = TrustStore()
            val pairedPeerRef = AtomicReference<TrustedPeer?>(null)
            val pairedEndpointRef = AtomicReference<String?>(null)
            val windowEvents = mutableListOf<LanPairingWindowStatus>()

            val responder = LanPairingResponder(
                identity = hostId,
                trustStoreProvider = { hostStore.loadTrustStore() },
                label = "android-phone",
                osEnv = "android",
                servicePortProvider = { 45120 },
                offeredScopes = LanPairingCrypto.DEFAULT_HOST_SCOPES,
                onPeerPaired = { peer, endpoint ->
                    val trust = hostStore.loadTrustStore()
                    trust.trust(peer)
                    hostStore.saveTrustStore(trust)
                    if (!endpoint.isNullOrBlank()) {
                        hostStore.savePeerEndpoint(peer.peerId, endpoint)
                    }
                    pairedPeerRef.set(peer)
                    pairedEndpointRef.set(endpoint)
                },
                onWindowChanged = { status ->
                    synchronized(windowEvents) {
                        windowEvents.add(status)
                    }
                },
            )
            val discPort = responder.start("127.0.0.1", 0)
            try {
                val window = responder.openPairingWindow(pin = "739154", ttlSeconds = 120L)
                assertEquals("739 154", window.formattedPin)

                val result = LanPairingClient.pairWithPin(
                    identity = clientId,
                    trustStore = clientTrust,
                    localLabel = "desktop-pc",
                    targetHost = "127.0.0.1",
                    discoveryPort = discPort,
                    pin = "739 154",
                    expectedHostPeerId = hostId.peerId,
                    localServicePort = 45129,
                )
                assertEquals(hostId.peerId, result.peer.peerId)
                assertEquals("android", result.hostOsEnv)
                assertEquals("127.0.0.1:45120", result.hostEndpoint)
                assertEquals(LanPairingCrypto.DEFAULT_HOST_SCOPES.toSet(), result.peer.scopes)

                val savedPeer = pairedPeerRef.get()
                assertNotNull(savedPeer)
                assertEquals(clientId.peerId, savedPeer!!.peerId)
                assertEquals("127.0.0.1:45129", pairedEndpointRef.get())
                assertNotNull(hostStore.loadTrustStore().get(clientId.peerId))
                assertEquals("127.0.0.1:45129", hostStore.loadPeerEndpoints()[clientId.peerId])
                assertTrue(windowEvents.any { it.open })
            } finally {
                responder.close()
            }
            assertFalse(windowEvents.last().open)
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun responderRejectsClosedMalformedOversizedChallengesAndLocksOutAfterFiveWrongPins() {
        val hostId = DeviceIdentity.generate()
        val clientId = DeviceIdentity.generate()
        val windowEvents = mutableListOf<LanPairingWindowStatus>()
        val responder = LanPairingResponder(
            identity = hostId,
            trustStoreProvider = { TrustStore() },
            label = "android-phone",
            osEnv = "android",
            servicePortProvider = { 45120 },
            onWindowChanged = { status -> synchronized(windowEvents) { windowEvents.add(status) } },
        )

        // Closed pairing window rejects challenge.
        val closedReq = buildSignedChallengeReq(clientId, servicePort = 45120)
        val closedReply = LanPairingCrypto.decodePacket(responder.handlePacket(closedReq, closedReq.size, "127.0.0.1")!!)!!
        assertEquals("pair_error", closedReply.getString("type"))
        assertEquals("pairing_closed", closedReply.getString("error"))

        responder.openPairingWindow(pin = "246810", ttlSeconds = 120L, maxAttempts = 5)

        // Invalid key length, nonce length, and out-of-range port are rejected.
        val badPort = buildSignedChallengeReq(clientId, servicePort = 70000)
        val badPortReply = LanPairingCrypto.decodePacket(responder.handlePacket(badPort, badPort.size, "127.0.0.1")!!)!!
        assertEquals("invalid_signature", badPortReply.getString("error"))

        val badKey = JSONObject()
            .put("type", "pair_challenge_req")
            .put("client_peer_id", clientId.peerId)
            .put("client_public_key_b64", Base64.getEncoder().encodeToString(ByteArray(16)))
            .put("client_label", "bad")
            .put("client_os_env", "windows")
            .put("client_service_port", 45120)
            .put("client_scopes", JSONArray(listOf("observe")))
            .put("client_nonce_b64", Base64.getEncoder().encodeToString(ByteArray(16)))
            .put("sig_b64", Base64.getEncoder().encodeToString(ByteArray(64)))
        val badKeyBytes = LanPairingCrypto.encodePacket(badKey)
        val badKeyReply = LanPairingCrypto.decodePacket(responder.handlePacket(badKeyBytes, badKeyBytes.size, "127.0.0.1")!!)!!
        assertEquals("invalid_signature", badKeyReply.getString("error"))

        // Issuing MAX_PENDING_CHALLENGES + 1 evicts the oldest challenge.
        val challengeIds = mutableListOf<String>()
        repeat(LanPairingCrypto.MAX_PENDING_CHALLENGES + 1) {
            val req = buildSignedChallengeReq(clientId, servicePort = 45120)
            val resp = LanPairingCrypto.decodePacket(responder.handlePacket(req, req.size, "127.0.0.1")!!)!!
            assertEquals("pair_challenge_resp", resp.getString("type"))
            challengeIds.add(resp.getString("challenge_id"))
        }
        val staleConfirm = buildSignedConfirmReq(clientId, challengeIds.first(), ByteArray(32))
        val staleReply = LanPairingCrypto.decodePacket(responder.handlePacket(staleConfirm, staleConfirm.size, "127.0.0.1")!!)!!
        assertEquals("challenge_expired", staleReply.getString("error"))

        // 5 wrong PIN attempts lock out and close the window.
        val discPort = responder.start("127.0.0.1", 0)
        try {
            responder.openPairingWindow(pin = "246810", ttlSeconds = 120L, maxAttempts = 5)
            val freshTrust = TrustStore()
            for (i in 1..4) {
                try {
                    LanPairingClient.pairWithPin(clientId, freshTrust, targetHost = "127.0.0.1", discoveryPort = discPort, pin = "111111")
                    fail("Wrong PIN attempt $i must fail")
                } catch (e: SecurityException) {
                    assertTrue(e.message.orEmpty().contains("Wrong 6-digit PIN"))
                }
            }
            try {
                LanPairingClient.pairWithPin(clientId, freshTrust, targetHost = "127.0.0.1", discoveryPort = discPort, pin = "111111")
                fail("5th wrong PIN attempt must lock out")
            } catch (e: SecurityException) {
                assertTrue(e.message.orEmpty().contains("too many wrong PIN"))
            }
            assertFalse(responder.isPairingOpen())
            assertFalse(windowEvents.last().open)
        } finally {
            responder.close()
        }
    }

    private fun buildSignedChallengeReq(clientId: DeviceIdentity, servicePort: Int): ByteArray {
        val pubB64 = Base64.getEncoder().encodeToString(clientId.publicKey)
        val nonce = ByteArray(16).also { SecureRandom().nextBytes(it) }
        val nonceB64 = Base64.getEncoder().encodeToString(nonce)
        val scopes = listOf("compute", "observe")
        val tx = LanPairingCrypto.pairInitTranscript(
            clientPeerId = clientId.peerId,
            clientPublicKeyB64 = pubB64,
            clientLabel = "pc",
            clientOsEnv = "windows",
            clientServicePort = servicePort,
            clientScopes = scopes,
            clientNonceB64 = nonceB64,
        )
        return LanPairingCrypto.encodePacket(
            JSONObject()
                .put("type", "pair_challenge_req")
                .put("client_peer_id", clientId.peerId)
                .put("client_public_key_b64", pubB64)
                .put("client_label", "pc")
                .put("client_os_env", "windows")
                .put("client_service_port", servicePort)
                .put("client_scopes", JSONArray(scopes))
                .put("client_nonce_b64", nonceB64)
                .put("sig_b64", Base64.getEncoder().encodeToString(clientId.sign(tx)))
        )
    }

    private fun buildSignedConfirmReq(clientId: DeviceIdentity, challengeId: String, proof: ByteArray): ByteArray {
        val proofB64 = Base64.getEncoder().encodeToString(proof)
        val tx = LanPairingCrypto.pairConfirmTranscript(challengeId, clientId.peerId, proofB64)
        return LanPairingCrypto.encodePacket(
            JSONObject()
                .put("type", "pair_confirm_req")
                .put("challenge_id", challengeId)
                .put("client_peer_id", clientId.peerId)
                .put("client_proof_b64", proofB64)
                .put("sig_b64", Base64.getEncoder().encodeToString(clientId.sign(tx)))
        )
    }
}
