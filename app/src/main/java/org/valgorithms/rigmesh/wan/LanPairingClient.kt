package org.valgorithms.rigmesh.wan

import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator
import org.bouncycastle.crypto.params.KeyParameter
import org.json.JSONArray
import org.json.JSONObject
import org.valgorithms.rigmesh.protocol.PrivacySanitizer
import org.valgorithms.rigmesh.security.DeviceIdentity
import org.valgorithms.rigmesh.security.DiscoveryPolicy
import org.valgorithms.rigmesh.security.PersistentNodeStore
import org.valgorithms.rigmesh.security.TrustStore
import org.valgorithms.rigmesh.security.TrustedPeer
import java.io.Closeable
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.SocketTimeoutException
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

data class DiscoveredLanPeer(
    val peerId: String,
    val publicKey: ByteArray,
    val label: String,
    val osEnv: String,
    val hostIp: String,
    val servicePort: Int,
    val discoveryPort: Int,
    val pairingOpen: Boolean,
    val pairingExpiresInSec: Int,
)

data class LanPairingResult(
    val peer: TrustedPeer,
    val hostEndpoint: String,
    val hostOsEnv: String,
)

data class LanPairingWindowStatus(
    val open: Boolean,
    val formattedPin: String?,
    val remainingSeconds: Int,
    val attemptsLeft: Int,
    val expiresAtUnix: Long,
)

/**
 * RMLP v1 wire protocol and crypto primitives matching PHP `LanPairingService` byte-for-byte.
 */
object LanPairingCrypto {
    const val DEFAULT_DISCOVERY_PORT = 45121
    const val WIRE_MAGIC = "RMLP"
    const val PROTOCOL_VERSION = 1
    const val MAX_PACKET_BYTES = 4096
    const val PBKDF2_ITERATIONS = 50_000
    const val MAX_PIN_ATTEMPTS = 5
    const val DEFAULT_WINDOW_SECONDS = 300L
    const val CHALLENGE_TTL_SECONDS = 30L
    const val MAX_PENDING_CHALLENGES = 16

    val DEFAULT_HOST_SCOPES: List<String> = listOf(
        "compute",
        "input_gamepad",
        "input_keyboard",
        "input_pointer",
        "observe",
        "stream_view",
    )

    private val PIN_DIGITS_REGEX = Regex("^[0-9]{6}$")

    fun generatePin(rng: SecureRandom = SecureRandom()): String =
        "%06d".format(rng.nextInt(1_000_000))

    fun normalizePin(pin: String): String {
        val clean = pin.replace(Regex("[\\s-]+"), "")
        require(PIN_DIGITS_REGEX.matches(clean)) { "PIN must be exactly 6 digits." }
        return clean
    }

    fun formatPin(pin: String): String {
        val digits = normalizePin(pin)
        return "${digits.substring(0, 3)} ${digits.substring(3, 6)}"
    }

    fun normalizeScopes(scopes: Collection<String>): List<String> =
        scopes.map { it.trim().lowercase() }
            .filter { it.isNotEmpty() }
            .distinct()
            .sorted()

    fun sanitizeWireLabel(label: String): String {
        val trimmed = label.trim()
        if (trimmed.isEmpty()) return "android-phone"
        val clean = PrivacySanitizer.sanitizeString(
            trimmed.replace('|', '-').replace('\r', '-').replace('\n', '-')
        )
        return clean.take(64)
    }

    fun encodePacket(message: JSONObject): ByteArray {
        val obj = JSONObject(message.toString()).put("v", PROTOCOL_VERSION)
        val packet = (WIRE_MAGIC + obj.toString()).toByteArray(StandardCharsets.UTF_8)
        require(packet.size <= MAX_PACKET_BYTES) { "RMLP packet exceeds maximum allowed size." }
        return packet
    }

    fun decodePacket(raw: ByteArray, length: Int = raw.size): JSONObject? {
        if (length <= 4 || length > MAX_PACKET_BYTES) return null
        val magic = String(raw, 0, 4, StandardCharsets.US_ASCII)
        if (magic != WIRE_MAGIC) return null
        return try {
            val body = String(raw, 4, length - 4, StandardCharsets.UTF_8)
            val obj = JSONObject(body)
            if (obj.optInt("v", 0) != PROTOCOL_VERSION || obj.optString("type", "").isEmpty()) {
                null
            } else {
                obj
            }
        } catch (_: Exception) {
            null
        }
    }

    fun announceTranscript(
        peerId: String,
        publicKeyB64: String,
        label: String,
        osEnv: String,
        servicePort: Int,
        pairingOpen: Boolean,
        nonceB64: String,
    ): ByteArray {
        val flag = if (pairingOpen) "1" else "0"
        return "RIGMESH-LAN-ANNOUNCE-V1|$peerId|$publicKeyB64|$label|$osEnv|$servicePort|$flag|$nonceB64"
            .toByteArray(StandardCharsets.UTF_8)
    }

    fun pairInitTranscript(
        clientPeerId: String,
        clientPublicKeyB64: String,
        clientLabel: String,
        clientOsEnv: String,
        clientServicePort: Int,
        clientScopes: Collection<String>,
        clientNonceB64: String,
    ): ByteArray {
        val scopeCsv = normalizeScopes(clientScopes).joinToString(",")
        return "RIGMESH-LAN-PAIR-INIT-V1|$clientPeerId|$clientPublicKeyB64|$clientLabel|$clientOsEnv|$clientServicePort|$scopeCsv|$clientNonceB64"
            .toByteArray(StandardCharsets.UTF_8)
    }

    fun pairChallengeTranscript(
        challengeId: String,
        hostPeerId: String,
        hostPublicKeyB64: String,
        hostLabel: String,
        hostOsEnv: String,
        hostServicePort: Int,
        hostScopes: Collection<String>,
        hostNonceB64: String,
        clientNonceB64: String,
    ): ByteArray {
        val scopeCsv = normalizeScopes(hostScopes).joinToString(",")
        return "RIGMESH-LAN-PAIR-CHALLENGE-V1|$challengeId|$hostPeerId|$hostPublicKeyB64|$hostLabel|$hostOsEnv|$hostServicePort|$scopeCsv|$hostNonceB64|$clientNonceB64"
            .toByteArray(StandardCharsets.UTF_8)
    }

    fun pairConfirmTranscript(
        challengeId: String,
        clientPeerId: String,
        clientProofB64: String,
    ): ByteArray = "RIGMESH-LAN-PAIR-CONFIRM-V1|$challengeId|$clientPeerId|$clientProofB64"
        .toByteArray(StandardCharsets.UTF_8)

    fun pairAckTranscript(
        challengeId: String,
        hostPeerId: String,
        hostProofB64: String,
    ): ByteArray = "RIGMESH-LAN-PAIR-ACK-V1|$challengeId|$hostPeerId|$hostProofB64"
        .toByteArray(StandardCharsets.UTF_8)

    fun derivePairKey(
        pin: String,
        clientPeerId: String,
        hostPeerId: String,
        clientNonceRaw: ByteArray,
        hostNonceRaw: ByteArray,
    ): ByteArray {
        val pinDigits = normalizePin(pin)
        val prefix = "RIGMESH-LAN-PIN-V1|$clientPeerId|$hostPeerId|".toByteArray(StandardCharsets.UTF_8)
        val salt = prefix + clientNonceRaw + hostNonceRaw
        val gen = PKCS5S2ParametersGenerator(SHA256Digest())
        gen.init(pinDigits.toByteArray(StandardCharsets.UTF_8), salt, PBKDF2_ITERATIONS)
        return (gen.generateDerivedMacParameters(256) as KeyParameter).key
    }

    fun computeClientProof(
        pairKey: ByteArray,
        challengeId: String,
        clientPeerId: String,
        hostPeerId: String,
    ): ByteArray = hmacSha256(pairKey, "CLIENT-PROOF|$challengeId|$clientPeerId|$hostPeerId".toByteArray(StandardCharsets.UTF_8))

    fun computeHostProof(
        pairKey: ByteArray,
        challengeId: String,
        hostPeerId: String,
        clientPeerId: String,
    ): ByteArray = hmacSha256(pairKey, "HOST-PROOF|$challengeId|$hostPeerId|$clientPeerId".toByteArray(StandardCharsets.UTF_8))

    fun buildDiscoverProbe(
        identity: DeviceIdentity,
        label: String,
        osEnv: String,
        nonceB64: String,
        servicePort: Int = 45120,
    ): JSONObject = JSONObject()
        .put("v", PROTOCOL_VERSION)
        .put("type", "discover_probe")
        .put("nonce_b64", nonceB64)
        .put("peer_id", identity.peerId)
        .put("label", sanitizeWireLabel(label))
        .put("os_env", osEnv)
        .put("service_port", servicePort)

    fun buildDiscoverAnnounce(
        identity: DeviceIdentity,
        label: String,
        osEnv: String,
        servicePort: Int,
        pairingOpen: Boolean,
        pairingExpiresInSec: Int,
        nonceB64: String,
    ): JSONObject {
        val pubB64 = Base64.getEncoder().encodeToString(identity.publicKey)
        val safeLabel = sanitizeWireLabel(label)
        val transcript = announceTranscript(identity.peerId, pubB64, safeLabel, osEnv, servicePort, pairingOpen, nonceB64)
        return JSONObject()
            .put("v", PROTOCOL_VERSION)
            .put("type", "discover_announce")
            .put("nonce_b64", nonceB64)
            .put("peer_id", identity.peerId)
            .put("public_key_b64", pubB64)
            .put("label", safeLabel)
            .put("os_env", osEnv)
            .put("service_port", servicePort)
            .put("pairing_open", pairingOpen)
            .put("pairing_expires_in_sec", pairingExpiresInSec.coerceAtLeast(0))
            .put("sig_b64", Base64.getEncoder().encodeToString(identity.sign(transcript)))
    }

    fun verifyDiscoverAnnounce(msg: JSONObject, expectedNonceB64: String? = null): Boolean {
        if (msg.optString("type", "") != "discover_announce") return false
        val nonceB64 = msg.optString("nonce_b64", "")
        if (expectedNonceB64 != null && !MessageDigest.isEqual(
                expectedNonceB64.toByteArray(StandardCharsets.UTF_8),
                nonceB64.toByteArray(StandardCharsets.UTF_8),
            )
        ) {
            return false
        }
        val peerId = msg.optString("peer_id", "").trim()
        val pubB64 = msg.optString("public_key_b64", "").trim()
        val sigB64 = msg.optString("sig_b64", "").trim()
        val label = msg.optString("label", "")
        val osEnv = msg.optString("os_env", "")
        val servicePort = msg.optInt("service_port", -1)
        val pairingOpen = msg.optBoolean("pairing_open", false)
        if (peerId.isEmpty() || pubB64.isEmpty() || sigB64.isEmpty() || servicePort !in 0..65535) {
            return false
        }
        val pubKey = decodeBase64Strict(pubB64) ?: return false
        val sig = decodeBase64Strict(sigB64) ?: return false
        if (pubKey.size != 32 || sig.size != 64) return false
        if (DeviceIdentity.peerIdFromPublicKey(pubKey) != peerId) return false
        val transcript = announceTranscript(peerId, pubB64, label, osEnv, servicePort, pairingOpen, nonceB64)
        return DeviceIdentity.verify(transcript, sig, pubKey)
    }

    internal fun decodeBase64Strict(raw: String): ByteArray? {
        val clean = raw.replace(Regex("\\s+"), "")
        if (clean.isEmpty()) return null
        return try {
            Base64.getDecoder().decode(clean)
        } catch (_: IllegalArgumentException) {
            null
        }
    }

    private fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }
}

object LanPairingClient {
    private val rng = SecureRandom()

    val DEFAULT_ANDROID_SCOPES: Set<String> = setOf(
        "observe",
        "compute",
        "lifecycle",
        "stream_view",
        "input_pointer",
        "input_keyboard",
        "input_gamepad",
    )

    fun broadcastAddresses(): List<InetAddress> {
        val seen = linkedSetOf<String>()
        val out = mutableListOf<InetAddress>()
        fun addAddr(addr: InetAddress?) {
            if (addr is Inet4Address) {
                val key = addr.hostAddress ?: return
                if (seen.add(key)) {
                    out.add(addr)
                }
            }
        }
        try {
            addAddr(InetAddress.getByName("255.255.255.255"))
        } catch (_: Exception) {
        }
        try {
            val interfaces = NetworkInterface.getNetworkInterfaces()
            while (interfaces != null && interfaces.hasMoreElements()) {
                val iface = interfaces.nextElement()
                if (!iface.isUp || iface.isLoopback) continue
                for (ia in iface.interfaceAddresses) {
                    addAddr(ia.broadcast)
                }
            }
        } catch (_: Exception) {
        }
        return out
    }

    fun discover(
        identity: DeviceIdentity,
        localLabel: String = "android-phone",
        discoveryPort: Int = LanPairingCrypto.DEFAULT_DISCOVERY_PORT,
        timeoutMs: Int = 1800,
        explicitTargets: List<String> = emptyList(),
        localServicePort: Int = 45120,
    ): List<DiscoveredLanPeer> {
        val nonce = ByteArray(16).also { rng.nextBytes(it) }
        val nonceB64 = Base64.getEncoder().encodeToString(nonce)
        val probePacket = LanPairingCrypto.encodePacket(
            LanPairingCrypto.buildDiscoverProbe(identity, localLabel, "android", nonceB64, localServicePort)
        )
        val targets = if (explicitTargets.isNotEmpty()) {
            explicitTargets.mapNotNull { t ->
                val clean = t.trim()
                if (clean.isEmpty()) null else try { InetAddress.getByName(clean) } catch (_: Exception) { null }
            }
        } else {
            broadcastAddresses()
        }
        if (targets.isEmpty()) return emptyList()

        val found = linkedMapOf<String, DiscoveredLanPeer>()
        DatagramSocket().use { socket ->
            socket.broadcast = true
            socket.reuseAddress = true

            fun sendRound() {
                for (target in targets) {
                    try {
                        socket.send(DatagramPacket(probePacket, probePacket.size, target, discoveryPort))
                    } catch (_: Exception) {
                    }
                }
            }

            val startNs = System.nanoTime()
            val deadlineNs = startNs + timeoutMs.coerceAtLeast(250) * 1_000_000L
            val secondRoundNs = startNs + 300 * 1_000_000L
            var sentSecond = false
            sendRound()

            val recvBuf = ByteArray(LanPairingCrypto.MAX_PACKET_BYTES)
            while (true) {
                val nowNs = System.nanoTime()
                if (nowNs >= deadlineNs) break
                if (!sentSecond && nowNs >= secondRoundNs) {
                    sentSecond = true
                    sendRound()
                }
                val waitUntilNs = if (sentSecond) deadlineNs else minOf(deadlineNs, secondRoundNs)
                val remMs = ((waitUntilNs - nowNs) / 1_000_000L).toInt().coerceAtLeast(20)
                socket.soTimeout = remMs
                val pkt = DatagramPacket(recvBuf, recvBuf.size)
                try {
                    socket.receive(pkt)
                } catch (_: SocketTimeoutException) {
                    continue
                }
                val msg = LanPairingCrypto.decodePacket(pkt.data, pkt.length) ?: continue
                if (!LanPairingCrypto.verifyDiscoverAnnounce(msg, nonceB64)) continue
                val peerId = msg.optString("peer_id", "").trim()
                if (peerId.isEmpty() || peerId == identity.peerId) continue
                val pubKey = LanPairingCrypto.decodeBase64Strict(msg.optString("public_key_b64", "")) ?: continue
                val hostIp = pkt.address?.hostAddress ?: continue
                found[peerId] = DiscoveredLanPeer(
                    peerId = peerId,
                    publicKey = pubKey,
                    label = msg.optString("label", "rigmesh-node"),
                    osEnv = msg.optString("os_env", "unknown"),
                    hostIp = hostIp,
                    servicePort = msg.optInt("service_port", 45120),
                    discoveryPort = if (pkt.port > 0) pkt.port else discoveryPort,
                    pairingOpen = msg.optBoolean("pairing_open", false),
                    pairingExpiresInSec = msg.optInt("pairing_expires_in_sec", 0).coerceAtLeast(0),
                )
            }
        }
        return found.values.sortedWith(compareByDescending<DiscoveredLanPeer> { it.pairingOpen }.thenBy { it.label })
    }

    /**
     * Refresh saved TCP/UDP endpoints for already-trusted peers using verified LAN discovery results.
     *
     * @return Number of paired peer endpoints added or updated.
     */
    fun refreshPairedEndpoints(
        store: PersistentNodeStore,
        discovered: List<DiscoveredLanPeer>,
    ): Int {
        val trustStore = store.loadTrustStore()
        val existing = store.loadPeerEndpoints().toMutableMap()
        val prefs = store.loadAppPrefs()
        val lastHost = store.loadLastHostEndpoint()
        var updated = 0

        for (peer in discovered) {
            val trusted = trustStore.get(peer.peerId) ?: continue
            if (trusted.revoked) continue
            if (!MessageDigest.isEqual(trusted.publicKey, peer.publicKey)) continue
            val cleanIp = peer.hostIp.trim().trim('[', ']')
            if (cleanIp.isEmpty() || peer.servicePort !in 1..65535) continue
            val ep = if (cleanIp.contains(':')) {
                "[$cleanIp]:${peer.servicePort}"
            } else {
                "$cleanIp:${peer.servicePort}"
            }
            val prev = existing[peer.peerId]
            if (prev == ep) continue
            val shouldUpdateLastHost = peer.peerId == prefs.autoReconnectPeerId ||
                peer.peerId == prefs.lastConnectedPeerId ||
                (lastHost != null && prev == lastHost)
            store.savePeerEndpoint(peer.peerId, ep, updateLastHost = shouldUpdateLastHost)
            existing[peer.peerId] = ep
            updated += 1
        }

        return updated
    }

    fun pairWithPin(
        identity: DeviceIdentity,
        trustStore: TrustStore,
        localLabel: String = "android-phone",
        targetHost: String,
        discoveryPort: Int = LanPairingCrypto.DEFAULT_DISCOVERY_PORT,
        pin: String,
        expectedHostPeerId: String? = null,
        localServicePort: Int = 45120,
        scopes: Set<String> = DEFAULT_ANDROID_SCOPES,
        timeoutMs: Int = 4000,
    ): LanPairingResult {
        val pinDigits = LanPairingCrypto.normalizePin(pin)
        val normScopes = LanPairingCrypto.normalizeScopes(scopes)
        val safeLabel = LanPairingCrypto.sanitizeWireLabel(localLabel)
        val clientPubB64 = Base64.getEncoder().encodeToString(identity.publicKey)
        val clientNonce = ByteArray(16).also { rng.nextBytes(it) }
        val clientNonceB64 = Base64.getEncoder().encodeToString(clientNonce)

        val initTranscript = LanPairingCrypto.pairInitTranscript(
            identity.peerId,
            clientPubB64,
            safeLabel,
            "android",
            localServicePort,
            normScopes,
            clientNonceB64,
        )
        val initPacket = LanPairingCrypto.encodePacket(
            JSONObject()
                .put("type", "pair_challenge_req")
                .put("client_peer_id", identity.peerId)
                .put("client_public_key_b64", clientPubB64)
                .put("client_label", safeLabel)
                .put("client_os_env", "android")
                .put("client_service_port", localServicePort)
                .put("client_scopes", JSONArray(normScopes))
                .put("client_nonce_b64", clientNonceB64)
                .put("sig_b64", Base64.getEncoder().encodeToString(identity.sign(initTranscript)))
        )

        val targetAddr = InetAddress.getByName(targetHost.trim())
        DatagramSocket().use { socket ->
            val challenge = sendAndAwaitReply(socket, initPacket, targetAddr, discoveryPort, timeoutMs, setOf("pair_challenge_resp", "pair_error"))
                ?: throw SocketTimeoutException("Timed out waiting for pairing challenge from host.")
            if (challenge.optString("type") == "pair_error") {
                throw SecurityException(formatPairingError(challenge))
            }

            val challengeId = challenge.optString("challenge_id", "").trim()
            val hostPeerId = challenge.optString("host_peer_id", "").trim()
            val hostPubB64 = challenge.optString("host_public_key_b64", "").trim()
            val hostLabel = challenge.optString("host_label", "rigmesh-host")
            val hostOsEnv = challenge.optString("host_os_env", "unknown")
            val hostServicePort = challenge.optInt("host_service_port", 45120)
            val hostNonceB64 = challenge.optString("host_nonce_b64", "").trim()
            val echoedClientNonceB64 = challenge.optString("client_nonce_b64", "").trim()
            val hostSigB64 = challenge.optString("sig_b64", "").trim()
            val hostScopesArr = challenge.optJSONArray("host_scopes") ?: JSONArray()
            val hostScopes = LanPairingCrypto.normalizeScopes(
                (0 until hostScopesArr.length()).map { hostScopesArr.optString(it) }
            )

            val hostPub = LanPairingCrypto.decodeBase64Strict(hostPubB64)
                ?: throw SecurityException("Invalid host public key encoding.")
            val hostNonce = LanPairingCrypto.decodeBase64Strict(hostNonceB64)
                ?: throw SecurityException("Invalid host nonce encoding.")
            val hostSig = LanPairingCrypto.decodeBase64Strict(hostSigB64)
                ?: throw SecurityException("Invalid host signature encoding.")

            if (challengeId.isEmpty() || hostPub.size != 32 || hostNonce.size != 16 || hostSig.size != 64 ||
                echoedClientNonceB64 != clientNonceB64 || hostServicePort !in 1..65535
            ) {
                throw SecurityException("Host returned an invalid pairing challenge.")
            }
            if (DeviceIdentity.peerIdFromPublicKey(hostPub) != hostPeerId) {
                throw SecurityException("Host peer_id does not match its Ed25519 public key.")
            }
            if (expectedHostPeerId != null && expectedHostPeerId != hostPeerId) {
                throw SecurityException("Responding host peer_id does not match the selected device.")
            }

            val challengeTranscript = LanPairingCrypto.pairChallengeTranscript(
                challengeId,
                hostPeerId,
                hostPubB64,
                hostLabel,
                hostOsEnv,
                hostServicePort,
                hostScopes,
                hostNonceB64,
                clientNonceB64,
            )
            if (!DeviceIdentity.verify(challengeTranscript, hostSig, hostPub)) {
                throw SecurityException("Host pairing challenge signature verification failed.")
            }

            val pairKey = LanPairingCrypto.derivePairKey(pinDigits, identity.peerId, hostPeerId, clientNonce, hostNonce)
            val clientProof = LanPairingCrypto.computeClientProof(pairKey, challengeId, identity.peerId, hostPeerId)
            val clientProofB64 = Base64.getEncoder().encodeToString(clientProof)
            val confirmTranscript = LanPairingCrypto.pairConfirmTranscript(challengeId, identity.peerId, clientProofB64)

            val confirmPacket = LanPairingCrypto.encodePacket(
                JSONObject()
                    .put("type", "pair_confirm_req")
                    .put("challenge_id", challengeId)
                    .put("client_peer_id", identity.peerId)
                    .put("client_proof_b64", clientProofB64)
                    .put("sig_b64", Base64.getEncoder().encodeToString(identity.sign(confirmTranscript)))
            )

            val ack = sendAndAwaitReply(socket, confirmPacket, targetAddr, discoveryPort, timeoutMs, setOf("pair_confirm_resp", "pair_error"))
                ?: throw SocketTimeoutException("Timed out waiting for pairing confirmation from host.")
            if (ack.optString("type") == "pair_error") {
                throw SecurityException(formatPairingError(ack))
            }

            val ackChallengeId = ack.optString("challenge_id", "").trim()
            val ackHostPeerId = ack.optString("host_peer_id", "").trim()
            val hostProofB64 = ack.optString("host_proof_b64", "").trim()
            val ackSigB64 = ack.optString("sig_b64", "").trim()
            val hostProof = LanPairingCrypto.decodeBase64Strict(hostProofB64)
                ?: throw SecurityException("Invalid host proof encoding.")
            val ackSig = LanPairingCrypto.decodeBase64Strict(ackSigB64)
                ?: throw SecurityException("Invalid host ack signature encoding.")

            if (!ack.optBoolean("ok", false) || ackChallengeId != challengeId || ackHostPeerId != hostPeerId ||
                hostProof.size != 32 || ackSig.size != 64
            ) {
                throw SecurityException("Host returned an invalid pairing acknowledgement.")
            }

            val ackTranscript = LanPairingCrypto.pairAckTranscript(challengeId, hostPeerId, hostProofB64)
            if (!DeviceIdentity.verify(ackTranscript, ackSig, hostPub)) {
                throw SecurityException("Host pairing acknowledgement signature verification failed.")
            }

            val expectedHostProof = LanPairingCrypto.computeHostProof(pairKey, challengeId, hostPeerId, identity.peerId)
            if (!MessageDigest.isEqual(expectedHostProof, hostProof)) {
                throw SecurityException("Host PIN proof verification failed.")
            }

            val effectiveScopes = if (hostScopes.isNotEmpty()) hostScopes.toSet() else setOf("observe", "compute")
            val peer = TrustedPeer(
                peerId = hostPeerId,
                publicKey = hostPub,
                label = LanPairingCrypto.sanitizeWireLabel(hostLabel),
                scopes = effectiveScopes,
                revoked = false,
            )
            trustStore.trust(peer)

            val cleanHost = targetHost.trim().trim('[', ']')
            val endpoint = if (cleanHost.contains(':')) "[$cleanHost]:$hostServicePort" else "$cleanHost:$hostServicePort"
            return LanPairingResult(peer = peer, hostEndpoint = endpoint, hostOsEnv = hostOsEnv)
        }
    }

    private fun formatPairingError(msg: JSONObject): String {
        val code = msg.optString("error", "pairing_failed")
        val hasAttempts = msg.has("attempts_left")
        val attempts = msg.optInt("attempts_left", -1)
        return when (code) {
            "pairing_closed" -> if (hasAttempts && attempts == 0) {
                "Pairing closed after too many wrong PIN attempts. Restart --pair on the host."
            } else {
                "Pairing window is closed on that host. Start pair-lan or serve --pair there first."
            }
            "invalid_pin" -> if (hasAttempts && attempts >= 0) {
                "Wrong 6-digit PIN ($attempts attempt(s) remaining)."
            } else {
                "Wrong 6-digit PIN."
            }
            "challenge_expired" -> "Pairing challenge expired. Please try again."
            else -> "Pairing rejected ($code)."
        }
    }

    private fun sendAndAwaitReply(
        socket: DatagramSocket,
        packet: ByteArray,
        target: InetAddress,
        port: Int,
        timeoutMs: Int,
        expectedTypes: Set<String>,
    ): JSONObject? {
        socket.send(DatagramPacket(packet, packet.size, target, port))
        val deadlineNs = System.nanoTime() + timeoutMs.coerceAtLeast(500) * 1_000_000L
        val recvBuf = ByteArray(LanPairingCrypto.MAX_PACKET_BYTES)
        while (true) {
            val remNs = deadlineNs - System.nanoTime()
            if (remNs <= 0L) return null
            socket.soTimeout = (remNs / 1_000_000L).toInt().coerceAtLeast(25)
            val pkt = DatagramPacket(recvBuf, recvBuf.size)
            try {
                socket.receive(pkt)
            } catch (_: SocketTimeoutException) {
                continue
            }
            val decoded = LanPairingCrypto.decodePacket(pkt.data, pkt.length) ?: continue
            if (decoded.optString("type") in expectedTypes) {
                return decoded
            }
        }
    }
}

/**
 * Production thread-safe RMLP v1 UDP discovery and 6-digit PIN pairing responder.
 * Binds UDP 0.0.0.0:45121 when started by `RigmeshNodeService`, answering `discover_probe`
 * packets and enforcing the 5-attempt lockout, 30s single-use challenges, and strict Ed25519
 * verification matching PHP `LanPairingService`.
 */
open class LanPairingResponder(
    private val identity: DeviceIdentity,
    private val trustStoreProvider: () -> TrustStore,
    label: String = "android-phone",
    private val osEnv: String = "android",
    private val servicePortProvider: () -> Int = { 45120 },
    offeredScopes: List<String> = LanPairingCrypto.DEFAULT_HOST_SCOPES,
    private val onPeerPaired: ((TrustedPeer, String?) -> Unit)? = null,
    private val onWindowChanged: ((LanPairingWindowStatus) -> Unit)? = null,
    private val discoveryPolicyProvider: () -> DiscoveryPolicy = { DiscoveryPolicy.LAN_ALL },
) : Closeable {
    constructor(
        identity: DeviceIdentity,
        trustStore: TrustStore,
        label: String = "desktop-rig",
        osEnv: String = "windows",
        servicePort: Int = 45120,
        offeredScopes: List<String> = listOf("compute", "observe", "stream_view"),
    ) : this(
        identity = identity,
        trustStoreProvider = { trustStore },
        label = label,
        osEnv = osEnv,
        servicePortProvider = { servicePort },
        offeredScopes = offeredScopes,
    )

    private data class PendingChallenge(
        val clientPeerId: String,
        val clientPublicKey: ByteArray,
        val clientLabel: String,
        val clientServicePort: Int,
        val clientScopes: Set<String>,
        val pairKey: ByteArray,
        val expiresAtUnix: Long,
    )

    private val wireLabel: String = LanPairingCrypto.sanitizeWireLabel(label)
    private val normHostScopes: List<String> = LanPairingCrypto.normalizeScopes(offeredScopes)
        .ifEmpty { listOf("compute", "observe") }
    private val rng = SecureRandom()
    private val running = AtomicBoolean(false)
    private val stateLock = Any()
    private val pending = LinkedHashMap<String, PendingChallenge>()
    private var activePin: String? = null
    private var expiresAtUnix: Long = 0L
    private var attemptsLeft: Int = 0
    @Volatile private var socket: DatagramSocket? = null

    val boundPort: Int
        get() = socket?.localPort ?: 0

    val isRunning: Boolean
        get() = running.get()

    private fun currentServicePort(): Int {
        val p = servicePortProvider()
        return if (p in 1..65535) p else 45120
    }

    private fun closedWindowStatus(): LanPairingWindowStatus = LanPairingWindowStatus(
        open = false,
        formattedPin = null,
        remainingSeconds = 0,
        attemptsLeft = 0,
        expiresAtUnix = 0L,
    )

    private fun snapshotLocked(nowUnix: Long): Pair<LanPairingWindowStatus, Boolean> {
        val pin = activePin ?: return closedWindowStatus() to false
        if (nowUnix >= expiresAtUnix || attemptsLeft <= 0) {
            activePin = null
            expiresAtUnix = 0L
            attemptsLeft = 0
            pending.clear()
            return closedWindowStatus() to true
        }
        val remaining = (expiresAtUnix - nowUnix).toInt().coerceAtLeast(0)
        return LanPairingWindowStatus(
            open = true,
            formattedPin = LanPairingCrypto.formatPin(pin),
            remainingSeconds = remaining,
            attemptsLeft = attemptsLeft,
            expiresAtUnix = expiresAtUnix,
        ) to false
    }

    private fun pruneExpiredLocked(nowUnix: Long) {
        val it = pending.entries.iterator()
        while (it.hasNext()) {
            if (nowUnix > it.next().value.expiresAtUnix) {
                it.remove()
            }
        }
    }

    fun activePairingStatus(nowUnix: Long = System.currentTimeMillis() / 1000L): LanPairingWindowStatus {
        val (status, transitionedClosed) = synchronized(stateLock) {
            snapshotLocked(nowUnix)
        }
        if (transitionedClosed) {
            onWindowChanged?.invoke(status)
        }
        return status
    }

    fun isPairingOpen(nowUnix: Long = System.currentTimeMillis() / 1000L): Boolean =
        activePairingStatus(nowUnix).open

    fun openPairingWindow(
        pin: String = LanPairingCrypto.generatePin(rng),
        ttlSeconds: Long = LanPairingCrypto.DEFAULT_WINDOW_SECONDS,
        maxAttempts: Int = LanPairingCrypto.MAX_PIN_ATTEMPTS,
    ): LanPairingWindowStatus {
        val normalized = LanPairingCrypto.normalizePin(pin)
        val clampedTtl = ttlSeconds.coerceIn(1L, 3600L)
        val now = System.currentTimeMillis() / 1000L
        val status = synchronized(stateLock) {
            activePin = normalized
            expiresAtUnix = now + clampedTtl
            attemptsLeft = maxAttempts.coerceAtLeast(1)
            pending.clear()
            snapshotLocked(now).first
        }
        onWindowChanged?.invoke(status)
        return status
    }

    fun closePairingWindow(): LanPairingWindowStatus {
        val closed = synchronized(stateLock) {
            val wasOpen = activePin != null
            activePin = null
            expiresAtUnix = 0L
            attemptsLeft = 0
            pending.clear()
            wasOpen
        }
        val status = closedWindowStatus()
        if (closed) {
            onWindowChanged?.invoke(status)
        }
        return status
    }

    fun start(
        bindAddress: String = "0.0.0.0",
        port: Int = LanPairingCrypto.DEFAULT_DISCOVERY_PORT,
    ): Int {
        check(running.compareAndSet(false, true)) { "LAN pairing responder already running." }
        val sock = try {
            DatagramSocket(null).apply {
                reuseAddress = true
                broadcast = true
                bind(InetSocketAddress(InetAddress.getByName(bindAddress), port))
            }
        } catch (t: Throwable) {
            running.set(false)
            throw t
        }
        socket = sock
        Thread({
            val buf = ByteArray(LanPairingCrypto.MAX_PACKET_BYTES)
            while (running.get() && !sock.isClosed) {
                try {
                    val pkt = DatagramPacket(buf, buf.size)
                    sock.receive(pkt)
                    val reply = handlePacket(pkt.data, pkt.length, pkt.address?.hostAddress) ?: continue
                    sock.send(DatagramPacket(reply, reply.size, pkt.address, pkt.port))
                } catch (_: Exception) {
                    if (!running.get()) break
                }
            }
        }, "rigmesh-lan-discovery").apply {
            isDaemon = true
            start()
        }
        return sock.localPort
    }

    internal fun handlePacket(raw: ByteArray, length: Int, sourceIp: String? = null): ByteArray? {
        val msg = LanPairingCrypto.decodePacket(raw, length) ?: return null
        val now = System.currentTimeMillis() / 1000L
        return when (msg.optString("type")) {
            "discover_probe" -> {
                val nonceB64 = msg.optString("nonce_b64", "")
                val probePeerId = msg.optString("peer_id", "").trim()
                if (nonceB64.isEmpty() || probePeerId == identity.peerId) return null
                val status = activePairingStatus(now)
                if (!status.open) {
                    when (discoveryPolicyProvider()) {
                        DiscoveryPolicy.OFF -> return null
                        DiscoveryPolicy.PAIRED_ONLY -> {
                            if (probePeerId.isEmpty()) return null
                            val trusted = trustStoreProvider().get(probePeerId)
                            if (trusted == null || trusted.revoked) return null
                        }
                        DiscoveryPolicy.LAN_ALL -> Unit
                    }
                }
                LanPairingCrypto.encodePacket(
                    LanPairingCrypto.buildDiscoverAnnounce(
                        identity = identity,
                        label = wireLabel,
                        osEnv = osEnv,
                        servicePort = currentServicePort(),
                        pairingOpen = status.open,
                        pairingExpiresInSec = status.remainingSeconds,
                        nonceB64 = nonceB64,
                    )
                )
            }
            "pair_challenge_req" -> {
                val (pin, transitionedClosed) = synchronized(stateLock) {
                    val (status, closedNow) = snapshotLocked(now)
                    (if (status.open) activePin else null) to closedNow
                }
                if (transitionedClosed) {
                    onWindowChanged?.invoke(closedWindowStatus())
                }
                if (pin == null) return errorPacket("pairing_closed")

                val cPeerId = msg.optString("client_peer_id", "").trim()
                val cPubB64 = msg.optString("client_public_key_b64", "").trim()
                val cLabel = msg.optString("client_label", "")
                val cOs = msg.optString("client_os_env", "")
                val cPort = msg.optInt("client_service_port", -1)
                val cNonceB64 = msg.optString("client_nonce_b64", "").trim()
                val cSigB64 = msg.optString("sig_b64", "").trim()
                val cScopesArr = msg.optJSONArray("client_scopes") ?: JSONArray()
                val cScopes = LanPairingCrypto.normalizeScopes((0 until cScopesArr.length()).map { cScopesArr.optString(it) })
                val cPub = LanPairingCrypto.decodeBase64Strict(cPubB64) ?: return errorPacket("invalid_signature")
                val cNonce = LanPairingCrypto.decodeBase64Strict(cNonceB64) ?: return errorPacket("invalid_signature")
                val cSig = LanPairingCrypto.decodeBase64Strict(cSigB64) ?: return errorPacket("invalid_signature")
                if (cPeerId.isEmpty() || cPub.size != 32 || cNonce.size != 16 || cSig.size != 64 || cPort !in 0..65535) {
                    return errorPacket("invalid_signature")
                }
                if (DeviceIdentity.peerIdFromPublicKey(cPub) != cPeerId) return errorPacket("invalid_signature")
                val initTx = LanPairingCrypto.pairInitTranscript(cPeerId, cPubB64, cLabel, cOs, cPort, cScopes, cNonceB64)
                if (!DeviceIdentity.verify(initTx, cSig, cPub)) return errorPacket("invalid_signature")

                val chalIdBytes = ByteArray(8).also { rng.nextBytes(it) }
                val chalId = chalIdBytes.joinToString("") { "%02x".format(it) }
                val hNonce = ByteArray(16).also { rng.nextBytes(it) }
                val hNonceB64 = Base64.getEncoder().encodeToString(hNonce)
                val hPubB64 = Base64.getEncoder().encodeToString(identity.publicKey)
                val pairKey = LanPairingCrypto.derivePairKey(pin, cPeerId, identity.peerId, cNonce, hNonce)
                val svcPort = currentServicePort()

                val challengeStored = synchronized(stateLock) {
                    val (status, closedNow) = snapshotLocked(now)
                    if (!status.open || activePin != pin) {
                        return@synchronized Pair(false, closedNow)
                    }
                    pruneExpiredLocked(now)
                    while (pending.size >= LanPairingCrypto.MAX_PENDING_CHALLENGES) {
                        val oldestKey = pending.entries.firstOrNull()?.key ?: break
                        pending.remove(oldestKey)
                    }
                    pending[chalId] = PendingChallenge(
                        clientPeerId = cPeerId,
                        clientPublicKey = cPub,
                        clientLabel = LanPairingCrypto.sanitizeWireLabel(cLabel),
                        clientServicePort = cPort,
                        clientScopes = cScopes.toSet().ifEmpty { setOf("observe", "compute") },
                        pairKey = pairKey,
                        expiresAtUnix = now + LanPairingCrypto.CHALLENGE_TTL_SECONDS,
                    )
                    Pair(true, false)
                }
                if (challengeStored.second) {
                    onWindowChanged?.invoke(closedWindowStatus())
                }
                if (!challengeStored.first) return errorPacket("pairing_closed")

                val chalTx = LanPairingCrypto.pairChallengeTranscript(
                    chalId, identity.peerId, hPubB64, wireLabel, osEnv, svcPort, normHostScopes, hNonceB64, cNonceB64
                )
                LanPairingCrypto.encodePacket(
                    JSONObject()
                        .put("type", "pair_challenge_resp")
                        .put("challenge_id", chalId)
                        .put("host_peer_id", identity.peerId)
                        .put("host_public_key_b64", hPubB64)
                        .put("host_label", wireLabel)
                        .put("host_os_env", osEnv)
                        .put("host_service_port", svcPort)
                        .put("host_scopes", JSONArray(normHostScopes))
                        .put("host_nonce_b64", hNonceB64)
                        .put("client_nonce_b64", cNonceB64)
                        .put("sig_b64", Base64.getEncoder().encodeToString(identity.sign(chalTx)))
                )
            }
            "pair_confirm_req" -> {
                val chalId = msg.optString("challenge_id", "").trim()
                val (openNow, transitionedClosed, chal) = synchronized(stateLock) {
                    val (status, closedNow) = snapshotLocked(now)
                    if (!status.open) {
                        Triple(false, closedNow, null)
                    } else {
                        pruneExpiredLocked(now)
                        Triple(true, false, pending.remove(chalId))
                    }
                }
                if (transitionedClosed) {
                    onWindowChanged?.invoke(closedWindowStatus())
                }
                if (!openNow) return errorPacket("pairing_closed")
                if (chal == null || now > chal.expiresAtUnix) return errorPacket("challenge_expired")

                val cPeerId = msg.optString("client_peer_id", "").trim()
                val cProofB64 = msg.optString("client_proof_b64", "").trim()
                val cSigB64 = msg.optString("sig_b64", "").trim()
                val cProof = LanPairingCrypto.decodeBase64Strict(cProofB64) ?: return errorPacket("invalid_signature")
                val cSig = LanPairingCrypto.decodeBase64Strict(cSigB64) ?: return errorPacket("invalid_signature")
                if (cProof.size != 32 || cSig.size != 64 || cPeerId != chal.clientPeerId) {
                    return errorPacket("invalid_signature")
                }
                val confirmTx = LanPairingCrypto.pairConfirmTranscript(chalId, cPeerId, cProofB64)
                if (!DeviceIdentity.verify(confirmTx, cSig, chal.clientPublicKey)) return errorPacket("invalid_signature")

                val expected = LanPairingCrypto.computeClientProof(chal.pairKey, chalId, cPeerId, identity.peerId)
                if (!MessageDigest.isEqual(expected, cProof)) {
                    val (remaining, windowAfter) = synchronized(stateLock) {
                        attemptsLeft = (attemptsLeft - 1).coerceAtLeast(0)
                        if (attemptsLeft <= 0) {
                            activePin = null
                            expiresAtUnix = 0L
                            pending.clear()
                            0 to closedWindowStatus()
                        } else {
                            attemptsLeft to snapshotLocked(now).first
                        }
                    }
                    onWindowChanged?.invoke(windowAfter)
                    return if (remaining <= 0) {
                        errorPacket("pairing_closed", 0)
                    } else {
                        errorPacket("invalid_pin", remaining)
                    }
                }

                val trustedPeer = TrustedPeer(cPeerId, chal.clientPublicKey, chal.clientLabel, chal.clientScopes)
                trustStoreProvider().trust(trustedPeer)
                val cleanIp = sourceIp?.trim()?.trim('[', ']').orEmpty()
                val pairedEndpoint = if (cleanIp.isNotEmpty() && chal.clientServicePort in 1..65535) {
                    if (cleanIp.contains(':')) "[$cleanIp]:${chal.clientServicePort}" else "$cleanIp:${chal.clientServicePort}"
                } else {
                    null
                }
                onPeerPaired?.invoke(trustedPeer, pairedEndpoint)

                val hProofB64 = Base64.getEncoder().encodeToString(
                    LanPairingCrypto.computeHostProof(chal.pairKey, chalId, identity.peerId, cPeerId)
                )
                val ackTx = LanPairingCrypto.pairAckTranscript(chalId, identity.peerId, hProofB64)
                LanPairingCrypto.encodePacket(
                    JSONObject()
                        .put("type", "pair_confirm_resp")
                        .put("challenge_id", chalId)
                        .put("ok", true)
                        .put("host_peer_id", identity.peerId)
                        .put("host_proof_b64", hProofB64)
                        .put("sig_b64", Base64.getEncoder().encodeToString(identity.sign(ackTx)))
                )
            }
            else -> null
        }
    }

    private fun errorPacket(code: String, remaining: Int? = null): ByteArray {
        val obj = JSONObject().put("type", "pair_error").put("error", code)
        if (remaining != null) obj.put("attempts_left", remaining)
        return LanPairingCrypto.encodePacket(obj)
    }

    override fun close() {
        running.set(false)
        val wasOpen = synchronized(stateLock) {
            val open = activePin != null
            activePin = null
            expiresAtUnix = 0L
            attemptsLeft = 0
            pending.clear()
            open
        }
        val sock = socket
        socket = null
        try {
            sock?.close()
        } catch (_: Exception) {
        }
        if (wasOpen) {
            onWindowChanged?.invoke(closedWindowStatus())
        }
    }
}

/**
 * Loopback RMLP v1 responder used by offline JUnit tests to verify discovery, mutual pairing, and 5-attempt lockout.
 */
class LanPairingLoopbackResponder(
    identity: DeviceIdentity,
    trustStore: TrustStore,
    label: String = "desktop-rig",
    osEnv: String = "windows",
    servicePort: Int = 45120,
    offeredScopes: List<String> = listOf("compute", "observe", "stream_view"),
) : LanPairingResponder(
    identity = identity,
    trustStore = trustStore,
    label = label,
    osEnv = osEnv,
    servicePort = servicePort,
    offeredScopes = offeredScopes,
)
