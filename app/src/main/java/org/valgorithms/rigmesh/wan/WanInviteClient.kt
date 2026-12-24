package org.valgorithms.rigmesh.wan

import org.json.JSONArray
import org.json.JSONObject
import org.valgorithms.rigmesh.protocol.PrivacySanitizer
import org.valgorithms.rigmesh.security.DeviceIdentity
import org.valgorithms.rigmesh.security.TrustStore
import org.valgorithms.rigmesh.security.TrustedPeer
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

data class WanInviteBundle(
    val inviteCode: String,
    val hostPeerId: String,
    val hostPublicKey: ByteArray,
    val hostLabel: String,
    val endpoint: String?,
    val relayUri: String?,
    val scopes: Set<String>,
    val allowedApplications: List<String>,
    val maxBitrateKbps: Int,
    val expiresAtUnix: Long,
    val wanAllowed: Boolean,
)

object WanInviteClient {
    val FORBIDDEN_GUEST_SCOPES: Set<String> = setOf(
        "lifecycle",
        "env_manage",
        "control",
        "storage_write",
        "storage_delete",
        "ram_pool_write",
    )

    private val INVITE_CODE_REGEX = Regex("^[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}$")

    fun isValidInviteCode(code: String): Boolean = INVITE_CODE_REGEX.matches(code.trim().uppercase())

    fun stripForbiddenGuestScopes(scopes: Set<String>): Set<String> =
        scopes.map { it.trim().lowercase() }
            .filter { it.isNotEmpty() && it !in FORBIDDEN_GUEST_SCOPES }
            .toSet()

    fun parseInviteBundle(
        bundleJson: String,
        nowUnix: Long = System.currentTimeMillis() / 1000L,
    ): WanInviteBundle {
        val obj = JSONObject(bundleJson)
        val inviteCode = obj.getString("invite_code").trim().uppercase()
        if (!isValidInviteCode(inviteCode)) {
            throw SecurityException("Invalid WAN invite code format.")
        }

        val hostPeerId = obj.getString("host_peer_id").trim()
        val hostPubB64 = obj.getString("host_public_key_b64").replace(Regex("\\s+"), "")
        val hostPubKey = Base64.getDecoder().decode(hostPubB64)
        require(hostPubKey.size == 32) { "Invalid host Ed25519 public key length." }

        val derivedPeerId = DeviceIdentity.peerIdFromPublicKey(hostPubKey)
        if (derivedPeerId != hostPeerId) {
            throw SecurityException("Invite host_peer_id does not match Ed25519 public key.")
        }

        val expiresAtUnix = obj.optLong("expires_at_unix", 0L)
        if (expiresAtUnix > 0L && nowUnix > expiresAtUnix) {
            throw SecurityException("WAN invite has expired.")
        }

        val rawScopes = mutableSetOf<String>()
        val scopeArr = obj.optJSONArray("scopes") ?: JSONArray()
        for (i in 0 until scopeArr.length()) {
            val s = scopeArr.optString(i).trim()
            if (s.isNotEmpty()) rawScopes.add(s)
        }
        val safeScopes = stripForbiddenGuestScopes(rawScopes)

        val apps = mutableListOf<String>()
        val appArr = obj.optJSONArray("allowed_applications") ?: JSONArray()
        for (i in 0 until appArr.length()) {
            val a = appArr.optString(i).trim()
            if (a.isNotEmpty()) apps.add(a)
        }

        val endpoint = obj.optString("endpoint", "").trim().takeIf { it.isNotEmpty() }
        val relayUri = obj.optString("relay_uri", "").trim().takeIf { it.isNotEmpty() }
        val maxBitrateKbps = obj.optInt("max_bitrate_kbps", 12_000).coerceAtLeast(500)
        val wanAllowed = obj.optBoolean("wan_allowed", true)
        val hostLabel = obj.optString("host_label", "wan-host").trim().ifEmpty { "wan-host" }

        return WanInviteBundle(
            inviteCode = inviteCode,
            hostPeerId = derivedPeerId,
            hostPublicKey = hostPubKey,
            hostLabel = hostLabel,
            endpoint = endpoint,
            relayUri = relayUri,
            scopes = safeScopes,
            allowedApplications = apps,
            maxBitrateKbps = maxBitrateKbps,
            expiresAtUnix = expiresAtUnix,
            wanAllowed = wanAllowed,
        )
    }

    fun trustHostFromInvite(
        bundle: WanInviteBundle,
        trustStore: TrustStore,
        nowUnix: Long = System.currentTimeMillis() / 1000L,
    ): TrustedPeer {
        if (bundle.expiresAtUnix > 0L && nowUnix > bundle.expiresAtUnix) {
            throw SecurityException("WAN invite has expired.")
        }
        val derivedPeerId = DeviceIdentity.peerIdFromPublicKey(bundle.hostPublicKey)
        if (derivedPeerId != bundle.hostPeerId) {
            throw SecurityException("Invite host_peer_id does not match Ed25519 public key.")
        }
        val peer = TrustedPeer(
            peerId = derivedPeerId,
            publicKey = bundle.hostPublicKey.copyOf(),
            label = bundle.hostLabel,
            scopes = stripForbiddenGuestScopes(bundle.scopes),
            revoked = false,
        )
        trustStore.trust(peer)
        return peer
    }

    fun buildRedeemRequest(inviteCode: String, identity: DeviceIdentity, label: String): JSONObject {
        val normalized = inviteCode.trim().uppercase()
        if (!isValidInviteCode(normalized)) {
            throw SecurityException("Invalid WAN invite code format.")
        }
        return JSONObject()
            .put("op", "guest_redeem")
            .put("invite_code", normalized)
            .put("peer_id", identity.peerId)
            .put("public_key_b64", Base64.getEncoder().encodeToString(identity.publicKey))
            .put("label", label.trim().ifEmpty { "android-guest" })
    }
}

data class StunProbeResult(
    val reachable: Boolean,
    val mappedAddress: String,
    val mappedPort: Int,
    val rttMs: Double,
    val addressHashPrefix: String,
)

object StunProbeClient {
    const val MAGIC_COOKIE: Int = 0x2112A442
    const val MSG_BINDING_REQUEST: Int = 0x0001
    const val MSG_BINDING_RESPONSE: Int = 0x0101
    const val ATTR_MAPPED_ADDRESS: Int = 0x0001
    const val ATTR_XOR_MAPPED_ADDRESS: Int = 0x0020

    private val rng = SecureRandom()

    fun encodeBindingRequest(transactionId: ByteArray = ByteArray(12).also { rng.nextBytes(it) }): ByteArray {
        require(transactionId.size == 12) { "STUN transaction ID must be 12 bytes." }
        val buf = ByteBuffer.allocate(20).order(ByteOrder.BIG_ENDIAN)
        buf.putShort(MSG_BINDING_REQUEST.toShort())
        buf.putShort(0)
        buf.putInt(MAGIC_COOKIE)
        buf.put(transactionId)
        return buf.array()
    }

    fun encodeXorBindingResponse(transactionId: ByteArray, ipv4: ByteArray, port: Int): ByteArray {
        require(transactionId.size == 12 && ipv4.size == 4)
        val buf = ByteBuffer.allocate(32).order(ByteOrder.BIG_ENDIAN)
        buf.putShort(MSG_BINDING_RESPONSE.toShort())
        buf.putShort(12)
        buf.putInt(MAGIC_COOKIE)
        buf.put(transactionId)
        buf.putShort(ATTR_XOR_MAPPED_ADDRESS.toShort())
        buf.putShort(8)
        buf.put(0)
        buf.put(1) // IPv4
        val xorPort = (port and 0xFFFF) xor (MAGIC_COOKIE ushr 16)
        buf.putShort(xorPort.toShort())
        val cookieBytes = ByteBuffer.allocate(4).order(ByteOrder.BIG_ENDIAN).putInt(MAGIC_COOKIE).array()
        for (i in 0 until 4) {
            buf.put((ipv4[i].toInt() xor cookieBytes[i].toInt()).toByte())
        }
        return buf.array()
    }

    fun decodeBindingResponse(packet: ByteArray, expectedTxnId: ByteArray? = null): StunProbeResult {
        require(packet.size >= 20) { "STUN response shorter than 20 bytes." }
        val buf = ByteBuffer.wrap(packet).order(ByteOrder.BIG_ENDIAN)
        val msgType = buf.short.toInt() and 0xFFFF
        val msgLen = buf.short.toInt() and 0xFFFF
        val cookie = buf.int
        if (msgType != MSG_BINDING_RESPONSE || cookie != MAGIC_COOKIE) {
            throw IllegalArgumentException("Invalid STUN Binding Response header.")
        }
        val txnId = ByteArray(12)
        buf.get(txnId)
        if (expectedTxnId != null && !txnId.contentEquals(expectedTxnId)) {
            throw SecurityException("STUN transaction ID mismatch.")
        }

        val end = minOf(packet.size, 20 + msgLen)
        val cookieBytes = ByteBuffer.allocate(4).order(ByteOrder.BIG_ENDIAN).putInt(MAGIC_COOKIE).array()
        var pos = 20
        var fallbackPort = -1
        var fallbackAddrBytes: ByteArray? = null

        while (pos + 4 <= end) {
            val attrType = ((packet[pos].toInt() and 0xFF) shl 8) or (packet[pos + 1].toInt() and 0xFF)
            val attrLen = ((packet[pos + 2].toInt() and 0xFF) shl 8) or (packet[pos + 3].toInt() and 0xFF)
            pos += 4
            if (pos + attrLen > end) break

            if ((attrType == ATTR_XOR_MAPPED_ADDRESS || attrType == ATTR_MAPPED_ADDRESS) && attrLen >= 8) {
                val family = packet[pos + 1].toInt() and 0xFF
                val rawPort = ((packet[pos + 2].toInt() and 0xFF) shl 8) or (packet[pos + 3].toInt() and 0xFF)
                val mappedPort = if (attrType == ATTR_XOR_MAPPED_ADDRESS) {
                    rawPort xor (MAGIC_COOKIE ushr 16)
                } else {
                    rawPort
                }
                val rawAddrLen = if (family == 1) 4 else if (family == 2 && attrLen >= 20) 16 else 0
                if (rawAddrLen > 0) {
                    val addrBytes = ByteArray(rawAddrLen)
                    for (i in 0 until rawAddrLen) {
                        val b = packet[pos + 4 + i].toInt() and 0xFF
                        addrBytes[i] = if (attrType == ATTR_XOR_MAPPED_ADDRESS) {
                            val keyByte = if (i < 4) cookieBytes[i].toInt() and 0xFF else txnId[i - 4].toInt() and 0xFF
                            (b xor keyByte).toByte()
                        } else {
                            b.toByte()
                        }
                    }
                    if (attrType == ATTR_XOR_MAPPED_ADDRESS) {
                        return StunProbeResult(
                            reachable = true,
                            mappedAddress = PrivacySanitizer.REDACTED,
                            mappedPort = mappedPort,
                            rttMs = 0.0,
                            addressHashPrefix = hashPrefix(addrBytes),
                        )
                    }
                    fallbackPort = mappedPort
                    fallbackAddrBytes = addrBytes
                }
            }
            pos += (attrLen + 3) and 3.inv()
        }

        if (fallbackAddrBytes != null && fallbackPort > 0) {
            return StunProbeResult(
                reachable = true,
                mappedAddress = PrivacySanitizer.REDACTED,
                mappedPort = fallbackPort,
                rttMs = 0.0,
                addressHashPrefix = hashPrefix(fallbackAddrBytes),
            )
        }
        throw IllegalArgumentException("STUN response missing mapped address attribute.")
    }

    fun probeEndpoint(host: String, port: Int, timeoutMs: Int = 2000): StunProbeResult {
        val txnId = ByteArray(12).also { rng.nextBytes(it) }
        val req = encodeBindingRequest(txnId)
        val addr = InetAddress.getByName(host)
        DatagramSocket().use { socket ->
            socket.soTimeout = timeoutMs
            val startNs = System.nanoTime()
            socket.send(DatagramPacket(req, req.size, addr, port))
            val recvBuf = ByteArray(2048)
            val recvPkt = DatagramPacket(recvBuf, recvBuf.size)
            socket.receive(recvPkt)
            val rttMs = (System.nanoTime() - startNs) / 1_000_000.0
            val decoded = decodeBindingResponse(recvPkt.data.copyOf(recvPkt.length), txnId)
            return decoded.copy(rttMs = rttMs)
        }
    }

    fun isSymmetricNat(first: StunProbeResult, second: StunProbeResult): Boolean {
        if (!first.reachable || !second.reachable) return false
        return first.mappedPort != second.mappedPort || first.addressHashPrefix != second.addressHashPrefix
    }

    private fun hashPrefix(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return digest.take(6).joinToString("") { "%02x".format(it) }
    }
}
