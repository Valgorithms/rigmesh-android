package org.valgorithms.rigmesh.security

import org.json.JSONArray
import org.json.JSONObject
import org.valgorithms.rigmesh.protocol.PrivacySanitizer
import java.security.SecureRandom
import java.util.Base64

object PairingManager {
    private val rng = SecureRandom()

    fun generatePairingCode(): String = "%06d".format(rng.nextInt(1_000_000))

    fun createPairingOffer(
        identity: DeviceIdentity,
        label: String,
        scopes: Set<String> = setOf("observe", "compute"),
        pairingCode: String = generatePairingCode(),
    ): JSONObject {
        val scopeArray = JSONArray()
        scopes.sorted().forEach { scopeArray.put(it) }
        val offer = JSONObject()
            .put("schema", "rigmesh.pairing.offer.v1")
            .put("peer_id", identity.peerId)
            .put("public_key_b64", Base64.getEncoder().encodeToString(identity.publicKey))
            .put("label", label)
            .put("scopes", scopeArray)
            .put("pairing_code", pairingCode)
        return PrivacySanitizer.sanitizeJson(offer)
    }

    fun parseAndTrustPeer(offerJson: String, trustStore: TrustStore): TrustedPeer {
        val obj = JSONObject(offerJson)
        val claimedPeerId = obj.getString("peer_id").trim()
        val pubB64 = obj.getString("public_key_b64").replace(Regex("\\s+"), "")
        val pubKey = Base64.getDecoder().decode(pubB64)
        require(pubKey.size == 32) { "Invalid Ed25519 public key length." }

        val derivedPeerId = DeviceIdentity.peerIdFromPublicKey(pubKey)
        if (derivedPeerId != claimedPeerId) {
            throw SecurityException("Pairing peer_id does not match Ed25519 public key.")
        }

        val label = obj.optString("label", "paired-peer")
        val scopes = mutableSetOf<String>()
        val scopeArr = obj.optJSONArray("scopes") ?: JSONArray()
        for (i in 0 until scopeArr.length()) {
            val s = scopeArr.optString(i).trim()
            if (s.isNotEmpty()) scopes.add(s)
        }

        val peer = TrustedPeer(
            peerId = derivedPeerId,
            publicKey = pubKey,
            label = label,
            scopes = scopes,
            revoked = false,
        )
        trustStore.trust(peer)
        return peer
    }
}
