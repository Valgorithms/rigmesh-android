package org.valgorithms.rigmesh.security

import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.digests.Blake2bDigest
import org.bouncycastle.crypto.modes.ChaCha20Poly1305
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.json.JSONObject
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

data class TrustedPeer(
    val peerId: String,
    val publicKey: ByteArray,
    val label: String,
    val scopes: Set<String> = emptySet(),
    val revoked: Boolean = false,
)

class TrustStore {
    private val peers = mutableMapOf<String, TrustedPeer>()

    fun trust(peer: TrustedPeer) {
        peers[peer.peerId] = peer
    }

    fun get(peerId: String): TrustedPeer? = peers[peerId]

    fun allPeers(): List<TrustedPeer> = peers.values.toList()
}

class DeviceIdentity(
    val publicKey: ByteArray,
    private val secretSeed: ByteArray,
) {
    val peerId: String = peerIdFromPublicKey(publicKey)

    init {
        require(publicKey.size == 32) { "Invalid Ed25519 public key length." }
        require(secretSeed.size == 32) { "Invalid Ed25519 secret seed length." }
    }

    fun sign(message: ByteArray): ByteArray {
        val signer = Ed25519Signer()
        signer.init(true, Ed25519PrivateKeyParameters(secretSeed, 0))
        signer.update(message, 0, message.size)
        return signer.generateSignature()
    }

    /** Export raw Ed25519 secret seed for app-private encrypted/0600 storage only. Never log. */
    fun exportSecretSeedBase64(): String = Base64.getEncoder().encodeToString(secretSeed)

    companion object {
        private val rng = SecureRandom()

        fun generate(): DeviceIdentity {
            val priv = Ed25519PrivateKeyParameters(rng)
            val pub = priv.generatePublicKey()
            return DeviceIdentity(pub.encoded, priv.encoded)
        }

        fun peerIdFromPublicKey(publicKey: ByteArray): String {
            val digest = MessageDigest.getInstance("SHA-256").digest(publicKey)
            val hex = digest.joinToString("") { "%02x".format(it) }
            return "peer_${hex.take(24)}"
        }

        fun verify(message: ByteArray, signature: ByteArray, publicKey: ByteArray): Boolean {
            if (signature.size != 64 || publicKey.size != 32) return false
            val verifier = Ed25519Signer()
            verifier.init(false, Ed25519PublicKeyParameters(publicKey, 0))
            verifier.update(message, 0, message.size)
            return verifier.verifySignature(signature)
        }
    }
}

/**
 * Pure Kotlin HChaCha20 + BouncyCastle IETF ChaCha20-Poly1305 providing byte-for-byte
 * libsodium `sodium_crypto_aead_xchacha20poly1305_ietf_{encrypt,decrypt}` compatibility.
 */
object XChaCha20Poly1305 {
    private const val TAG_BITS = 128

    private fun loadLe32(src: ByteArray, off: Int): Int {
        return (src[off].toInt() and 0xFF) or
            ((src[off + 1].toInt() and 0xFF) shl 8) or
            ((src[off + 2].toInt() and 0xFF) shl 16) or
            ((src[off + 3].toInt() and 0xFF) shl 24)
    }

    private fun storeLe32(dst: ByteArray, off: Int, value: Int) {
        dst[off] = (value and 0xFF).toByte()
        dst[off + 1] = ((value ushr 8) and 0xFF).toByte()
        dst[off + 2] = ((value ushr 16) and 0xFF).toByte()
        dst[off + 3] = ((value ushr 24) and 0xFF).toByte()
    }

    private fun rotl(v: Int, c: Int): Int = (v shl c) or (v ushr (32 - c))

    private fun quarterRound(s: IntArray, a: Int, b: Int, c: Int, d: Int) {
        s[a] += s[b]; s[d] = rotl(s[d] xor s[a], 16)
        s[c] += s[d]; s[b] = rotl(s[b] xor s[c], 12)
        s[a] += s[b]; s[d] = rotl(s[d] xor s[a], 8)
        s[c] += s[d]; s[b] = rotl(s[b] xor s[c], 7)
    }

    fun hChaCha20(key: ByteArray, nonce16: ByteArray): ByteArray {
        require(key.size == 32 && nonce16.size == 16)
        val s = IntArray(16)
        s[0] = 0x61707865
        s[1] = 0x3320646e
        s[2] = 0x79622d32
        s[3] = 0x6b206574
        for (i in 0 until 8) s[4 + i] = loadLe32(key, i * 4)
        for (i in 0 until 4) s[12 + i] = loadLe32(nonce16, i * 4)
        repeat(10) {
            quarterRound(s, 0, 4, 8, 12)
            quarterRound(s, 1, 5, 9, 13)
            quarterRound(s, 2, 6, 10, 14)
            quarterRound(s, 3, 7, 11, 15)
            quarterRound(s, 0, 5, 10, 15)
            quarterRound(s, 1, 6, 11, 12)
            quarterRound(s, 2, 7, 8, 13)
            quarterRound(s, 3, 4, 9, 14)
        }
        val out = ByteArray(32)
        for (i in 0 until 4) storeLe32(out, i * 4, s[i])
        for (i in 0 until 4) storeLe32(out, 16 + i * 4, s[12 + i])
        return out
    }

    fun encrypt(plaintext: ByteArray, ad: ByteArray, nonce24: ByteArray, key: ByteArray): ByteArray {
        require(nonce24.size == 24 && key.size == 32)
        val subkey = hChaCha20(key, nonce24.copyOfRange(0, 16))
        val ietfNonce = ByteArray(12)
        System.arraycopy(nonce24, 16, ietfNonce, 4, 8)
        val cipher = ChaCha20Poly1305()
        cipher.init(true, AEADParameters(KeyParameter(subkey), TAG_BITS, ietfNonce, ad))
        val out = ByteArray(cipher.getOutputSize(plaintext.size))
        var len = cipher.processBytes(plaintext, 0, plaintext.size, out, 0)
        len += cipher.doFinal(out, len)
        return out.copyOf(len)
    }

    fun decrypt(ciphertextAndTag: ByteArray, ad: ByteArray, nonce24: ByteArray, key: ByteArray): ByteArray {
        require(nonce24.size == 24 && key.size == 32)
        val subkey = hChaCha20(key, nonce24.copyOfRange(0, 16))
        val ietfNonce = ByteArray(12)
        System.arraycopy(nonce24, 16, ietfNonce, 4, 8)
        val cipher = ChaCha20Poly1305()
        cipher.init(false, AEADParameters(KeyParameter(subkey), TAG_BITS, ietfNonce, ad))
        val out = ByteArray(cipher.getOutputSize(ciphertextAndTag.size))
        var len = cipher.processBytes(ciphertextAndTag, 0, ciphertextAndTag.size, out, 0)
        len += cipher.doFinal(out, len)
        return out.copyOf(len)
    }
}

class SecureSession(
    val remotePeerId: String,
    private val txKey: ByteArray,
    private val rxKey: ByteArray,
    private val txSalt: ByteArray,
    private val rxSalt: ByteArray,
    private val txDirTag: String,
    private val rxDirTag: String,
    private val allowOutOfOrderWindow: Boolean = false,
) {
    private val txLock = Any()
    private val rxLock = Any()
    private var sendSeq: Long = 0L
    private var recvSeq: Long = 0L
    private var replayWindowBits: Long = 0L

    init {
        require(txKey.size == 32 && rxKey.size == 32) { "Invalid AEAD session key length." }
        require(txSalt.size == 16 && rxSalt.size == 16) { "Invalid AEAD nonce salt length." }
    }

    fun encrypt(plaintext: ByteArray): ByteArray = synchronized(txLock) {
        sendSeq += 1L
        val seqBytes = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(sendSeq).array()
        val nonce = txSalt + seqBytes
        val ad = txDirTag.toByteArray(StandardCharsets.US_ASCII) + seqBytes
        val ct = XChaCha20Poly1305.encrypt(plaintext, ad, nonce, txKey)
        seqBytes + ct
    }

    fun decrypt(packet: ByteArray): ByteArray = synchronized(rxLock) {
        if (packet.size < 8 + 16) {
            throw SecurityException("Encrypted packet too short.")
        }
        val seqBytes = packet.copyOfRange(0, 8)
        val seq = ByteBuffer.wrap(seqBytes).order(ByteOrder.BIG_ENDIAN).long
        if (seq <= 0L) {
            throw SecurityException("Invalid encrypted packet sequence number.")
        }

        if (!allowOutOfOrderWindow) {
            if (seq <= recvSeq) {
                throw SecurityException("Replay or out-of-order encrypted packet rejected.")
            }
        } else if (seq <= recvSeq) {
            val delta = recvSeq - seq
            if (delta >= 64L || ((replayWindowBits ushr delta.toInt()) and 1L) != 0L) {
                throw SecurityException("Replay or out-of-window encrypted packet rejected.")
            }
        }

        val ct = packet.copyOfRange(8, packet.size)
        val nonce = rxSalt + seqBytes
        val ad = rxDirTag.toByteArray(StandardCharsets.US_ASCII) + seqBytes
        val plaintext = XChaCha20Poly1305.decrypt(ct, ad, nonce, rxKey)

        if (!allowOutOfOrderWindow) {
            recvSeq = seq
        } else if (seq > recvSeq) {
            val shift = seq - recvSeq
            replayWindowBits = if (shift >= 64L) 1L else ((replayWindowBits shl shift.toInt()) or 1L)
            recvSeq = seq
        } else {
            val delta = (recvSeq - seq).toInt()
            replayWindowBits = replayWindowBits or (1L shl delta)
        }
        plaintext
    }
}

class SessionHandshake(
    private val identity: DeviceIdentity,
    private val trustStore: TrustStore,
    private val isServer: Boolean,
) {
    private val kxPriv: X25519PrivateKeyParameters = X25519PrivateKeyParameters(rng)
    private val kxPub: ByteArray = kxPriv.generatePublicKey().encoded
    private val nonceSalt: ByteArray = ByteArray(16).also { rng.nextBytes(it) }

    fun createHello(): JSONObject {
        val role = if (isServer) "server" else "client"
        val transcript = helloTranscript(role, identity.publicKey, kxPub, nonceSalt)
        val sig = identity.sign(transcript)
        val enc = Base64.getEncoder()
        return JSONObject()
            .put("role", role)
            .put("ed25519_pub", enc.encodeToString(identity.publicKey))
            .put("x25519_pub", enc.encodeToString(kxPub))
            .put("salt", enc.encodeToString(nonceSalt))
            .put("sig", enc.encodeToString(sig))
    }

    fun complete(peerHello: JSONObject, allowOutOfOrderWindow: Boolean = false): SecureSession {
        val expectedRole = if (isServer) "server" else "client"
        val expectedPeerRole = if (isServer) "client" else "server"
        if (peerHello.optString("role") != expectedPeerRole) {
            throw SecurityException("Handshake role mismatch.")
        }

        val dec = Base64.getDecoder()
        val peerEdPub = dec.decode(peerHello.getString("ed25519_pub"))
        val peerKxPub = dec.decode(peerHello.getString("x25519_pub"))
        val peerSalt = dec.decode(peerHello.getString("salt"))
        val peerSig = dec.decode(peerHello.getString("sig"))

        if (peerKxPub.size != 32 || peerSalt.size != 16 || peerEdPub.size != 32 || peerSig.size != 64) {
            throw SecurityException("Invalid ephemeral handshake lengths.")
        }

        val peerId = DeviceIdentity.peerIdFromPublicKey(peerEdPub)
        val trusted = trustStore.get(peerId)
        if (trusted == null || trusted.revoked || !MessageDigest.isEqual(trusted.publicKey, peerEdPub)) {
            throw SecurityException("Peer '$peerId' is not trusted or has been revoked.")
        }

        val transcript = helloTranscript(expectedPeerRole, peerEdPub, peerKxPub, peerSalt)
        if (!DeviceIdentity.verify(transcript, peerSig, peerEdPub)) {
            throw SecurityException("Peer handshake signature verification failed.")
        }

        val shared = ByteArray(32)
        val agreement = X25519Agreement()
        agreement.init(kxPriv)
        agreement.calculateAgreement(X25519PublicKeyParameters(peerKxPub, 0), shared, 0)

        val blake = Blake2bDigest(512)
        blake.update(shared, 0, shared.size)
        if (isServer) {
            blake.update(peerKxPub, 0, peerKxPub.size)
            blake.update(kxPub, 0, kxPub.size)
        } else {
            blake.update(kxPub, 0, kxPub.size)
            blake.update(peerKxPub, 0, peerKxPub.size)
        }
        val keys = ByteArray(64)
        blake.doFinal(keys, 0)

        val rxKey = if (isServer) keys.copyOfRange(32, 64) else keys.copyOfRange(0, 32)
        val txKey = if (isServer) keys.copyOfRange(0, 32) else keys.copyOfRange(32, 64)
        val txDir = if (expectedRole == "server") "S2C" else "C2S"
        val rxDir = if (expectedRole == "server") "C2S" else "S2C"

        return SecureSession(
            remotePeerId = peerId,
            txKey = txKey,
            rxKey = rxKey,
            txSalt = nonceSalt,
            rxSalt = peerSalt,
            txDirTag = txDir,
            rxDirTag = rxDir,
            allowOutOfOrderWindow = allowOutOfOrderWindow,
        )
    }

    companion object {
        private const val TRANSCRIPT_DOMAIN = "RIGMESH-HS-V1"
        private val rng = SecureRandom()

        fun helloTranscript(role: String, edPub: ByteArray, kxPub: ByteArray, salt: ByteArray): ByteArray {
            val prefix = "$TRANSCRIPT_DOMAIN|$role|".toByteArray(StandardCharsets.US_ASCII)
            val bar = byteArrayOf('|'.code.toByte())
            return prefix + edPub + bar + kxPub + bar + salt
        }
    }
}
