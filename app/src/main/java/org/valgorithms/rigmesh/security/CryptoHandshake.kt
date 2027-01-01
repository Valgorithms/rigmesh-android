package org.valgorithms.rigmesh.security

import org.bouncycastle.crypto.InvalidCipherTextException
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
import org.json.JSONArray
import org.json.JSONObject
import org.valgorithms.rigmesh.network.CipherSuite
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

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

/**
 * JCA AES-256-GCM AEAD helper matching PHP libsodium `sodium_crypto_aead_aes256gcm_{encrypt,decrypt}`
 * with a 12-byte nonce (`salt[0..3] || seqBytes`) and 128-bit authentication tag.
 */
object Aes256GcmAead {
    private const val TAG_BITS = 128

    val isAvailable: Boolean by lazy {
        try {
            Cipher.getInstance("AES/GCM/NoPadding")
            true
        } catch (_: Exception) {
            false
        }
    }

    fun encrypt(plaintext: ByteArray, ad: ByteArray, nonce12: ByteArray, key: ByteArray): ByteArray {
        require(nonce12.size == 12 && key.size == 32) { "Invalid AES-256-GCM key or nonce length." }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_BITS, nonce12))
        cipher.updateAAD(ad)
        return cipher.doFinal(plaintext)
    }

    fun decrypt(ciphertextAndTag: ByteArray, ad: ByteArray, nonce12: ByteArray, key: ByteArray): ByteArray {
        require(nonce12.size == 12 && key.size == 32) { "Invalid AES-256-GCM key or nonce length." }
        try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_BITS, nonce12))
            cipher.updateAAD(ad)
            return cipher.doFinal(ciphertextAndTag)
        } catch (e: GeneralSecurityException) {
            throw SecurityException("AEAD authentication tag verification failed.", e)
        }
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
    val cipherSuite: CipherSuite = CipherSuite.XChaCha20Poly1305,
    val paddingBucketBytes: Int = 0,
) {
    private val txLock = Any()
    private val rxLock = Any()
    private var sendSeq: Long = 0L
    private var recvSeq: Long = 0L
    private val replayWindowWords: LongArray = LongArray(REPLAY_WINDOW_WORDS)
    private var bytesEncryptedCount: Long = 0L
    private var bytesDecryptedCount: Long = 0L
    private val txNoncePrefix: ByteArray
    private val rxNoncePrefix: ByteArray
    private val txAdPrefix: ByteArray
    private val rxAdPrefix: ByteArray

    init {
        require(txKey.size == 32 && rxKey.size == 32) { "Invalid AEAD session key length." }
        require(txSalt.size == 16 && rxSalt.size == 16) { "Invalid AEAD nonce salt length." }
        require(paddingBucketBytes in 0..MAX_PADDING_BUCKET_BYTES) {
            "Padding bucket must be between 0 and $MAX_PADDING_BUCKET_BYTES bytes."
        }
        require(isCipherAvailable(cipherSuite)) {
            "Cipher suite '${cipherSuite.wireName}' is not available on this host."
        }
        txNoncePrefix = deriveNoncePrefix(cipherSuite, txSalt, txDirTag)
        rxNoncePrefix = deriveNoncePrefix(cipherSuite, rxSalt, rxDirTag)
        txAdPrefix = txDirTag.toByteArray(StandardCharsets.US_ASCII)
        rxAdPrefix = rxDirTag.toByteArray(StandardCharsets.US_ASCII)
    }

    fun sendSeq(): Long = synchronized(txLock) { sendSeq }

    fun recvSeq(): Long = synchronized(rxLock) { recvSeq }

    fun bytesEncrypted(): Long = synchronized(txLock) { bytesEncryptedCount }

    fun bytesDecrypted(): Long = synchronized(rxLock) { bytesDecryptedCount }

    fun needsRekey(maxBytes: Long = DEFAULT_REKEY_MAX_BYTES, maxPackets: Long = DEFAULT_REKEY_MAX_PACKETS): Boolean {
        val txBytes: Long
        val sSeq: Long
        synchronized(txLock) {
            txBytes = bytesEncryptedCount
            sSeq = sendSeq
        }
        val rxBytes: Long
        val rSeq: Long
        synchronized(rxLock) {
            rxBytes = bytesDecryptedCount
            rSeq = recvSeq
        }
        return (txBytes + rxBytes) >= maxBytes || sSeq >= maxPackets || rSeq >= maxPackets
    }

    /**
     * Derive a fresh forward-secret SecureSession for the next key epoch using keyed BLAKE2b
     * matching PHP libsodium `sodium_crypto_generichash`.
     */
    fun rekey(epoch: Int = 1): SecureSession {
        val nextTxKey = keyedBlake2b("RIGMESH-REKEY-KEY|$txDirTag|$epoch".toByteArray(StandardCharsets.US_ASCII), txKey, 32)
        val nextRxKey = keyedBlake2b("RIGMESH-REKEY-KEY|$rxDirTag|$epoch".toByteArray(StandardCharsets.US_ASCII), rxKey, 32)
        val nextTxSalt = keyedBlake2b("RIGMESH-REKEY-SALT|$txDirTag|$epoch".toByteArray(StandardCharsets.US_ASCII), txSalt, 16)
        val nextRxSalt = keyedBlake2b("RIGMESH-REKEY-SALT|$rxDirTag|$epoch".toByteArray(StandardCharsets.US_ASCII), rxSalt, 16)

        return SecureSession(
            remotePeerId = remotePeerId,
            txKey = nextTxKey,
            rxKey = nextRxKey,
            txSalt = nextTxSalt,
            rxSalt = nextRxSalt,
            txDirTag = txDirTag,
            rxDirTag = rxDirTag,
            allowOutOfOrderWindow = allowOutOfOrderWindow,
            cipherSuite = cipherSuite,
            paddingBucketBytes = paddingBucketBytes,
        )
    }

    fun encrypt(plaintext: ByteArray): ByteArray = synchronized(txLock) {
        sendSeq += 1L
        val seqBytes = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(sendSeq).array()
        val inner = applyPadding(plaintext)
        val nonce = txNoncePrefix + seqBytes
        val ad = txAdPrefix + seqBytes
        val ct = when (cipherSuite) {
            CipherSuite.XChaCha20Poly1305 -> XChaCha20Poly1305.encrypt(inner, ad, nonce, txKey)
            CipherSuite.Aes256Gcm -> Aes256GcmAead.encrypt(inner, ad, nonce, txKey)
            CipherSuite.Aegis256 -> throw UnsupportedOperationException("AEGIS-256 is not available on this host.")
        }
        bytesEncryptedCount += inner.size.toLong()
        seqBytes + ct
    }

    fun decrypt(packet: ByteArray): ByteArray = synchronized(rxLock) {
        val tagBytes = 16
        if (packet.size < 8 + tagBytes) {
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
        } else if (recvSeq > 0L && seq <= recvSeq) {
            val delta = recvSeq - seq
            if (isReplaySeen(delta)) {
                throw SecurityException("Replay or out-of-window encrypted packet rejected.")
            }
        }

        val ct = packet.copyOfRange(8, packet.size)
        val nonce = rxNoncePrefix + seqBytes
        val ad = rxAdPrefix + seqBytes
        val inner = try {
            when (cipherSuite) {
                CipherSuite.XChaCha20Poly1305 -> XChaCha20Poly1305.decrypt(ct, ad, nonce, rxKey)
                CipherSuite.Aes256Gcm -> Aes256GcmAead.decrypt(ct, ad, nonce, rxKey)
                CipherSuite.Aegis256 -> throw UnsupportedOperationException("AEGIS-256 is not available on this host.")
            }
        } catch (e: InvalidCipherTextException) {
            throw SecurityException("AEAD authentication tag verification failed.", e)
        }

        val plaintext = stripPadding(inner)

        if (!allowOutOfOrderWindow) {
            recvSeq = seq
        } else {
            recordReplaySeq(seq)
        }
        bytesDecryptedCount += inner.size.toLong()
        plaintext
    }

    private fun isReplaySeen(delta: Long): Boolean {
        if (delta >= REPLAY_WINDOW_SIZE.toLong()) {
            return true
        }
        val d = delta.toInt()
        val wordIdx = d ushr 6
        val bitIdx = d and 63
        return ((replayWindowWords[wordIdx] ushr bitIdx) and 1L) != 0L
    }

    private fun recordReplaySeq(seq: Long) {
        if (recvSeq == 0L) {
            recvSeq = seq
            replayWindowWords.fill(0L)
            replayWindowWords[0] = 1L
            return
        }
        if (seq > recvSeq) {
            val shift = seq - recvSeq
            if (shift >= REPLAY_WINDOW_SIZE.toLong()) {
                replayWindowWords.fill(0L)
                replayWindowWords[0] = 1L
            } else {
                val s = shift.toInt()
                val wordShift = s ushr 6
                val bitShift = s and 63
                if (bitShift == 0) {
                    for (i in REPLAY_WINDOW_WORDS - 1 downTo wordShift) {
                        replayWindowWords[i] = replayWindowWords[i - wordShift]
                    }
                } else {
                    val carryShift = 64 - bitShift
                    for (i in REPLAY_WINDOW_WORDS - 1 downTo wordShift + 1) {
                        replayWindowWords[i] = (replayWindowWords[i - wordShift] shl bitShift) or
                            (replayWindowWords[i - wordShift - 1] ushr carryShift)
                    }
                    replayWindowWords[wordShift] = replayWindowWords[0] shl bitShift
                }
                for (i in 0 until wordShift) {
                    replayWindowWords[i] = 0L
                }
                replayWindowWords[0] = replayWindowWords[0] or 1L
            }
            recvSeq = seq
        } else {
            val d = (recvSeq - seq).toInt()
            val wordIdx = d ushr 6
            val bitIdx = d and 63
            replayWindowWords[wordIdx] = replayWindowWords[wordIdx] or (1L shl bitIdx)
        }
    }

    private fun deriveNoncePrefix(suite: CipherSuite, salt: ByteArray, dirTag: String): ByteArray = when (suite) {
        CipherSuite.XChaCha20Poly1305 -> salt.copyOf() // 16 + 8 = 24 bytes
        CipherSuite.Aes256Gcm -> salt.copyOfRange(0, 4) // 4 + 8 = 12 bytes
        CipherSuite.Aegis256 ->
            keyedBlake2b("RIGMESH-AEGIS256-NPUB|$dirTag".toByteArray(StandardCharsets.US_ASCII), salt, 24)
    }

    private fun applyPadding(plaintext: ByteArray): ByteArray {
        if (paddingBucketBytes <= 0) {
            return plaintext
        }
        val rawLen = 4 + plaintext.size
        val bucket = paddingBucketBytes
        val target = ((maxOf(1, rawLen) + bucket - 1) / bucket) * bucket
        val out = ByteArray(target)
        ByteBuffer.wrap(out, 0, 4).order(ByteOrder.BIG_ENDIAN).putInt(plaintext.size)
        System.arraycopy(plaintext, 0, out, 4, plaintext.size)
        val padLen = target - rawLen
        if (padLen > 0) {
            val pad = ByteArray(padLen)
            rng.nextBytes(pad)
            System.arraycopy(pad, 0, out, rawLen, padLen)
        }
        return out
    }

    private fun stripPadding(inner: ByteArray): ByteArray {
        if (paddingBucketBytes <= 0) {
            return inner
        }
        if (inner.size < 4) {
            throw SecurityException("Padded AEAD payload too short.")
        }
        val realLen = ByteBuffer.wrap(inner, 0, 4).order(ByteOrder.BIG_ENDIAN).int
        if (realLen < 0 || realLen > inner.size - 4) {
            throw SecurityException("Invalid padded AEAD payload length.")
        }
        return inner.copyOfRange(4, 4 + realLen)
    }

    companion object {
        const val REPLAY_WINDOW_SIZE: Int = 512
        private const val REPLAY_WINDOW_WORDS: Int = REPLAY_WINDOW_SIZE / 64
        const val MAX_PADDING_BUCKET_BYTES: Int = 4_096
        const val DEFAULT_REKEY_MAX_BYTES: Long = 268_435_456L
        const val DEFAULT_REKEY_MAX_PACKETS: Long = 1_000_000L

        private val rng = SecureRandom()

        fun supportedCipherSuites(): List<CipherSuite> {
            val out = mutableListOf(CipherSuite.XChaCha20Poly1305)
            if (isCipherAvailable(CipherSuite.Aes256Gcm)) {
                out.add(CipherSuite.Aes256Gcm)
            }
            if (isCipherAvailable(CipherSuite.Aegis256)) {
                out.add(CipherSuite.Aegis256)
            }
            return out
        }

        fun isCipherAvailable(suite: CipherSuite): Boolean = when (suite) {
            CipherSuite.XChaCha20Poly1305 -> true
            CipherSuite.Aes256Gcm -> Aes256GcmAead.isAvailable
            CipherSuite.Aegis256 -> false
        }

        /**
         * Keyed BLAKE2b matching PHP libsodium `sodium_crypto_generichash($msg, $key, $outLenBytes)`.
         */
        fun keyedBlake2b(message: ByteArray, key: ByteArray, outLenBytes: Int): ByteArray {
            require(outLenBytes in 1..64) { "Invalid BLAKE2b output length: $outLenBytes." }
            val blake = Blake2bDigest(key, outLenBytes, null, null)
            blake.update(message, 0, message.size)
            val out = ByteArray(outLenBytes)
            blake.doFinal(out, 0)
            return out
        }
    }
}

class SessionHandshake(
    private val identity: DeviceIdentity,
    private val trustStore: TrustStore,
    private val isServer: Boolean,
    preferredCiphers: List<CipherSuite>? = null,
    val paddingBucketBytes: Int = 0,
) {
    private val kxPriv: X25519PrivateKeyParameters = X25519PrivateKeyParameters(rng)
    private val kxPub: ByteArray = kxPriv.generatePublicKey().encoded
    private val nonceSalt: ByteArray = ByteArray(16).also { rng.nextBytes(it) }
    private val preferredCiphers: List<CipherSuite>?

    init {
        require(paddingBucketBytes in 0..SecureSession.MAX_PADDING_BUCKET_BYTES) {
            "Padding bucket must be between 0 and ${SecureSession.MAX_PADDING_BUCKET_BYTES} bytes."
        }
        if (preferredCiphers != null) {
            val filtered = mutableListOf<CipherSuite>()
            for (suite in preferredCiphers) {
                if (SecureSession.isCipherAvailable(suite) && suite !in filtered) {
                    filtered.add(suite)
                }
            }
            require(filtered.isNotEmpty()) {
                "At least one locally supported CipherSuite must be provided."
            }
            this.preferredCiphers = filtered
        } else {
            this.preferredCiphers = null
        }
    }

    fun createHello(): JSONObject {
        val role = if (isServer) "server" else "client"
        val enc = Base64.getEncoder()
        if (preferredCiphers == null && paddingBucketBytes == 0) {
            val transcript = helloTranscript(role, identity.publicKey, kxPub, nonceSalt)
            val sig = identity.sign(transcript)
            return JSONObject()
                .put("role", role)
                .put("ed25519_pub", enc.encodeToString(identity.publicKey))
                .put("x25519_pub", enc.encodeToString(kxPub))
                .put("salt", enc.encodeToString(nonceSalt))
                .put("sig", enc.encodeToString(sig))
        }

        val ciphers = preferredCiphers ?: listOf(CipherSuite.XChaCha20Poly1305)
        val cipherNames = ciphers.map { it.wireName }
        val transcript = helloTranscriptV2(
            role = role,
            edPub = identity.publicKey,
            kxPub = kxPub,
            salt = nonceSalt,
            cipherNames = cipherNames,
            paddingBucketBytes = paddingBucketBytes,
        )
        val sig = identity.sign(transcript)
        return JSONObject()
            .put("hs_version", 2)
            .put("role", role)
            .put("ed25519_pub", enc.encodeToString(identity.publicKey))
            .put("x25519_pub", enc.encodeToString(kxPub))
            .put("salt", enc.encodeToString(nonceSalt))
            .put("ciphers", JSONArray(cipherNames))
            .put("padding_bucket", paddingBucketBytes)
            .put("sig", enc.encodeToString(sig))
    }

    fun complete(peerHello: JSONObject, allowOutOfOrderWindow: Boolean = false): SecureSession {
        val expectedRole = if (isServer) "server" else "client"
        val expectedPeerRole = if (isServer) "client" else "server"
        if (peerHello.optString("role") != expectedPeerRole) {
            throw SecurityException("Handshake role mismatch.")
        }

        val dec = Base64.getDecoder()
        val peerEdPub: ByteArray
        val peerKxPub: ByteArray
        val peerSalt: ByteArray
        val peerSig: ByteArray
        try {
            peerEdPub = dec.decode(peerHello.getString("ed25519_pub"))
            peerKxPub = dec.decode(peerHello.getString("x25519_pub"))
            peerSalt = dec.decode(peerHello.getString("salt"))
            peerSig = dec.decode(peerHello.getString("sig"))
        } catch (e: Exception) {
            throw SecurityException("Malformed handshake payload.", e)
        }

        if (peerKxPub.size != 32 || peerSalt.size != 16 || peerEdPub.size != 32 || peerSig.size != 64) {
            throw SecurityException("Invalid ephemeral handshake lengths.")
        }

        val peerId = DeviceIdentity.peerIdFromPublicKey(peerEdPub)
        val trusted = trustStore.get(peerId)
        if (trusted == null || trusted.revoked || !MessageDigest.isEqual(trusted.publicKey, peerEdPub)) {
            throw SecurityException("Peer '$peerId' is not trusted or has been revoked.")
        }

        val peerVersion = peerHello.optInt("hs_version", 1)
        val negotiatedCipher: CipherSuite
        val negotiatedPadding: Int

        when (peerVersion) {
            2 -> {
                val rawCiphers = peerHello.optJSONArray("ciphers")
                if (rawCiphers == null || rawCiphers.length() == 0) {
                    throw SecurityException("V2 handshake missing cipher list.")
                }
                val peerCipherNames = mutableListOf<String>()
                val peerCiphers = mutableListOf<CipherSuite>()
                for (i in 0 until rawCiphers.length()) {
                    val name = rawCiphers.get(i).toString()
                    peerCipherNames.add(name)
                    val parsed = CipherSuite.fromWireName(name)
                    if (parsed != null && parsed !in peerCiphers) {
                        peerCiphers.add(parsed)
                    }
                }
                val peerPadding = peerHello.optInt("padding_bucket", 0)
                if (peerPadding !in 0..SecureSession.MAX_PADDING_BUCKET_BYTES) {
                    throw SecurityException("Invalid peer padding bucket.")
                }

                val transcript = helloTranscriptV2(
                    role = expectedPeerRole,
                    edPub = peerEdPub,
                    kxPub = peerKxPub,
                    salt = peerSalt,
                    cipherNames = peerCipherNames,
                    paddingBucketBytes = peerPadding,
                )
                if (!DeviceIdentity.verify(transcript, peerSig, peerEdPub)) {
                    throw SecurityException("Peer handshake signature verification failed.")
                }

                val localCiphers = preferredCiphers ?: listOf(CipherSuite.XChaCha20Poly1305)
                val serverOrder = if (isServer) localCiphers else peerCiphers
                val clientOrder = if (isServer) peerCiphers else localCiphers

                negotiatedCipher = serverOrder.firstOrNull { candidate ->
                    candidate in clientOrder && SecureSession.isCipherAvailable(candidate)
                } ?: throw SecurityException("No mutually supported AEAD cipher suite.")

                negotiatedPadding = if (preferredCiphers != null || paddingBucketBytes > 0) {
                    maxOf(paddingBucketBytes, peerPadding)
                } else {
                    0
                }
            }

            1 -> {
                val transcript = helloTranscript(expectedPeerRole, peerEdPub, peerKxPub, peerSalt)
                if (!DeviceIdentity.verify(transcript, peerSig, peerEdPub)) {
                    throw SecurityException("Peer handshake signature verification failed.")
                }
                val localCiphers = preferredCiphers ?: listOf(CipherSuite.XChaCha20Poly1305)
                if (CipherSuite.XChaCha20Poly1305 !in localCiphers) {
                    throw SecurityException("Legacy V1 peer requires xchacha20-poly1305.")
                }
                negotiatedCipher = CipherSuite.XChaCha20Poly1305
                negotiatedPadding = 0
            }

            else -> throw SecurityException("Unsupported handshake version: $peerVersion.")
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
            cipherSuite = negotiatedCipher,
            paddingBucketBytes = negotiatedPadding,
        )
    }

    companion object {
        private const val TRANSCRIPT_DOMAIN = "RIGMESH-HS-V1"
        private const val TRANSCRIPT_DOMAIN_V2 = "RIGMESH-HS-V2"
        private val rng = SecureRandom()

        fun helloTranscript(role: String, edPub: ByteArray, kxPub: ByteArray, salt: ByteArray): ByteArray {
            val prefix = "$TRANSCRIPT_DOMAIN|$role|".toByteArray(StandardCharsets.US_ASCII)
            val bar = byteArrayOf('|'.code.toByte())
            return prefix + edPub + bar + kxPub + bar + salt
        }

        fun helloTranscriptV2(
            role: String,
            edPub: ByteArray,
            kxPub: ByteArray,
            salt: ByteArray,
            cipherNames: List<String>,
            paddingBucketBytes: Int,
        ): ByteArray {
            val prefix = "$TRANSCRIPT_DOMAIN_V2|$role|".toByteArray(StandardCharsets.US_ASCII)
            val bar = byteArrayOf('|'.code.toByte())
            val tail = "|${cipherNames.joinToString(",")}|$paddingBucketBytes".toByteArray(StandardCharsets.US_ASCII)
            return prefix + edPub + bar + kxPub + bar + salt + tail
        }
    }
}
