package org.valgorithms.rigmesh.security

import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.nio.charset.StandardCharsets
import java.util.Base64

/**
 * Persists DeviceIdentity and TrustStore in an app-private directory (filesDir on Android).
 * Secret keys are written with owner-only file permissions best-effort and are never logged.
 */
class PersistentNodeStore(private val baseDir: File) {
    private val identityFile = File(baseDir, "identity.json")
    private val trustFile = File(baseDir, "trust_store.json")

    fun loadOrCreateIdentity(): DeviceIdentity {
        if (identityFile.isFile) {
            val obj = JSONObject(identityFile.readText(StandardCharsets.UTF_8))
            val dec = Base64.getDecoder()
            val pub = dec.decode(obj.getString("ed25519_pub"))
            val seed = dec.decode(obj.getString("ed25519_seed"))
            return DeviceIdentity(pub, seed)
        }
        val fresh = DeviceIdentity.generate()
        saveIdentity(fresh)
        return fresh
    }

    fun saveIdentity(identity: DeviceIdentity) {
        ensurePrivateDir()
        val obj = JSONObject()
            .put("peer_id", identity.peerId)
            .put("ed25519_pub", Base64.getEncoder().encodeToString(identity.publicKey))
            .put("ed25519_seed", identity.exportSecretSeedBase64())
        writePrivateText(identityFile, obj.toString(2))
    }

    fun loadTrustStore(): TrustStore {
        val store = TrustStore()
        if (!trustFile.isFile) {
            return store
        }
        val arr = JSONArray(trustFile.readText(StandardCharsets.UTF_8))
        val dec = Base64.getDecoder()
        for (i in 0 until arr.length()) {
            val o = arr.getJSONObject(i)
            val pub = dec.decode(o.getString("public_key_b64"))
            val scopes = mutableSetOf<String>()
            val sArr = o.optJSONArray("scopes") ?: JSONArray()
            for (j in 0 until sArr.length()) {
                scopes.add(sArr.getString(j))
            }
            store.trust(
                TrustedPeer(
                    peerId = o.getString("peer_id"),
                    publicKey = pub,
                    label = o.optString("label", "paired-peer"),
                    scopes = scopes,
                    revoked = o.optBoolean("revoked", false),
                )
            )
        }
        return store
    }

    fun saveTrustStore(trustStore: TrustStore) {
        ensurePrivateDir()
        val arr = JSONArray()
        val enc = Base64.getEncoder()
        for (peer in trustStore.allPeers()) {
            val scopes = JSONArray()
            peer.scopes.sorted().forEach { scopes.put(it) }
            arr.put(
                JSONObject()
                    .put("peer_id", peer.peerId)
                    .put("public_key_b64", enc.encodeToString(peer.publicKey))
                    .put("label", peer.label)
                    .put("scopes", scopes)
                    .put("revoked", peer.revoked)
            )
        }
        writePrivateText(trustFile, arr.toString(2))
    }

    private fun ensurePrivateDir() {
        if (!baseDir.exists()) {
            baseDir.mkdirs()
        }
        baseDir.setReadable(false, false)
        baseDir.setWritable(false, false)
        baseDir.setExecutable(false, false)
        baseDir.setReadable(true, true)
        baseDir.setWritable(true, true)
        baseDir.setExecutable(true, true)
    }

    private fun writePrivateText(file: File, content: String) {
        file.writeText(content, StandardCharsets.UTF_8)
        file.setReadable(false, false)
        file.setWritable(false, false)
        file.setExecutable(false, false)
        file.setReadable(true, true)
        file.setWritable(true, true)
    }
}
