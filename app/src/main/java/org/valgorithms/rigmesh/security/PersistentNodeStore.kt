package org.valgorithms.rigmesh.security

import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.nio.charset.StandardCharsets
import java.util.Base64

enum class DiscoveryPolicy(val wireValue: String) {
    OFF("off"),
    PAIRED_ONLY("paired_only"),
    LAN_ALL("lan_all");

    companion object {
        fun fromWire(raw: String?): DiscoveryPolicy = when (raw?.trim()?.lowercase()) {
            "off" -> OFF
            "paired_only" -> PAIRED_ONLY
            "all", "lan_all" -> LAN_ALL
            else -> LAN_ALL
        }
    }
}

enum class AiAutonomyTier(val wireValue: String, val rank: Int) {
    OFF("off", 0),
    OBSERVE("observe", 1),
    OPERATOR("operator", 2),
    FULL("full", 3);

    companion object {
        fun fromWire(raw: String?): AiAutonomyTier = when (raw?.trim()?.lowercase()) {
            "observe" -> OBSERVE
            "operator" -> OPERATOR
            "full" -> FULL
            else -> OFF
        }
    }
}

data class AndroidAppPrefs(
    val discoveryPolicy: DiscoveryPolicy = DiscoveryPolicy.LAN_ALL,
    val autoRefreshLanEndpoints: Boolean = true,
    val autoReconnectEnabled: Boolean = false,
    val autoReconnectPeerId: String = "",
    val lastConnectedPeerId: String = "",
    val rememberedWorkerEnabled: Boolean = false,
    val startHostOnBoot: Boolean = false,
    val unattendedRemoteControl: Boolean = false,
    val keepScreenAwakeWhileHosting: Boolean = false,
    val preferredScaleMode: String = "fit",
    val aiAutonomyTier: AiAutonomyTier = AiAutonomyTier.OFF,
    val agentUiTreeEnabled: Boolean = false,
    val agentAllowClipboard: Boolean = false,
    val agentEmergencyStopped: Boolean = false,
)

/**
 * Persists DeviceIdentity and TrustStore in an app-private directory (filesDir on Android).
 * Secret keys are written with owner-only file permissions best-effort and are never logged.
 */
class PersistentNodeStore(private val baseDir: File) {
    private val identityFile = File(baseDir, "identity.json")
    private val trustFile = File(baseDir, "trust_store.json")
    private val endpointsFile = File(baseDir, "endpoints.json")
    private val updaterPrefsFile = File(baseDir, "updater_prefs.json")
    private val appPrefsFile = File(baseDir, "app_prefs.json")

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

    @Volatile private var cachedTrustStore: TrustStore? = null
    @Volatile private var cachedTrustMtimeMs: Long = -1L
    @Volatile private var cachedTrustLength: Long = -1L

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
        cachedTrustStore = store
        cachedTrustMtimeMs = trustFile.lastModified()
        cachedTrustLength = trustFile.length()
        return store
    }

    fun loadTrustStoreCached(): TrustStore {
        val exists = trustFile.isFile
        val mtime = if (exists) trustFile.lastModified() else 0L
        val len = if (exists) trustFile.length() else 0L
        val cached = cachedTrustStore
        if (cached != null && mtime == cachedTrustMtimeMs && len == cachedTrustLength) {
            return cached
        }
        val loaded = loadTrustStore()
        if (!exists) {
            cachedTrustStore = loaded
            cachedTrustMtimeMs = 0L
            cachedTrustLength = 0L
        }
        return loaded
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
        cachedTrustStore = null
        cachedTrustMtimeMs = -1L
        cachedTrustLength = -1L
    }

    fun loadPeerEndpoints(): Map<String, String> {
        if (!endpointsFile.isFile) {
            return emptyMap()
        }
        return try {
            val obj = JSONObject(endpointsFile.readText(StandardCharsets.UTF_8))
            val epObj = obj.optJSONObject("endpoints") ?: return emptyMap()
            val out = linkedMapOf<String, String>()
            val keys = epObj.keys()
            while (keys.hasNext()) {
                val peerId = keys.next()
                val ep = epObj.optString(peerId, "").trim()
                if (peerId.isNotBlank() && ep.isNotEmpty()) {
                    out[peerId] = ep
                }
            }
            out
        } catch (_: Exception) {
            emptyMap()
        }
    }

    fun savePeerEndpoint(peerId: String, endpoint: String, updateLastHost: Boolean = true) {
        val cleanPeerId = peerId.trim()
        val cleanEndpoint = normalizeEndpoint(endpoint)
        if (cleanPeerId.isEmpty() || cleanEndpoint.isEmpty()) {
            return
        }
        ensurePrivateDir()
        val root = loadEndpointsRoot()
        val epObj = root.optJSONObject("endpoints") ?: JSONObject()
        epObj.put(cleanPeerId, cleanEndpoint)
        root.put("schema", "rigmesh.endpoints.v1")
        root.put("endpoints", epObj)
        if (updateLastHost) {
            root.put("last_host_endpoint", cleanEndpoint)
        }
        writePrivateText(endpointsFile, root.toString(2))
    }

    fun loadLastHostEndpoint(): String? {
        if (!endpointsFile.isFile) {
            return null
        }
        return try {
            val obj = JSONObject(endpointsFile.readText(StandardCharsets.UTF_8))
            obj.optString("last_host_endpoint", "").trim().takeIf { it.isNotEmpty() }
        } catch (_: Exception) {
            null
        }
    }

    fun saveLastHostEndpoint(endpoint: String) {
        val cleanEndpoint = normalizeEndpoint(endpoint)
        if (cleanEndpoint.isEmpty()) {
            return
        }
        ensurePrivateDir()
        val root = loadEndpointsRoot()
        root.put("schema", "rigmesh.endpoints.v1")
        if (!root.has("endpoints")) {
            root.put("endpoints", JSONObject())
        }
        root.put("last_host_endpoint", cleanEndpoint)
        writePrivateText(endpointsFile, root.toString(2))
    }

    fun loadAppPrefs(): AndroidAppPrefs {
        if (!appPrefsFile.isFile) {
            return AndroidAppPrefs()
        }
        return try {
            val obj = JSONObject(appPrefsFile.readText(StandardCharsets.UTF_8))
            val scaleRaw = obj.optString("preferred_scale_mode", "fit").trim().lowercase()
            val scaleMode = if (scaleRaw == "fill") "fill" else "fit"
            AndroidAppPrefs(
                discoveryPolicy = DiscoveryPolicy.fromWire(obj.optString("discovery_policy", DiscoveryPolicy.LAN_ALL.wireValue)),
                autoRefreshLanEndpoints = obj.optBoolean("auto_refresh_lan_endpoints", true),
                autoReconnectEnabled = obj.optBoolean("auto_reconnect_enabled", false),
                autoReconnectPeerId = obj.optString("auto_reconnect_peer_id", "").trim().take(64),
                lastConnectedPeerId = obj.optString("last_connected_peer_id", "").trim().take(64),
                rememberedWorkerEnabled = obj.optBoolean("remembered_worker_enabled", false),
                startHostOnBoot = obj.optBoolean("start_host_on_boot", false),
                unattendedRemoteControl = obj.optBoolean("unattended_remote_control", false),
                keepScreenAwakeWhileHosting = obj.optBoolean("keep_screen_awake_while_hosting", false),
                preferredScaleMode = scaleMode,
                aiAutonomyTier = AiAutonomyTier.fromWire(obj.optString("ai_autonomy_tier", AiAutonomyTier.OFF.wireValue)),
                agentUiTreeEnabled = obj.optBoolean("agent_ui_tree_enabled", false),
                agentAllowClipboard = obj.optBoolean("agent_allow_clipboard", false),
                agentEmergencyStopped = obj.optBoolean("agent_emergency_stopped", false),
            )
        } catch (_: Exception) {
            AndroidAppPrefs()
        }
    }

    fun saveAppPrefs(prefs: AndroidAppPrefs) {
        ensurePrivateDir()
        val scaleMode = if (prefs.preferredScaleMode.trim().lowercase() == "fill") "fill" else "fit"
        val root = JSONObject()
            .put("schema", "rigmesh.android_app_prefs.v1")
            .put("discovery_policy", prefs.discoveryPolicy.wireValue)
            .put("auto_refresh_lan_endpoints", prefs.autoRefreshLanEndpoints)
            .put("auto_reconnect_enabled", prefs.autoReconnectEnabled)
            .put("auto_reconnect_peer_id", prefs.autoReconnectPeerId.trim().take(64))
            .put("last_connected_peer_id", prefs.lastConnectedPeerId.trim().take(64))
            .put("remembered_worker_enabled", prefs.rememberedWorkerEnabled)
            .put("start_host_on_boot", prefs.startHostOnBoot)
            .put("unattended_remote_control", prefs.unattendedRemoteControl)
            .put("keep_screen_awake_while_hosting", prefs.keepScreenAwakeWhileHosting)
            .put("preferred_scale_mode", scaleMode)
            .put("ai_autonomy_tier", prefs.aiAutonomyTier.wireValue)
            .put("agent_ui_tree_enabled", prefs.agentUiTreeEnabled)
            .put("agent_allow_clipboard", prefs.agentAllowClipboard)
            .put("agent_emergency_stopped", prefs.agentEmergencyStopped)
        writePrivateText(appPrefsFile, root.toString(2))
    }

    fun updateAppPrefs(transform: (AndroidAppPrefs) -> AndroidAppPrefs): AndroidAppPrefs {
        val next = transform(loadAppPrefs())
        saveAppPrefs(next)
        return next
    }

    private fun loadEndpointsRoot(): JSONObject {
        if (!endpointsFile.isFile) {
            return JSONObject().put("schema", "rigmesh.endpoints.v1").put("endpoints", JSONObject())
        }
        return try {
            JSONObject(endpointsFile.readText(StandardCharsets.UTF_8))
        } catch (_: Exception) {
            JSONObject().put("schema", "rigmesh.endpoints.v1").put("endpoints", JSONObject())
        }
    }

    fun loadAutoUpdateEnabled(): Boolean {
        if (!updaterPrefsFile.isFile) {
            return true
        }
        return try {
            val obj = JSONObject(updaterPrefsFile.readText(StandardCharsets.UTF_8))
            obj.optBoolean("auto_update_enabled", true)
        } catch (_: Exception) {
            true
        }
    }

    fun saveAutoUpdateEnabled(enabled: Boolean) {
        ensurePrivateDir()
        val root = loadUpdaterPrefsRoot()
        root.put("schema", "rigmesh.updater_prefs.v1")
        root.put("auto_update_enabled", enabled)
        writePrivateText(updaterPrefsFile, root.toString(2))
    }

    fun loadLastUpdateEtag(): String? {
        if (!updaterPrefsFile.isFile) {
            return null
        }
        return try {
            val obj = JSONObject(updaterPrefsFile.readText(StandardCharsets.UTF_8))
            obj.optString("last_etag", "").trim().takeIf { it.isNotEmpty() }
        } catch (_: Exception) {
            null
        }
    }

    fun saveLastUpdateEtag(etag: String?) {
        ensurePrivateDir()
        val root = loadUpdaterPrefsRoot()
        root.put("schema", "rigmesh.updater_prefs.v1")
        if (etag.isNullOrBlank()) {
            root.remove("last_etag")
        } else {
            root.put("last_etag", etag.trim())
        }
        writePrivateText(updaterPrefsFile, root.toString(2))
    }

    private fun loadUpdaterPrefsRoot(): JSONObject {
        if (!updaterPrefsFile.isFile) {
            return JSONObject().put("schema", "rigmesh.updater_prefs.v1").put("auto_update_enabled", true)
        }
        return try {
            JSONObject(updaterPrefsFile.readText(StandardCharsets.UTF_8))
        } catch (_: Exception) {
            JSONObject().put("schema", "rigmesh.updater_prefs.v1").put("auto_update_enabled", true)
        }
    }

    private fun normalizeEndpoint(endpoint: String): String {
        return endpoint.trim()
            .replace(Regex("^(tcp|udp)://", RegexOption.IGNORE_CASE), "")
            .trimEnd('/')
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
