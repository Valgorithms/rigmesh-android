package org.valgorithms.rigmesh.network

import org.json.JSONArray
import org.json.JSONObject
import org.valgorithms.rigmesh.protocol.PrivacySanitizer

/**
 * Authenticated AEAD cipher suites supported for Rigmesh sessions.
 * Matches Valgorithms\Rigmesh\Protocol\Enum\CipherSuite wire values.
 */
enum class CipherSuite(val wireName: String) {
    XChaCha20Poly1305("xchacha20-poly1305"),
    Aes256Gcm("aes-256-gcm"),
    Aegis256("aegis-256"),
    ;

    companion object {
        fun fromWireName(value: String?): CipherSuite? =
            entries.firstOrNull { it.wireName == value?.trim()?.lowercase() }
    }
}

/**
 * Adaptive traffic protection and transport-tuning profiles for different network conditions.
 * Matches Valgorithms\Rigmesh\Protocol\Enum\TrafficProfile wire values.
 */
enum class TrafficProfile(val wireName: String) {
    Auto("auto"),
    DirectLan("direct_lan"),
    Bluetooth("bluetooth"),
    PublicWifi("public_wifi"),
    StrictFirewall("strict_firewall"),
    CellularMetered("cellular_metered"),
    ;

    companion object {
        fun fromWireName(value: String?): TrafficProfile? =
            entries.firstOrNull { it.wireName == value?.trim()?.lowercase() }
    }
}

/**
 * Ordered connectivity path kinds used for direct-first connection and public-network failover.
 * Matches Valgorithms\Rigmesh\Protocol\Enum\NetworkPathKind wire values.
 */
enum class NetworkPathKind(val wireName: String) {
    DirectLanTcp("direct_lan_tcp"),
    BluetoothPan("bluetooth_pan"),
    BluetoothRfcomm("bluetooth_rfcomm"),
    DirectWanUdp("direct_wan_udp"),
    DirectWanTcp("direct_wan_tcp"),
    TlsTcp("tls_tcp"),
    BlindRelayTcp("blind_relay_tcp"),
    BlindRelayTls("blind_relay_tls"),
    ;

    companion object {
        fun fromWireName(value: String?): NetworkPathKind? =
            entries.firstOrNull { it.wireName == value?.trim()?.lowercase() }
    }
}

/**
 * Classification of a shared network route exposed by a Rigmesh peer.
 * Matches Valgorithms\Rigmesh\Protocol\Enum\NetworkRouteKind wire values.
 */
enum class NetworkRouteKind(val wireName: String) {
    Loopback("loopback"),
    LanForward("lan_forward"),
    InternetProxy("internet_proxy"),
    VpnExit("vpn_exit"),
    ;

    companion object {
        fun fromWireName(value: String?): NetworkRouteKind? =
            entries.firstOrNull { it.wireName == value?.trim()?.lowercase() }
    }
}

/**
 * Local loopback proxy protocol exposed to applications on the client device.
 * Matches Valgorithms\Rigmesh\Protocol\Enum\ProxyProtocol wire values.
 */
enum class ProxyProtocol(val wireName: String) {
    Socks5("socks5"),
    HttpConnect("http_connect"),
    ;

    companion object {
        fun fromWireName(value: String?): ProxyProtocol? =
            entries.firstOrNull { it.wireName == value?.trim()?.lowercase() }
    }
}

/**
 * Transport and traffic-shaping parameters for a resolved TrafficProfile.
 */
data class TrafficProfileConfig(
    val profile: TrafficProfile,
    val paddingBucketBytes: Int,
    val maxChunkBytes: Int,
    val keepaliveSeconds: Int,
    val requireOuterTls: Boolean,
    val preferredPaths: List<NetworkPathKind>,
    val preferredCiphers: List<CipherSuite> = listOf(CipherSuite.Aes256Gcm, CipherSuite.XChaCha20Poly1305),
) {
    init {
        require(paddingBucketBytes >= 0) { "paddingBucketBytes must be non-negative." }
        require(maxChunkBytes > 0) { "maxChunkBytes must be positive." }
        require(keepaliveSeconds > 0) { "keepaliveSeconds must be positive." }
        require(preferredPaths.isNotEmpty()) { "preferredPaths must not be empty." }
    }

    companion object {
        fun forProfile(profile: TrafficProfile): TrafficProfileConfig = when (profile) {
            TrafficProfile.DirectLan -> TrafficProfileConfig(
                profile = TrafficProfile.DirectLan,
                paddingBucketBytes = 0,
                maxChunkBytes = 65_536,
                keepaliveSeconds = 60,
                requireOuterTls = false,
                preferredPaths = listOf(
                    NetworkPathKind.DirectLanTcp,
                    NetworkPathKind.DirectWanUdp,
                    NetworkPathKind.DirectWanTcp,
                    NetworkPathKind.TlsTcp,
                    NetworkPathKind.BlindRelayTcp,
                    NetworkPathKind.BlindRelayTls,
                ),
            )

            TrafficProfile.Bluetooth -> TrafficProfileConfig(
                profile = TrafficProfile.Bluetooth,
                paddingBucketBytes = 0,
                maxChunkBytes = 1_024,
                keepaliveSeconds = 45,
                requireOuterTls = false,
                preferredPaths = listOf(
                    NetworkPathKind.BluetoothPan,
                    NetworkPathKind.BluetoothRfcomm,
                    NetworkPathKind.DirectLanTcp,
                    NetworkPathKind.TlsTcp,
                    NetworkPathKind.BlindRelayTls,
                ),
                preferredCiphers = listOf(
                    CipherSuite.XChaCha20Poly1305,
                    CipherSuite.Aes256Gcm,
                ),
            )

            TrafficProfile.PublicWifi, TrafficProfile.Auto -> TrafficProfileConfig(
                profile = TrafficProfile.PublicWifi,
                paddingBucketBytes = 256,
                maxChunkBytes = 16_384,
                keepaliveSeconds = 25,
                requireOuterTls = true,
                preferredPaths = listOf(
                    NetworkPathKind.TlsTcp,
                    NetworkPathKind.BlindRelayTls,
                    NetworkPathKind.DirectWanUdp,
                    NetworkPathKind.DirectWanTcp,
                    NetworkPathKind.BlindRelayTcp,
                ),
            )

            TrafficProfile.StrictFirewall -> TrafficProfileConfig(
                profile = TrafficProfile.StrictFirewall,
                paddingBucketBytes = 512,
                maxChunkBytes = 16_384,
                keepaliveSeconds = 15,
                requireOuterTls = true,
                preferredPaths = listOf(
                    NetworkPathKind.BlindRelayTls,
                    NetworkPathKind.TlsTcp,
                ),
            )

            TrafficProfile.CellularMetered -> TrafficProfileConfig(
                profile = TrafficProfile.CellularMetered,
                paddingBucketBytes = 0,
                maxChunkBytes = 1_200,
                keepaliveSeconds = 45,
                requireOuterTls = false,
                preferredPaths = listOf(
                    NetworkPathKind.DirectWanUdp,
                    NetworkPathKind.TlsTcp,
                    NetworkPathKind.DirectWanTcp,
                    NetworkPathKind.BlindRelayTls,
                    NetworkPathKind.BlindRelayTcp,
                ),
            )
        }
    }
}

/**
 * Snapshot of observed local network conditions used by NetworkConditionDetector in Auto mode.
 */
data class ObservedNetworkConditions(
    val isLanReachable: Boolean = false,
    val isWifi: Boolean = false,
    val isPublicOrCaptiveWifi: Boolean = false,
    val isCellular: Boolean = false,
    val isMetered: Boolean = false,
    val udpBlocked: Boolean = false,
    val directTcpBlocked: Boolean = false,
    val symmetricNat: Boolean = false,
    val isBluetooth: Boolean = false,
)

/**
 * Selects a concrete TrafficProfile in Auto mode from observed link conditions.
 */
object NetworkConditionDetector {
    fun detectProfile(conditions: ObservedNetworkConditions): TrafficProfile {
        if (conditions.udpBlocked || conditions.directTcpBlocked) {
            return TrafficProfile.StrictFirewall
        }
        if (conditions.isPublicOrCaptiveWifi) {
            return TrafficProfile.PublicWifi
        }
        if (conditions.isBluetooth && !conditions.isLanReachable && !conditions.isWifi && !conditions.isCellular) {
            return TrafficProfile.Bluetooth
        }
        if (conditions.isCellular || (conditions.isMetered && !conditions.isLanReachable)) {
            return TrafficProfile.CellularMetered
        }
        if (conditions.isLanReachable && !conditions.isMetered) {
            return TrafficProfile.DirectLan
        }
        if (!conditions.isLanReachable) {
            return TrafficProfile.PublicWifi
        }
        return TrafficProfile.DirectLan
    }

    fun resolveConfig(
        requestedProfile: TrafficProfile,
        conditions: ObservedNetworkConditions,
    ): TrafficProfileConfig {
        val effective = if (requestedProfile == TrafficProfile.Auto) {
            detectProfile(conditions)
        } else {
            requestedProfile
        }
        return TrafficProfileConfig.forProfile(effective)
    }
}

/**
 * Public-safe descriptor of a peer's network-sharing and exit-node capabilities.
 * Wire-compatible with Valgorithms\Rigmesh\Protocol\Dto\NetworkExitDescriptor.
 */
data class NetworkExitDescriptor(
    val peerId: String,
    val loopbackTunnelEnabled: Boolean = false,
    val lanForwardEnabled: Boolean = false,
    val internetProxyEnabled: Boolean = false,
    val vpnExitEnabled: Boolean = false,
    val supportedCiphers: List<CipherSuite> = listOf(CipherSuite.XChaCha20Poly1305),
    val supportedPaths: List<NetworkPathKind> = listOf(NetworkPathKind.DirectLanTcp),
    val defaultProfile: TrafficProfile = TrafficProfile.Auto,
    val maxBitrateKbps: Int = 0,
    val maxConcurrentStreams: Int = 0,
    val activeStreams: Int = 0,
    val onBattery: Boolean = false,
    val onMeteredNetwork: Boolean = false,
    val provenance: String = "untested",
    val osEnv: String = "android",
) {
    fun toJson(): JSONObject = JSONObject()
        .put("peer_id", PrivacySanitizer.sanitizeString(peerId))
        .put("loopback_tunnel_enabled", loopbackTunnelEnabled)
        .put("lan_forward_enabled", lanForwardEnabled)
        .put("internet_proxy_enabled", internetProxyEnabled)
        .put("vpn_exit_enabled", vpnExitEnabled)
        .put("supported_ciphers", JSONArray(supportedCiphers.map { it.wireName }))
        .put("supported_paths", JSONArray(supportedPaths.map { it.wireName }))
        .put("default_profile", defaultProfile.wireName)
        .put("max_bitrate_kbps", maxOf(0, maxBitrateKbps))
        .put("max_concurrent_streams", maxOf(0, maxConcurrentStreams))
        .put("active_streams", maxOf(0, activeStreams))
        .put("on_battery", onBattery)
        .put("on_metered_network", onMeteredNetwork)
        .put("provenance", provenance)
        .put("os_env", osEnv)

    companion object {
        fun fromJson(obj: JSONObject): NetworkExitDescriptor {
            val ciphers = mutableListOf<CipherSuite>()
            val rawCiphers = obj.optJSONArray("supported_ciphers")
            if (rawCiphers != null) {
                for (i in 0 until rawCiphers.length()) {
                    val parsed = CipherSuite.fromWireName(rawCiphers.optString(i))
                    if (parsed != null && parsed !in ciphers) ciphers.add(parsed)
                }
            }
            if (ciphers.isEmpty()) ciphers.add(CipherSuite.XChaCha20Poly1305)

            val paths = mutableListOf<NetworkPathKind>()
            val rawPaths = obj.optJSONArray("supported_paths")
            if (rawPaths != null) {
                for (i in 0 until rawPaths.length()) {
                    val parsed = NetworkPathKind.fromWireName(rawPaths.optString(i))
                    if (parsed != null && parsed !in paths) paths.add(parsed)
                }
            }
            if (paths.isEmpty()) paths.add(NetworkPathKind.DirectLanTcp)

            return NetworkExitDescriptor(
                peerId = PrivacySanitizer.sanitizeString(obj.optString("peer_id", "")),
                loopbackTunnelEnabled = obj.optBoolean("loopback_tunnel_enabled", false),
                lanForwardEnabled = obj.optBoolean("lan_forward_enabled", false),
                internetProxyEnabled = obj.optBoolean("internet_proxy_enabled", false),
                vpnExitEnabled = obj.optBoolean("vpn_exit_enabled", false),
                supportedCiphers = ciphers,
                supportedPaths = paths,
                defaultProfile = TrafficProfile.fromWireName(obj.optString("default_profile", "auto")) ?: TrafficProfile.Auto,
                maxBitrateKbps = maxOf(0, obj.optInt("max_bitrate_kbps", 0)),
                maxConcurrentStreams = maxOf(0, obj.optInt("max_concurrent_streams", 0)),
                activeStreams = maxOf(0, obj.optInt("active_streams", 0)),
                onBattery = obj.optBoolean("on_battery", false),
                onMeteredNetwork = obj.optBoolean("on_metered_network", false),
                provenance = obj.optString("provenance", "untested"),
                osEnv = obj.optString("os_env", "unknown"),
            )
        }
    }
}

/**
 * Public-safe descriptor of an allowlisted service or LAN-peripheral route on a peer.
 * Wire-compatible with Valgorithms\Rigmesh\Protocol\Dto\NetworkRouteDescriptor.
 */
data class NetworkRouteDescriptor(
    val routeId: String,
    val displayName: String,
    val kind: NetworkRouteKind,
    val transport: String = "tcp",
    val port: Int = 0,
    val peerId: String? = null,
    val provenance: String = "measured",
    val osEnv: String = "android",
) {
    fun toJson(): JSONObject = JSONObject()
        .put("route_id", PrivacySanitizer.sanitizeString(routeId))
        .put("display_name", PrivacySanitizer.sanitizeString(displayName))
        .put("kind", kind.wireName)
        .put("transport", normalizeTransport(transport))
        .put("port", port.coerceIn(0, 65_535))
        .put("peer_id", peerId?.let { PrivacySanitizer.sanitizeString(it) } ?: JSONObject.NULL)
        .put("provenance", provenance)
        .put("os_env", osEnv)

    companion object {
        private val allowedTransports = setOf("tcp", "udp")

        private fun normalizeTransport(value: String): String {
            val norm = value.trim().lowercase()
            return if (norm in allowedTransports) norm else "tcp"
        }

        fun fromJson(obj: JSONObject): NetworkRouteDescriptor {
            val rawPeerId = if (obj.has("peer_id") && !obj.isNull("peer_id")) obj.optString("peer_id") else null
            return NetworkRouteDescriptor(
                routeId = PrivacySanitizer.sanitizeString(obj.optString("route_id", "")),
                displayName = PrivacySanitizer.sanitizeString(obj.optString("display_name", "")),
                kind = NetworkRouteKind.fromWireName(obj.optString("kind", "loopback")) ?: NetworkRouteKind.Loopback,
                transport = normalizeTransport(obj.optString("transport", "tcp")),
                port = obj.optInt("port", 0).coerceIn(0, 65_535),
                peerId = rawPeerId?.let { PrivacySanitizer.sanitizeString(it) },
                provenance = obj.optString("provenance", "untested"),
                osEnv = obj.optString("os_env", "unknown"),
            )
        }
    }
}

/**
 * Public-safe status descriptor of an active client-side tunnel or loopback proxy listener.
 * Wire-compatible with Valgorithms\Rigmesh\Protocol\Dto\NetworkTunnelDescriptor.
 */
data class NetworkTunnelDescriptor(
    val tunnelId: String,
    val kind: NetworkRouteKind,
    val localPort: Int,
    val remotePeerId: String,
    val proxyProtocol: ProxyProtocol? = null,
    val routeId: String? = null,
    val cipherSuite: CipherSuite = CipherSuite.XChaCha20Poly1305,
    val trafficProfile: TrafficProfile = TrafficProfile.Auto,
    val activePathKind: NetworkPathKind = NetworkPathKind.DirectLanTcp,
    val failoverCount: Int = 0,
    val activeStreams: Int = 0,
    val bytesTx: Long = 0L,
    val bytesRx: Long = 0L,
    val createdUnix: Long = 0L,
) {
    fun toJson(): JSONObject = JSONObject()
        .put("tunnel_id", PrivacySanitizer.sanitizeString(tunnelId))
        .put("kind", kind.wireName)
        .put("local_port", localPort.coerceIn(0, 65_535))
        .put("remote_peer_id", PrivacySanitizer.sanitizeString(remotePeerId))
        .put("proxy_protocol", proxyProtocol?.wireName ?: JSONObject.NULL)
        .put("route_id", routeId?.let { PrivacySanitizer.sanitizeString(it) } ?: JSONObject.NULL)
        .put("cipher_suite", cipherSuite.wireName)
        .put("traffic_profile", trafficProfile.wireName)
        .put("active_path_kind", activePathKind.wireName)
        .put("failover_count", maxOf(0, failoverCount))
        .put("active_streams", maxOf(0, activeStreams))
        .put("bytes_tx", maxOf(0L, bytesTx))
        .put("bytes_rx", maxOf(0L, bytesRx))
        .put("created_unix", maxOf(0L, createdUnix))

    companion object {
        fun fromJson(obj: JSONObject): NetworkTunnelDescriptor {
            val rawProxy = if (obj.has("proxy_protocol") && !obj.isNull("proxy_protocol")) obj.optString("proxy_protocol") else null
            val rawRoute = if (obj.has("route_id") && !obj.isNull("route_id")) obj.optString("route_id") else null
            return NetworkTunnelDescriptor(
                tunnelId = PrivacySanitizer.sanitizeString(obj.optString("tunnel_id", "")),
                kind = NetworkRouteKind.fromWireName(obj.optString("kind", "loopback")) ?: NetworkRouteKind.Loopback,
                localPort = obj.optInt("local_port", 0).coerceIn(0, 65_535),
                remotePeerId = PrivacySanitizer.sanitizeString(obj.optString("remote_peer_id", "")),
                proxyProtocol = ProxyProtocol.fromWireName(rawProxy),
                routeId = rawRoute?.let { PrivacySanitizer.sanitizeString(it) },
                cipherSuite = CipherSuite.fromWireName(obj.optString("cipher_suite", "xchacha20-poly1305"))
                    ?: CipherSuite.XChaCha20Poly1305,
                trafficProfile = TrafficProfile.fromWireName(obj.optString("traffic_profile", "auto"))
                    ?: TrafficProfile.Auto,
                activePathKind = NetworkPathKind.fromWireName(obj.optString("active_path_kind", "direct_lan_tcp"))
                    ?: NetworkPathKind.DirectLanTcp,
                failoverCount = maxOf(0, obj.optInt("failover_count", 0)),
                activeStreams = maxOf(0, obj.optInt("active_streams", 0)),
                bytesTx = maxOf(0L, obj.optLong("bytes_tx", 0L)),
                bytesRx = maxOf(0L, obj.optLong("bytes_rx", 0L)),
                createdUnix = maxOf(0L, obj.optLong("created_unix", 0L)),
            )
        }
    }
}
