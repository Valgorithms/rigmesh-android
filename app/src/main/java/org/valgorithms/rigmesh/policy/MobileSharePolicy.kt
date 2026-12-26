package org.valgorithms.rigmesh.policy

import org.valgorithms.rigmesh.network.IpRangeMatcher
import org.valgorithms.rigmesh.network.LanTargetRule
import org.valgorithms.rigmesh.network.NetworkRouteKind

data class PolicyVerdict(
    val allowed: Boolean,
    val reason: String,
)

data class NetworkShareContext(
    val routeKind: NetworkRouteKind,
    val targetPort: Int? = null,
    val targetHostOrIp: String? = null,
    val targetIsNonPublic: Boolean = false,
    val lanTargetMatched: Boolean? = null,
    val activeNetStreams: Int = 0,
    val requestedBitrateKbps: Int = 0,
    val batteryPercent: Int = 100,
    val isCharging: Boolean = true,
    val thermalStatus: Int = 0,
    val isMeteredNetwork: Boolean = false,
    val emergencyStopped: Boolean = false,
    val peerScopes: Set<String>? = null,
)

data class MobileSharePolicy(
    val minBatteryPercent: Int = 30,
    val allowOnBattery: Boolean = false,
    val pauseOnThermalModerate: Boolean = true,
    val wifiOnly: Boolean = true,
    val listenerEnabled: Boolean = false,
    val enabledScopes: Set<String> = setOf("observe"),
    val allowLoopbackTunnel: Boolean = false,
    val allowedTunnelPorts: List<Int> = emptyList(),
    val allowedLanTargets: List<String> = emptyList(),
    val allowInternetProxy: Boolean = false,
    val allowProxyOnBattery: Boolean = false,
    val allowProxyOnMetered: Boolean = false,
    val maxProxyBitrateKbps: Int = 25_000,
    val maxConcurrentNetStreams: Int = 64,
    val allowedProxyPorts: List<Int> = listOf(80, 443),
    val allowVpnExit: Boolean = false,
    val emergencyStopped: Boolean = false,
) {
    /**
     * Evaluate whether sharing local Android hardware with the rigmesh pool is safe right now.
     * thermalStatus maps to Android PowerManager.THERMAL_STATUS_* (0=NONE, 1=LIGHT, 2=MODERATE, 3+=SEVERE+).
     * Policy proactively pauses at [THERMAL_STATUS_MODERATE] (2) when [pauseOnThermalModerate] is true,
     * and always pauses at [THERMAL_STATUS_SEVERE] (3) to match AndroidTelemetryProvider throttling.
     */
    fun evaluateSharing(
        batteryPercent: Int,
        isCharging: Boolean,
        thermalStatus: Int,
        onWifi: Boolean,
    ): PolicyVerdict {
        if (emergencyStopped) {
            return PolicyVerdict(false, "Emergency stop is active on this device.")
        }
        if (!listenerEnabled) {
            return PolicyVerdict(false, "Worker sharing is turned off by default.")
        }
        if (wifiOnly && !onWifi) {
            return PolicyVerdict(false, "Paused: waiting for unmetered Wi-Fi connection (mobile/metered data blocked).")
        }
        val thermalLimit = if (pauseOnThermalModerate) THERMAL_STATUS_MODERATE else THERMAL_STATUS_SEVERE
        if (thermalStatus >= thermalLimit) {
            val label = if (thermalStatus >= THERMAL_STATUS_SEVERE) "severe/critical" else "moderate/high"
            return PolicyVerdict(false, "Paused: device temperature is $label ($thermalStatus).")
        }
        if (!isCharging && !allowOnBattery) {
            return PolicyVerdict(false, "Paused: device is on battery power (plug in charger or allow battery sharing).")
        }
        if (!isCharging && batteryPercent < minBatteryPercent) {
            return PolicyVerdict(false, "Paused: battery $batteryPercent% is below floor ($minBatteryPercent%).")
        }
        return PolicyVerdict(true, "Eligible to share hardware with paired rigmesh pool.")
    }

    fun evaluateSharing(
        batteryPercent: Int,
        isCharging: Boolean,
        thermalStatus: Int,
        wifiProvider: NetworkWifiProvider,
    ): PolicyVerdict = evaluateSharing(
        batteryPercent = batteryPercent,
        isCharging = isCharging,
        thermalStatus = thermalStatus,
        onWifi = wifiProvider.isOnUnmeteredWifi(),
    )

    /**
     * Evaluate whether a network-sharing operation (loopback tunnel, LAN forward, internet proxy,
     * or L3 VPN exit) is authorized under current device state and default-closed policy guards.
     */
    fun evaluateNetworkShare(context: NetworkShareContext): PolicyVerdict {
        if (emergencyStopped || context.emergencyStopped) {
            return PolicyVerdict(false, "Emergency stop is active on this device.")
        }
        if (!listenerEnabled) {
            return PolicyVerdict(false, "Network sharing listener is disabled by default.")
        }
        val thermalLimit = if (pauseOnThermalModerate) THERMAL_STATUS_MODERATE else THERMAL_STATUS_SEVERE
        if (context.thermalStatus >= thermalLimit) {
            val label = if (context.thermalStatus >= THERMAL_STATUS_SEVERE) "severe/critical" else "moderate/high"
            return PolicyVerdict(false, "Paused: device temperature is $label (${context.thermalStatus}).")
        }
        if (maxConcurrentNetStreams > 0 && context.activeNetStreams >= maxConcurrentNetStreams) {
            return PolicyVerdict(false, "Active network stream cap reached ($maxConcurrentNetStreams).")
        }

        val requiredScope = requiredScopeForRoute(context.routeKind)
        if (context.peerScopes != null) {
            if (!hasScope(requiredScope)) {
                return PolicyVerdict(false, "Host policy does not enable scope '$requiredScope'.")
            }
            if (!context.peerScopes.contains(requiredScope)) {
                return PolicyVerdict(false, "Peer is not granted scope '$requiredScope'.")
            }
        }

        return when (context.routeKind) {
            NetworkRouteKind.Loopback -> evaluateLoopback(context)
            NetworkRouteKind.LanForward -> evaluateLanForward(context)
            NetworkRouteKind.InternetProxy -> evaluateInternetProxy(context)
            NetworkRouteKind.VpnExit -> evaluateVpnExit(context)
        }
    }

    private fun evaluateLoopback(context: NetworkShareContext): PolicyVerdict {
        if (!allowLoopbackTunnel || allowedTunnelPorts.isEmpty()) {
            return PolicyVerdict(false, "Loopback tunneling is disabled or has no allowlisted ports.")
        }
        if (context.targetPort != null) {
            val port = context.targetPort
            if (port !in 1024..65_535 || port !in allowedTunnelPorts) {
                return PolicyVerdict(false, "Loopback tunnel port $port is not allowlisted.")
            }
        }
        return PolicyVerdict(true, "Authorized loopback tunnel.")
    }

    private fun evaluateLanForward(context: NetworkShareContext): PolicyVerdict {
        if (allowedLanTargets.isEmpty()) {
            return PolicyVerdict(false, "LAN target forwarding is disabled (no allowlisted LAN targets).")
        }
        if (context.lanTargetMatched == false) {
            return PolicyVerdict(false, "Requested LAN target is not allowlisted.")
        }
        if (context.lanTargetMatched == null) {
            val hostOrIp = context.targetHostOrIp
                ?: return PolicyVerdict(false, "LAN target host/IP or match result is required.")
            val port = context.targetPort
                ?: return PolicyVerdict(false, "LAN target port is required for allowlist matching.")
            if (!IpRangeMatcher.isIpLiteral(hostOrIp)) {
                return PolicyVerdict(false, "LAN target IP must be resolved and validated before policy evaluation.")
            }
            if (IpRangeMatcher.isLoopbackOrUnspecified(hostOrIp)) {
                return PolicyVerdict(false, "Loopback or unspecified addresses are blocked on LAN forwarding.")
            }
            val parsedRules = try {
                LanTargetRule.parseAll(allowedLanTargets)
            } catch (_: IllegalArgumentException) {
                return PolicyVerdict(false, "Invalid LAN target allowlist configuration.")
            }
            if (parsedRules.none { it.matches(hostOrIp, port) }) {
                return PolicyVerdict(false, "Requested LAN target is not allowlisted.")
            }
        }
        return PolicyVerdict(true, "Authorized LAN forward.")
    }

    private fun evaluateInternetProxy(context: NetworkShareContext): PolicyVerdict {
        if (!allowInternetProxy) {
            return PolicyVerdict(false, "Internet exit proxy is disabled by host MobileSharePolicy.")
        }
        if (!context.isCharging) {
            if (!allowProxyOnBattery) {
                return PolicyVerdict(false, "Refusing internet proxy egress while running on battery.")
            }
            if (context.batteryPercent < minBatteryPercent) {
                return PolicyVerdict(
                    false,
                    "Battery (${context.batteryPercent}%) is below policy floor ($minBatteryPercent%).",
                )
            }
        }
        if (context.isMeteredNetwork && !allowProxyOnMetered) {
            return PolicyVerdict(false, "Refusing internet proxy egress on a metered network.")
        }
        if (maxProxyBitrateKbps > 0 && context.requestedBitrateKbps > maxProxyBitrateKbps) {
            return PolicyVerdict(
                false,
                "Requested proxy bitrate (${context.requestedBitrateKbps} kbps) exceeds cap ($maxProxyBitrateKbps kbps).",
            )
        }
        val literalNonPublic = context.targetHostOrIp != null &&
            IpRangeMatcher.isIpLiteral(context.targetHostOrIp) &&
            IpRangeMatcher.isNonPublic(context.targetHostOrIp)
        if (context.targetIsNonPublic || literalNonPublic) {
            return PolicyVerdict(false, "Blocked non-public/private destination on internet proxy (SSRF guard).")
        }
        if (context.targetPort != null && allowedProxyPorts.isNotEmpty() && context.targetPort !in allowedProxyPorts) {
            return PolicyVerdict(false, "Internet proxy destination port ${context.targetPort} is not allowlisted.")
        }
        return PolicyVerdict(true, "Authorized internet exit proxy.")
    }

    private fun evaluateVpnExit(context: NetworkShareContext): PolicyVerdict {
        if (!allowVpnExit) {
            return PolicyVerdict(false, "L3 VPN exit routing is disabled by host MobileSharePolicy.")
        }
        if (!context.isCharging) {
            if (!allowProxyOnBattery) {
                return PolicyVerdict(false, "Refusing VPN exit routing while running on battery.")
            }
            if (context.batteryPercent < minBatteryPercent) {
                return PolicyVerdict(
                    false,
                    "Battery (${context.batteryPercent}%) is below policy floor ($minBatteryPercent%).",
                )
            }
        }
        if (context.isMeteredNetwork && !allowProxyOnMetered) {
            return PolicyVerdict(false, "Refusing VPN exit routing on a metered network.")
        }
        return PolicyVerdict(true, "Authorized VPN exit.")
    }

    fun hasScope(scope: String): Boolean = enabledScopes.contains(scope)

    companion object {
        const val THERMAL_STATUS_MODERATE = 2
        const val THERMAL_STATUS_SEVERE = 3

        fun isUnmeteredWifiState(hasWifiTransport: Boolean, isNotMetered: Boolean): Boolean =
            hasWifiTransport && isNotMetered

        fun requiredScopeForRoute(kind: NetworkRouteKind): String = when (kind) {
            NetworkRouteKind.Loopback -> "net_tunnel_loopback"
            NetworkRouteKind.LanForward -> "net_lan_forward"
            NetworkRouteKind.InternetProxy -> "net_internet_proxy"
            NetworkRouteKind.VpnExit -> "net_vpn_exit"
        }
    }
}

/**
 * Injectable check returning true only when the active network uses unmetered Wi-Fi.
 */
fun interface NetworkWifiProvider {
    fun isOnUnmeteredWifi(): Boolean
}
