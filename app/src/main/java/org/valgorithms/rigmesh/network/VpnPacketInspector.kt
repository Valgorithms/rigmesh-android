package org.valgorithms.rigmesh.network

import org.valgorithms.rigmesh.policy.MobileSharePolicy
import java.net.InetAddress

data class InspectedIpPacket(
    val version: Int,
    val protocol: Int,
    val srcIp: String,
    val dstIp: String,
    val dstPort: Int?,
    val length: Int,
)

data class PacketFilterDecision(
    val allowed: Boolean,
    val code: String,
    val reason: String,
    val info: InspectedIpPacket?,
)

/**
 * Pure-Kotlin IPv4/IPv6 header inspector and MobileSharePolicy destination guard
 * matching PHP `Valgorithms\Rigmesh\Network\Vpn\IpPacketInspector`.
 */
object VpnPacketInspector {
    const val PROTO_TCP: Int = 6
    const val PROTO_UDP: Int = 17

    fun inspect(rawIpPacket: ByteArray): InspectedIpPacket? {
        if (rawIpPacket.size < 20) return null
        val first = rawIpPacket[0].toInt() and 0xFF
        val version = (first ushr 4) and 0x0F

        if (version == 4) {
            val ihl = (first and 0x0F) * 4
            if (ihl < 20 || ihl > rawIpPacket.size) return null
            val totalLen = ((rawIpPacket[2].toInt() and 0xFF) shl 8) or (rawIpPacket[3].toInt() and 0xFF)
            if (totalLen < ihl || totalLen > rawIpPacket.size) return null

            val protocol = rawIpPacket[9].toInt() and 0xFF
            val srcIp = formatIpBytes(rawIpPacket.copyOfRange(12, 16)) ?: return null
            val dstIp = formatIpBytes(rawIpPacket.copyOfRange(16, 20)) ?: return null
            val dstPort = if ((protocol == PROTO_TCP || protocol == PROTO_UDP) && totalLen >= ihl + 4) {
                ((rawIpPacket[ihl + 2].toInt() and 0xFF) shl 8) or (rawIpPacket[ihl + 3].toInt() and 0xFF)
            } else {
                null
            }
            return InspectedIpPacket(4, protocol, srcIp, dstIp, dstPort, totalLen)
        }

        if (version == 6) {
            if (rawIpPacket.size < 40) return null
            val payloadLen = ((rawIpPacket[4].toInt() and 0xFF) shl 8) or (rawIpPacket[5].toInt() and 0xFF)
            val totalLen = 40 + payloadLen
            if (totalLen > rawIpPacket.size) return null

            val protocol = rawIpPacket[6].toInt() and 0xFF
            val srcIp = formatIpBytes(rawIpPacket.copyOfRange(8, 24)) ?: return null
            val dstIp = formatIpBytes(rawIpPacket.copyOfRange(24, 40)) ?: return null
            val dstPort = if ((protocol == PROTO_TCP || protocol == PROTO_UDP) && totalLen >= 44) {
                ((rawIpPacket[42].toInt() and 0xFF) shl 8) or (rawIpPacket[43].toInt() and 0xFF)
            } else {
                null
            }
            return InspectedIpPacket(6, protocol, srcIp, dstIp, dstPort, totalLen)
        }

        return null
    }

    fun isDestinationAllowed(
        rawIpPacket: ByteArray,
        policy: MobileSharePolicy,
        lanRules: List<LanTargetRule> = emptyList(),
        allowTestNonPublicOverride: Boolean = false,
    ): PacketFilterDecision {
        val info = inspect(rawIpPacket)
            ?: return PacketFilterDecision(false, "malformed_packet", "Malformed or truncated IP packet dropped.", null)

        if (policy.emergencyStopped) {
            return PacketFilterDecision(false, "policy_denied", "Emergency stop is active on this device.", info)
        }
        if (!policy.allowVpnExit) {
            return PacketFilterDecision(false, "policy_denied", "L3 VPN exit routing is disabled by host policy.", info)
        }

        val lanMatched = info.dstPort != null && lanRules.any { it.matches(info.dstIp, info.dstPort) }
        if (!allowTestNonPublicOverride && IpRangeMatcher.isNonPublic(info.dstIp) && !lanMatched) {
            return PacketFilterDecision(
                false,
                "ssrf_blocked",
                "Blocked non-public/private destination packet on VPN exit (SSRF guard).",
                info,
            )
        }

        if (!lanMatched &&
            (info.protocol == PROTO_TCP || info.protocol == PROTO_UDP) &&
            info.dstPort != null &&
            policy.allowedProxyPorts.isNotEmpty() &&
            info.dstPort !in policy.allowedProxyPorts
        ) {
            return PacketFilterDecision(
                false,
                "policy_denied",
                "VPN destination port ${info.dstPort} is not allowlisted.",
                info,
            )
        }

        return PacketFilterDecision(true, "ok", "Authorized.", info)
    }

    private fun formatIpBytes(raw: ByteArray): String? = try {
        InetAddress.getByAddress(raw).hostAddress
    } catch (_: Exception) {
        null
    }
}
