package org.valgorithms.rigmesh.network

import java.net.InetAddress

/**
 * Injectable DNS resolver interface so target authorization and SSRF protections
 * can be verified deterministically offline without live network DNS calls.
 */
fun interface DnsResolver {
    fun resolve(host: String): List<String>
}

/**
 * Deterministic in-memory DNS resolver for offline unit tests and reproducible fixtures.
 */
class StaticDnsResolver(
    records: Map<String, List<String>>,
) : DnsResolver {
    private val normalized: Map<String, List<String>> =
        records.entries.associate { (k, v) -> k.trim().lowercase().trimEnd('.') to v.toList() }

    override fun resolve(host: String): List<String> {
        val key = host.trim().lowercase().trimEnd('.')
        return normalized[key].orEmpty()
    }
}

/**
 * Live JVM/Android system DNS resolver. Avoid in offline unit tests.
 */
object SystemDnsResolver : DnsResolver {
    override fun resolve(host: String): List<String> =
        InetAddress.getAllByName(host).mapNotNull { it.hostAddress }
}

/**
 * Result of target authorization. When [allowed] is true, callers MUST dial [pinnedIp]
 * directly rather than re-resolving DNS to prevent DNS rebinding TOCTOU attacks.
 */
data class TargetAuthorizationResult(
    val allowed: Boolean,
    val pinnedIp: String? = null,
    val resolvedIps: List<String> = emptyList(),
    val reason: String,
)

/**
 * Resolves hostnames via an injected [DnsResolver], validates EVERY returned IP address
 * against SSRF or LAN allowlist rules, and returns a single pinned canonical IP for direct dialing.
 */
class TargetAuthorizer(
    private val dnsResolver: DnsResolver = SystemDnsResolver,
) {
    /**
     * Authorize an internet proxy destination.
     * Rejects if the port is not allowlisted, DNS returns zero records, or ANY resolved IP is non-public.
     */
    fun authorizeInternetProxy(
        host: String,
        port: Int,
        allowedPorts: List<Int> = listOf(80, 443),
        allowNonPublic: Boolean = false,
    ): TargetAuthorizationResult {
        val cleanHost = host.trim()
        if (cleanHost.isEmpty()) {
            return TargetAuthorizationResult(false, reason = "Target host must not be empty.")
        }
        if (port !in 1..65_535) {
            return TargetAuthorizationResult(false, reason = "Target port $port out of valid range.")
        }
        if (allowedPorts.isNotEmpty() && port !in allowedPorts) {
            return TargetAuthorizationResult(false, reason = "Internet proxy destination port $port is not allowlisted.")
        }

        val candidates = resolveCandidates(cleanHost)
        if (candidates.isEmpty()) {
            return TargetAuthorizationResult(false, reason = "DNS resolution returned no addresses.")
        }

        val canonical = mutableListOf<String>()
        for (rawIp in candidates) {
            val canon = IpRangeMatcher.canonicalize(rawIp)
                ?: return TargetAuthorizationResult(false, reason = "Resolved address is not a valid IP literal.")
            if (!allowNonPublic && IpRangeMatcher.isNonPublic(canon)) {
                return TargetAuthorizationResult(
                    allowed = false,
                    resolvedIps = canonical,
                    reason = "Blocked non-public/private destination on internet proxy (SSRF guard).",
                )
            }
            if (canon !in canonical) {
                canonical.add(canon)
            }
        }

        return TargetAuthorizationResult(
            allowed = true,
            pinnedIp = canonical.first(),
            resolvedIps = canonical,
            reason = "Authorized internet proxy target.",
        )
    }

    /**
     * Authorize a LAN forwarding destination against explicit [rules].
     * Rejects if DNS returns zero records, if ANY resolved IP is loopback/unspecified,
     * or if ANY resolved IP does not match at least one allowlisted [LanTargetRule].
     */
    fun authorizeLanTarget(
        host: String,
        port: Int,
        rules: List<LanTargetRule>,
    ): TargetAuthorizationResult {
        val cleanHost = host.trim()
        if (cleanHost.isEmpty()) {
            return TargetAuthorizationResult(false, reason = "LAN target host must not be empty.")
        }
        if (port !in 1..65_535) {
            return TargetAuthorizationResult(false, reason = "LAN target port $port out of valid range.")
        }
        if (rules.isEmpty()) {
            return TargetAuthorizationResult(false, reason = "LAN target forwarding is disabled (no allowlisted LAN targets).")
        }

        val candidates = resolveCandidates(cleanHost)
        if (candidates.isEmpty()) {
            return TargetAuthorizationResult(false, reason = "DNS resolution returned no addresses.")
        }

        val canonical = mutableListOf<String>()
        for (rawIp in candidates) {
            val canon = IpRangeMatcher.canonicalize(rawIp)
                ?: return TargetAuthorizationResult(false, reason = "Resolved address is not a valid IP literal.")
            if (IpRangeMatcher.isLoopbackOrUnspecified(canon)) {
                return TargetAuthorizationResult(
                    allowed = false,
                    resolvedIps = canonical,
                    reason = "Loopback or unspecified addresses cannot be accessed via LAN forwarding.",
                )
            }
            if (rules.none { it.matches(canon, port) }) {
                return TargetAuthorizationResult(
                    allowed = false,
                    resolvedIps = canonical,
                    reason = "Resolved LAN target address is not matched by any allowlist rule.",
                )
            }
            if (canon !in canonical) {
                canonical.add(canon)
            }
        }

        return TargetAuthorizationResult(
            allowed = true,
            pinnedIp = canonical.first(),
            resolvedIps = canonical,
            reason = "Authorized LAN target.",
        )
    }

    /**
     * Authorize a loopback tunnel destination (strictly 127.0.0.1 and unprivileged allowlisted port).
     */
    fun authorizeLoopbackTarget(
        port: Int,
        allowedPorts: List<Int>,
    ): TargetAuthorizationResult {
        if (allowedPorts.isEmpty()) {
            return TargetAuthorizationResult(false, reason = "No loopback tunnel target ports are allowlisted.")
        }
        if (port !in 1024..65_535 || port !in allowedPorts) {
            return TargetAuthorizationResult(false, reason = "Loopback tunnel port $port is not allowlisted.")
        }
        return TargetAuthorizationResult(
            allowed = true,
            pinnedIp = "127.0.0.1",
            resolvedIps = listOf("127.0.0.1"),
            reason = "Authorized loopback tunnel target.",
        )
    }

    private fun resolveCandidates(host: String): List<String> {
        if (IpRangeMatcher.isIpLiteral(host)) {
            return listOf(host)
        }
        return try {
            dnsResolver.resolve(host)
        } catch (_: Exception) {
            emptyList()
        }
    }
}
