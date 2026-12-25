package org.valgorithms.rigmesh.network

/**
 * Inclusive TCP/UDP port range used by LAN target allowlist rules.
 */
data class PortRange(
    val start: Int,
    val end: Int = start,
) {
    init {
        require(start in 1..65_535) { "Port range start out of bounds: $start." }
        require(end in start..65_535) { "Port range end out of bounds: $end." }
    }

    operator fun contains(port: Int): Boolean = port in start..end
}

/**
 * Parsed LAN target allowlist rule supporting IPv4/IPv6 addresses, CIDRs, and port lists/ranges.
 *
 * Accepted formats:
 *  - "192.168.1.50:9100"
 *  - "192.168.1.0/24:80,443,8080-8090"
 *  - "192.168.1.0/24:*" or "192.168.1.0/24" (any port 1..65535)
 *  - "[fd00::1]:9100"
 *  - "[fd00::/64]:443,8443"
 *  - "fd00::/64" (bare IPv6/CIDR, any port)
 */
data class LanTargetRule(
    val cidr: String,
    val ports: List<PortRange>?, // null means wildcard "*" (any port 1..65535)
) {
    init {
        require(IpRangeMatcher.isValidCidr(cidr)) { "Invalid CIDR or IP in LAN target rule: $cidr." }
        if (ports != null) {
            require(ports.isNotEmpty()) { "Port list in LAN target rule cannot be empty." }
        }
    }

    fun matches(ip: String, port: Int): Boolean {
        if (port !in 1..65_535) return false
        if (!IpRangeMatcher.matchesCidr(ip, cidr)) return false
        return ports == null || ports.any { port in it }
    }

    companion object {
        fun parse(raw: String): LanTargetRule {
            val trimmed = raw.trim()
            require(trimmed.isNotEmpty()) { "LAN target rule cannot be empty." }

            val cidrPart: String
            val portPart: String?

            if (trimmed.startsWith('[')) {
                val close = trimmed.indexOf(']')
                require(close > 1) { "Malformed bracketed IPv6 LAN target rule: $raw" }
                cidrPart = trimmed.substring(1, close)
                val rest = trimmed.substring(close + 1)
                portPart = when {
                    rest.isEmpty() -> null
                    rest.startsWith(':') -> rest.substring(1)
                    else -> throw IllegalArgumentException("Unexpected trailing characters in LAN rule: $raw")
                }
            } else {
                val firstColon = trimmed.indexOf(':')
                val lastColon = trimmed.lastIndexOf(':')
                if (firstColon >= 0 && firstColon == lastColon) {
                    // Single colon -> IPv4/CIDR + :portSpec
                    cidrPart = trimmed.substring(0, firstColon)
                    portPart = trimmed.substring(firstColon + 1)
                } else {
                    // No colon (bare IPv4/CIDR) or multiple colons (bare IPv6/CIDR)
                    cidrPart = trimmed
                    portPart = null
                }
            }

            val parsedPorts = if (portPart == null || portPart == "*") {
                null
            } else {
                require(portPart.isNotEmpty()) { "Empty port specification in LAN target rule: $raw" }
                portPart.split(',').map { token ->
                    val clean = token.trim()
                    val dash = clean.indexOf('-')
                    if (dash >= 0) {
                        val s = clean.substring(0, dash).trim().toIntOrNull()
                            ?: throw IllegalArgumentException("Invalid port range start in LAN rule: $raw")
                        val e = clean.substring(dash + 1).trim().toIntOrNull()
                            ?: throw IllegalArgumentException("Invalid port range end in LAN rule: $raw")
                        PortRange(s, e)
                    } else {
                        val p = clean.toIntOrNull()
                            ?: throw IllegalArgumentException("Invalid port in LAN rule: $raw")
                        PortRange(p, p)
                    }
                }
            }

            return LanTargetRule(cidr = cidrPart, ports = parsedPorts)
        }

        fun parseAll(rules: List<String>): List<LanTargetRule> = rules.map { parse(it) }
    }
}
