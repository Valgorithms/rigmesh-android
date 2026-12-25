package org.valgorithms.rigmesh.network

/**
 * Pure IPv4/IPv6 CIDR matcher and SSRF non-public address classifier.
 * Never performs DNS resolution; operates strictly on IP literal syntax.
 */
object IpRangeMatcher {
    private data class CidrBlock(val network: ByteArray, val prefixLen: Int)

    private val nonPublicV4Blocks: List<CidrBlock> = listOf(
        "0.0.0.0/8",          // RFC 1122 unspecified / current network
        "10.0.0.0/8",         // RFC 1918 private
        "100.64.0.0/10",      // RFC 6598 CGNAT / shared address space
        "127.0.0.0/8",        // RFC 1122 loopback
        "169.254.0.0/16",     // RFC 3927 link-local & cloud metadata (169.254.169.254)
        "172.16.0.0/12",      // RFC 1918 private
        "192.0.0.0/24",       // RFC 6890 IETF protocol assignments
        "192.0.2.0/24",       // RFC 5737 TEST-NET-1
        "192.88.99.0/24",     // RFC 7526 6to4 relay anycast
        "192.168.0.0/16",     // RFC 1918 private
        "198.18.0.0/15",      // RFC 2544 benchmarking
        "198.51.100.0/24",    // RFC 5737 TEST-NET-2
        "203.0.113.0/24",     // RFC 5737 TEST-NET-3
        "224.0.0.0/4",        // RFC 5771 multicast
        "240.0.0.0/4",        // RFC 1112 reserved & 255.255.255.255 broadcast
    ).map { parseCidr(it)!! }

    private val nonPublicV6Blocks: List<CidrBlock> = listOf(
        "::/128",             // Unspecified
        "::1/128",            // Loopback
        "::/96",              // Deprecated IPv4-compatible IPv6
        "::ffff:0:0:0/96",    // RFC 2765 IPv4-translated
        "64:ff9b::/96",       // RFC 6052 NAT64 well-known prefix
        "64:ff9b:1::/48",     // RFC 8215 NAT64 local-use prefix
        "100::/64",           // RFC 6666 discard-only
        "2001::/32",          // RFC 4380 Teredo tunneling
        "2001:db8::/32",      // RFC 3849 documentation
        "2001:10::/28",       // RFC 4843 ORCHID
        "2001:20::/28",       // RFC 7343 ORCHIDv2
        "2002::/16",          // RFC 3056 / RFC 7526 6to4 (can embed private IPv4)
        "3fff::/20",          // RFC 9637 documentation
        "fc00::/7",           // RFC 4193 unique local addresses (ULA)
        "fe80::/10",          // RFC 4291 link-local unicast
        "fec0::/10",          // Deprecated site-local
        "ff00::/8",           // RFC 4291 multicast
    ).map { parseCidr(it)!! }

    private val privateLanV4Blocks: List<CidrBlock> = listOf(
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
    ).map { parseCidr(it)!! }

    private val privateLanV6Blocks: List<CidrBlock> = listOf(
        "fc00::/7",
        "fe80::/10",
    ).map { parseCidr(it)!! }

    private val loopbackV4Block: CidrBlock = parseCidr("127.0.0.0/8")!!
    private val loopbackV6Block: CidrBlock = parseCidr("::1/128")!!
    private val unspecifiedV4Block: CidrBlock = parseCidr("0.0.0.0/8")!!
    private val unspecifiedV6Block: CidrBlock = parseCidr("::/128")!!

    fun isIpLiteral(raw: String): Boolean = parseIpBytes(raw) != null

    /**
     * Parse an IPv4 or IPv6 literal without performing DNS lookups.
     * Returns 4 bytes for IPv4, 16 bytes for IPv6, or null if not a valid literal.
     */
    fun parseIpBytes(raw: String): ByteArray? {
        var s = raw.trim()
        if (s.isEmpty()) return null
        if (s.startsWith('[') && s.endsWith(']')) {
            s = s.substring(1, s.length - 1)
            if (!s.contains(':')) return null
        }
        val zoneIdx = s.indexOf('%')
        if (zoneIdx >= 0) {
            if (!s.contains(':')) return null
            s = s.substring(0, zoneIdx)
        }
        return if (s.contains(':')) parseIpv6(s) else parseIpv4(s)
    }

    /**
     * Unwraps IPv4-mapped IPv6 (`::ffff:a.b.c.d`) into its 4-byte IPv4 address.
     */
    fun unwrapIpv4Mapped(bytes: ByteArray): ByteArray {
        if (bytes.size == 16 && isIpv4Mapped(bytes)) {
            return bytes.copyOfRange(12, 16)
        }
        return bytes
    }

    fun isIpv4Mapped(bytes: ByteArray): Boolean {
        if (bytes.size != 16) return false
        for (i in 0 until 10) {
            if (bytes[i] != 0.toByte()) return false
        }
        return (bytes[10].toInt() and 0xFF) == 0xFF && (bytes[11].toInt() and 0xFF) == 0xFF
    }

    /**
     * Return a canonical string representation of a valid IP literal, unwrapping IPv4-mapped IPv6
     * to canonical IPv4 when [unwrapMapped] is true.
     */
    fun canonicalize(raw: String, unwrapMapped: Boolean = true): String? {
        val parsed = parseIpBytes(raw) ?: return null
        val bytes = if (unwrapMapped) unwrapIpv4Mapped(parsed) else parsed
        return formatIpBytes(bytes)
    }

    /**
     * Return true if [ip] matches [cidr] (either `ip/prefix` or single IP).
     * Automatically unwraps IPv4-mapped IPv6 (`::ffff:a.b.c.d`) when matching IPv4 CIDRs.
     */
    fun matchesCidr(ip: String, cidr: String): Boolean {
        val rawIp = parseIpBytes(ip) ?: return false
        val block = parseCidr(cidr) ?: return false
        val ipBytes = if (block.network.size == 4) unwrapIpv4Mapped(rawIp) else rawIp
        val netBytes = if (ipBytes.size == 4 && block.network.size == 16 && isIpv4Mapped(block.network) && block.prefixLen >= 96) {
            return matchesBits(ipBytes, block.network.copyOfRange(12, 16), block.prefixLen - 96)
        } else {
            block.network
        }
        if (ipBytes.size != netBytes.size) return false
        return matchesBits(ipBytes, netBytes, block.prefixLen)
    }

    /**
     * Fail-closed SSRF guard: returns true if [ip] is non-public (private, loopback, CGNAT,
     * link-local, metadata, multicast, NAT64, ULA, reserved, or unparseable).
     * Unwraps IPv4-mapped IPv6 (`::ffff:0:0/96`) before classification.
     */
    fun isNonPublic(ip: String): Boolean {
        val raw = parseIpBytes(ip) ?: return true
        val bytes = unwrapIpv4Mapped(raw)
        return if (bytes.size == 4) {
            nonPublicV4Blocks.any { matchesBits(bytes, it.network, it.prefixLen) }
        } else {
            nonPublicV6Blocks.any { matchesBits(bytes, it.network, it.prefixLen) }
        }
    }

    fun isPublic(ip: String): Boolean = isIpLiteral(ip) && !isNonPublic(ip)

    fun isLoopbackOrUnspecified(ip: String): Boolean {
        val raw = parseIpBytes(ip) ?: return false
        val bytes = unwrapIpv4Mapped(raw)
        return if (bytes.size == 4) {
            matchesBits(bytes, loopbackV4Block.network, loopbackV4Block.prefixLen) ||
                matchesBits(bytes, unspecifiedV4Block.network, unspecifiedV4Block.prefixLen)
        } else {
            matchesBits(bytes, loopbackV6Block.network, loopbackV6Block.prefixLen) ||
                matchesBits(bytes, unspecifiedV6Block.network, unspecifiedV6Block.prefixLen)
        }
    }

    fun isPrivateLan(ip: String): Boolean {
        val raw = parseIpBytes(ip) ?: return false
        val bytes = unwrapIpv4Mapped(raw)
        return if (bytes.size == 4) {
            privateLanV4Blocks.any { matchesBits(bytes, it.network, it.prefixLen) }
        } else {
            privateLanV6Blocks.any { matchesBits(bytes, it.network, it.prefixLen) }
        }
    }

    fun isValidCidr(cidr: String): Boolean = parseCidr(cidr) != null

    private fun parseCidr(cidr: String): CidrBlock? {
        val trimmed = cidr.trim()
        if (trimmed.isEmpty()) return null
        val slash = trimmed.indexOf('/')
        val addrPart = if (slash >= 0) trimmed.substring(0, slash) else trimmed
        val bytes = parseIpBytes(addrPart) ?: return null
        val maxPrefix = bytes.size * 8
        val prefix = if (slash >= 0) {
            val rawPrefix = trimmed.substring(slash + 1)
            if (rawPrefix.isEmpty() || !rawPrefix.all { it in '0'..'9' }) return null
            val parsed = rawPrefix.toIntOrNull() ?: return null
            if (parsed !in 0..maxPrefix) return null
            parsed
        } else {
            maxPrefix
        }
        return CidrBlock(bytes, prefix)
    }

    private fun matchesBits(ip: ByteArray, network: ByteArray, prefixLen: Int): Boolean {
        val fullBytes = prefixLen / 8
        val remBits = prefixLen % 8
        for (i in 0 until fullBytes) {
            if (ip[i] != network[i]) return false
        }
        if (remBits > 0) {
            val mask = (0xFF shl (8 - remBits)) and 0xFF
            if ((ip[fullBytes].toInt() and mask) != (network[fullBytes].toInt() and mask)) {
                return false
            }
        }
        return true
    }

    private fun parseIpv4(s: String): ByteArray? {
        val parts = s.split('.')
        if (parts.size != 4) return null
        val out = ByteArray(4)
        for (i in 0 until 4) {
            val p = parts[i]
            if (p.isEmpty() || p.length > 3) return null
            if (p.length > 1 && p[0] == '0') return null // reject octal/leading-zero obfuscation
            var v = 0
            for (ch in p) {
                if (ch !in '0'..'9') return null
                v = v * 10 + (ch - '0')
            }
            if (v !in 0..255) return null
            out[i] = v.toByte()
        }
        return out
    }

    private fun parseIpv6(s: String): ByteArray? {
        if (s.length < 2) return null
        val doubleColonIdx = s.indexOf("::")
        if (doubleColonIdx >= 0 && s.indexOf("::", doubleColonIdx + 2) >= 0) {
            return null // at most one "::" allowed
        }

        val leftRaw: String
        val rightRaw: String
        if (doubleColonIdx >= 0) {
            leftRaw = s.substring(0, doubleColonIdx)
            rightRaw = s.substring(doubleColonIdx + 2)
        } else {
            leftRaw = s
            rightRaw = ""
        }

        // Single leading/trailing colon without "::" is invalid
        if (doubleColonIdx < 0 && (s.startsWith(':') || s.endsWith(':'))) return null
        if (leftRaw.startsWith(':') || leftRaw.endsWith(':')) return null
        if (rightRaw.startsWith(':') || rightRaw.endsWith(':')) return null

        val leftGroups = if (leftRaw.isEmpty()) emptyList() else parseIpv6Side(leftRaw, allowEmbeddedV4 = doubleColonIdx < 0) ?: return null
        val rightGroups = if (rightRaw.isEmpty()) emptyList() else parseIpv6Side(rightRaw, allowEmbeddedV4 = true) ?: return null

        val totalGroups = leftGroups.size + rightGroups.size
        if (doubleColonIdx >= 0) {
            if (totalGroups >= 8) return null
        } else {
            if (totalGroups != 8) return null
        }

        val full = IntArray(8)
        for (i in leftGroups.indices) {
            full[i] = leftGroups[i]
        }
        val rightStart = 8 - rightGroups.size
        for (i in rightGroups.indices) {
            full[rightStart + i] = rightGroups[i]
        }

        val out = ByteArray(16)
        for (i in 0 until 8) {
            out[i * 2] = ((full[i] ushr 8) and 0xFF).toByte()
            out[i * 2 + 1] = (full[i] and 0xFF).toByte()
        }
        return out
    }

    private fun parseIpv6Side(part: String, allowEmbeddedV4: Boolean): List<Int>? {
        val tokens = part.split(':')
        val groups = mutableListOf<Int>()
        for (idx in tokens.indices) {
            val tok = tokens[idx]
            if (tok.isEmpty()) return null
            if (tok.contains('.')) {
                if (!allowEmbeddedV4 || idx != tokens.lastIndex) return null
                val v4 = parseIpv4(tok) ?: return null
                groups.add(((v4[0].toInt() and 0xFF) shl 8) or (v4[1].toInt() and 0xFF))
                groups.add(((v4[2].toInt() and 0xFF) shl 8) or (v4[3].toInt() and 0xFF))
            } else {
                if (tok.length > 4) return null
                var v = 0
                for (ch in tok) {
                    val d = when (ch) {
                        in '0'..'9' -> ch - '0'
                        in 'a'..'f' -> ch - 'a' + 10
                        in 'A'..'F' -> ch - 'A' + 10
                        else -> return null
                    }
                    v = (v shl 4) or d
                }
                groups.add(v)
            }
        }
        return groups
    }

    internal fun formatIpBytes(bytes: ByteArray): String {
        if (bytes.size == 4) {
            return "${bytes[0].toInt() and 0xFF}.${bytes[1].toInt() and 0xFF}.${bytes[2].toInt() and 0xFF}.${bytes[3].toInt() and 0xFF}"
        }
        require(bytes.size == 16)
        val groups = IntArray(8) { i ->
            ((bytes[i * 2].toInt() and 0xFF) shl 8) or (bytes[i * 2 + 1].toInt() and 0xFF)
        }
        // RFC 5952 longest run of >= 2 zero groups compression
        var bestStart = -1
        var bestLen = 0
        var curStart = -1
        var curLen = 0
        for (i in 0 until 8) {
            if (groups[i] == 0) {
                if (curStart < 0) curStart = i
                curLen++
                if (curLen > bestLen) {
                    bestStart = curStart
                    bestLen = curLen
                }
            } else {
                curStart = -1
                curLen = 0
            }
        }
        if (bestLen < 2) {
            return groups.joinToString(":") { "%x".format(it) }
        }
        val sb = StringBuilder()
        var i = 0
        while (i < 8) {
            if (i == bestStart) {
                sb.append("::")
                i += bestLen
            } else {
                if (sb.isNotEmpty() && !sb.endsWith(":")) sb.append(':')
                sb.append("%x".format(groups[i]))
                i++
            }
        }
        return sb.toString()
    }
}
