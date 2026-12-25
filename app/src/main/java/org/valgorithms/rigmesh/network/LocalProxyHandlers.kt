package org.valgorithms.rigmesh.network

import java.nio.charset.StandardCharsets

/**
 * Loopback-only listener guard shared by local SOCKS5 / HTTP CONNECT proxy handlers.
 */
object LoopbackBindGuard {
    const val DEFAULT_LOOPBACK_HOST: String = "127.0.0.1"

    fun requireLoopbackBindHost(host: String) {
        val clean = host.trim()
        require(clean == "127.0.0.1" || clean == "::1" || clean == "[::1]") {
            "Local proxy listeners must bind loopback (127.0.0.1 or ::1) only."
        }
    }
}

data class Socks5Greeting(
    val methods: ByteArray,
    val consumedBytes: Int,
) {
    fun supportsNoAuth(): Boolean = methods.any { it == Socks5Codec.AUTH_NO_AUTH }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is Socks5Greeting) return false
        return consumedBytes == other.consumedBytes && methods.contentEquals(other.methods)
    }

    override fun hashCode(): Int = 31 * methods.contentHashCode() + consumedBytes
}

data class Socks5ConnectRequest(
    val host: String,
    val port: Int,
    val addressType: Byte,
    val consumedBytes: Int,
)

class Socks5ProtocolException(
    val replyCode: Byte,
    message: String,
) : IllegalArgumentException(message)

/**
 * RFC 1928 SOCKS5 CONNECT parser and responder for loopback-only local exit proxies.
 */
object Socks5Codec {
    const val VERSION: Byte = 0x05
    const val AUTH_NO_AUTH: Byte = 0x00
    const val AUTH_NO_ACCEPTABLE: Byte = 0xFF.toByte()

    const val CMD_CONNECT: Byte = 0x01
    const val ATYP_IPV4: Byte = 0x01
    const val ATYP_DOMAIN: Byte = 0x03
    const val ATYP_IPV6: Byte = 0x04

    const val REPLY_SUCCEEDED: Byte = 0x00
    const val REPLY_GENERAL_FAILURE: Byte = 0x01
    const val REPLY_NOT_ALLOWED: Byte = 0x02
    const val REPLY_NETWORK_UNREACHABLE: Byte = 0x03
    const val REPLY_HOST_UNREACHABLE: Byte = 0x04
    const val REPLY_CONNECTION_REFUSED: Byte = 0x05
    const val REPLY_COMMAND_NOT_SUPPORTED: Byte = 0x07
    const val REPLY_ATYP_NOT_SUPPORTED: Byte = 0x08

    fun parseGreeting(bytes: ByteArray): Socks5Greeting {
        require(bytes.size >= 2) { "Incomplete SOCKS5 greeting." }
        require(bytes[0] == VERSION) { "Unsupported SOCKS version: ${bytes[0].toInt() and 0xFF}." }
        val nMethods = bytes[1].toInt() and 0xFF
        require(nMethods > 0) { "SOCKS5 greeting must offer at least one auth method." }
        require(bytes.size >= 2 + nMethods) { "Truncated SOCKS5 greeting methods." }
        return Socks5Greeting(
            methods = bytes.copyOfRange(2, 2 + nMethods),
            consumedBytes = 2 + nMethods,
        )
    }

    fun encodeMethodSelection(method: Byte): ByteArray = byteArrayOf(VERSION, method)

    fun parseConnectRequest(bytes: ByteArray): Socks5ConnectRequest {
        require(bytes.size >= 4) { "Incomplete SOCKS5 request header." }
        require(bytes[0] == VERSION) { "Unsupported SOCKS version: ${bytes[0].toInt() and 0xFF}." }
        if (bytes[1] != CMD_CONNECT) {
            throw Socks5ProtocolException(
                REPLY_COMMAND_NOT_SUPPORTED,
                "Only SOCKS5 CONNECT (0x01) is supported.",
            )
        }
        require(bytes[2] == 0x00.toByte()) { "SOCKS5 RSV byte must be zero." }

        val atyp = bytes[3]
        var offset = 4
        val host: String = when (atyp) {
            ATYP_IPV4 -> {
                require(bytes.size >= offset + 4 + 2) { "Truncated SOCKS5 IPv4 request." }
                val addr = bytes.copyOfRange(offset, offset + 4)
                offset += 4
                IpRangeMatcher.formatIpBytes(addr)
            }

            ATYP_DOMAIN -> {
                require(bytes.size >= offset + 1) { "Truncated SOCKS5 domain length." }
                val domainLen = bytes[offset].toInt() and 0xFF
                require(domainLen in 1..255) { "Invalid SOCKS5 domain length: $domainLen." }
                offset += 1
                require(bytes.size >= offset + domainLen + 2) { "Truncated SOCKS5 domain request." }
                val domain = String(bytes, offset, domainLen, StandardCharsets.US_ASCII)
                require(domain.none { it.isISOControl() || it.isWhitespace() }) {
                    "Invalid control or whitespace character in SOCKS5 domain."
                }
                offset += domainLen
                domain
            }

            ATYP_IPV6 -> {
                require(bytes.size >= offset + 16 + 2) { "Truncated SOCKS5 IPv6 request." }
                val addr = bytes.copyOfRange(offset, offset + 16)
                offset += 16
                IpRangeMatcher.formatIpBytes(addr)
            }

            else -> throw Socks5ProtocolException(
                REPLY_ATYP_NOT_SUPPORTED,
                "Unsupported SOCKS5 address type: 0x${(atyp.toInt() and 0xFF).toString(16)}.",
            )
        }

        val port = ((bytes[offset].toInt() and 0xFF) shl 8) or (bytes[offset + 1].toInt() and 0xFF)
        require(port in 1..65_535) { "Invalid SOCKS5 destination port: $port." }
        offset += 2

        return Socks5ConnectRequest(
            host = host,
            port = port,
            addressType = atyp,
            consumedBytes = offset,
        )
    }

    fun encodeConnectReply(
        replyCode: Byte,
        bindAddress: String = "0.0.0.0",
        bindPort: Int = 0,
    ): ByteArray {
        require(bindPort in 0..65_535) { "Invalid SOCKS5 bind port: $bindPort." }
        val rawAddr = IpRangeMatcher.parseIpBytes(bindAddress)
            ?: throw IllegalArgumentException("SOCKS5 reply bindAddress must be a valid IP literal.")
        val atyp = if (rawAddr.size == 4) ATYP_IPV4 else ATYP_IPV6
        val out = ByteArray(4 + rawAddr.size + 2)
        out[0] = VERSION
        out[1] = replyCode
        out[2] = 0x00
        out[3] = atyp
        System.arraycopy(rawAddr, 0, out, 4, rawAddr.size)
        out[4 + rawAddr.size] = ((bindPort ushr 8) and 0xFF).toByte()
        out[5 + rawAddr.size] = (bindPort and 0xFF).toByte()
        return out
    }
}

data class HttpConnectRequest(
    val host: String,
    val port: Int,
    val httpVersion: String,
    val headers: Map<String, String>,
    val trailingBytes: ByteArray = ByteArray(0),
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is HttpConnectRequest) return false
        return host == other.host &&
            port == other.port &&
            httpVersion == other.httpVersion &&
            headers == other.headers &&
            trailingBytes.contentEquals(other.trailingBytes)
    }

    override fun hashCode(): Int {
        var result = host.hashCode()
        result = 31 * result + port
        result = 31 * result + httpVersion.hashCode()
        result = 31 * result + headers.hashCode()
        result = 31 * result + trailingBytes.contentHashCode()
        return result
    }
}

/**
 * RFC 9110 §9.3.6 HTTP CONNECT parser and responder for loopback-only local exit proxies.
 */
object HttpConnectCodec {
    const val MAX_HEADER_BYTES: Int = 8_192

    fun parseRequest(rawBytes: ByteArray): HttpConnectRequest {
        val delimiterIdx = findHeaderDelimiter(rawBytes)
        require(delimiterIdx >= 0) { "Incomplete HTTP CONNECT request headers." }
        require(delimiterIdx <= MAX_HEADER_BYTES) {
            "HTTP CONNECT headers exceed max size ($MAX_HEADER_BYTES bytes)."
        }

        val headerBlock = String(rawBytes, 0, delimiterIdx, StandardCharsets.US_ASCII)
        val lines = headerBlock.split("\r\n")
        require(lines.isNotEmpty() && lines[0].isNotBlank()) { "Empty HTTP request line." }

        val parts = lines[0].split(' ')
        require(parts.size == 3) { "Malformed HTTP CONNECT request line." }
        val method = parts[0]
        val authority = parts[1]
        val version = parts[2]

        require(method == "CONNECT") { "Only HTTP CONNECT method is supported (got '$method')." }
        require(version == "HTTP/1.1" || version == "HTTP/1.0") {
            "Unsupported HTTP version: $version."
        }

        val (host, port) = parseAuthority(authority)
        val headers = linkedMapOf<String, String>()
        for (i in 1 until lines.size) {
            val line = lines[i]
            if (line.isEmpty()) continue
            val colon = line.indexOf(':')
            require(colon > 0) { "Malformed HTTP header line." }
            val name = line.substring(0, colon).trim().lowercase()
            val value = line.substring(colon + 1).trim()
            headers[name] = value
        }

        val trailingStart = delimiterIdx + 4
        val trailing = if (trailingStart < rawBytes.size) {
            rawBytes.copyOfRange(trailingStart, rawBytes.size)
        } else {
            ByteArray(0)
        }

        return HttpConnectRequest(
            host = host,
            port = port,
            httpVersion = version,
            headers = headers,
            trailingBytes = trailing,
        )
    }

    fun encodeResponse(
        statusCode: Int,
        reasonPhrase: String,
        headers: Map<String, String> = emptyMap(),
    ): ByteArray {
        require(statusCode in 100..599) { "Invalid HTTP status code: $statusCode." }
        require(reasonPhrase.none { it == '\r' || it == '\n' }) { "Invalid reason phrase." }
        val sb = StringBuilder()
        sb.append("HTTP/1.1 ").append(statusCode).append(' ').append(reasonPhrase).append("\r\n")
        for ((k, v) in headers) {
            require(k.none { it == '\r' || it == '\n' || it == ':' }) { "Invalid header name." }
            require(v.none { it == '\r' || it == '\n' }) { "Invalid header value." }
            sb.append(k).append(": ").append(v).append("\r\n")
        }
        sb.append("\r\n")
        return sb.toString().toByteArray(StandardCharsets.US_ASCII)
    }

    private fun parseAuthority(authority: String): Pair<String, Int> {
        require(authority.isNotBlank() && authority.none { it.isISOControl() || it.isWhitespace() }) {
            "Invalid CONNECT authority."
        }
        val host: String
        val portStr: String
        if (authority.startsWith('[')) {
            val close = authority.indexOf(']')
            require(close > 1 && close + 2 <= authority.length && authority[close + 1] == ':') {
                "Malformed bracketed IPv6 CONNECT authority."
            }
            host = authority.substring(1, close)
            portStr = authority.substring(close + 2)
        } else {
            val colon = authority.lastIndexOf(':')
            require(colon > 0 && authority.indexOf(':') == colon) {
                "CONNECT authority must be host:port."
            }
            host = authority.substring(0, colon)
            portStr = authority.substring(colon + 1)
        }
        val port = portStr.toIntOrNull()
            ?: throw IllegalArgumentException("Invalid CONNECT port: $portStr.")
        require(port in 1..65_535) { "CONNECT port out of range: $port." }
        return host to port
    }

    private fun findHeaderDelimiter(bytes: ByteArray): Int {
        val limit = minOf(bytes.size - 3, MAX_HEADER_BYTES + 1)
        for (i in 0 until limit) {
            if (bytes[i] == '\r'.code.toByte() &&
                bytes[i + 1] == '\n'.code.toByte() &&
                bytes[i + 2] == '\r'.code.toByte() &&
                bytes[i + 3] == '\n'.code.toByte()
            ) {
                return i
            }
        }
        return -1
    }
}

/**
 * Configuration for Phase 2 Android VpnService L3 tunnel integration.
 */
data class VpnTunnelConfig(
    val interfaceAddressCidr: String,
    val dnsServers: List<String>,
    val mtu: Int = 1280,
    val excludedPackages: List<String> = emptyList(),
    val allowMetered: Boolean = false,
    val routes: List<String> = listOf("0.0.0.0/0", "::/0"),
) {
    init {
        require(IpRangeMatcher.isValidCidr(interfaceAddressCidr)) {
            "Invalid VPN interfaceAddressCidr: $interfaceAddressCidr."
        }
        require(mtu in 576..9000) { "VPN MTU out of valid bounds: $mtu." }
        for (dns in dnsServers) {
            require(IpRangeMatcher.isIpLiteral(dns)) { "VPN DNS server must be a valid IP literal." }
        }
        for (route in routes) {
            require(IpRangeMatcher.isValidCidr(route)) {
                "Invalid VPN route CIDR: $route."
            }
        }
    }
}

/**
 * Public-safe runtime status snapshot of the Android VpnService bridge.
 */
data class VpnBridgeState(
    val running: Boolean = false,
    val activeExitPeerId: String? = null,
    val bytesTx: Long = 0L,
    val bytesRx: Long = 0L,
)

/**
 * Phase 2 seam for Android `android.net.VpnService` L3 TUN exit-node routing.
 * Keeps core protocol, policy, and unit tests decoupled from Android framework services.
 */
interface AndroidVpnBridgeInterface {
    fun isSupported(): Boolean
    fun startTunnel(config: VpnTunnelConfig, exitPeerId: String): Boolean
    fun stopTunnel()
    fun state(): VpnBridgeState
}

/**
 * Default safe Phase 1 no-op implementation when L3 VpnService is not enabled or unavailable.
 */
class NoOpAndroidVpnBridge : AndroidVpnBridgeInterface {
    override fun isSupported(): Boolean = false

    override fun startTunnel(config: VpnTunnelConfig, exitPeerId: String): Boolean = false

    override fun stopTunnel() = Unit

    override fun state(): VpnBridgeState = VpnBridgeState(running = false, activeExitPeerId = null)
}

/**
 * Deterministic in-memory AndroidVpnBridgeInterface for offline JVM unit tests.
 */
class InMemoryAndroidVpnBridge : AndroidVpnBridgeInterface {
    private var running = false
    private var activePeer: String? = null
    private var tx = 0L
    private var rx = 0L
    var lastConfig: VpnTunnelConfig? = null
        private set

    override fun isSupported(): Boolean = true

    override fun startTunnel(config: VpnTunnelConfig, exitPeerId: String): Boolean {
        lastConfig = config
        running = true
        activePeer = exitPeerId
        return true
    }

    fun recordTraffic(txBytes: Long, rxBytes: Long) {
        tx += txBytes
        rx += rxBytes
    }

    override fun stopTunnel() {
        running = false
        activePeer = null
    }

    override fun state(): VpnBridgeState = VpnBridgeState(
        running = running,
        activeExitPeerId = activePeer,
        bytesTx = tx,
        bytesRx = rx,
    )
}
