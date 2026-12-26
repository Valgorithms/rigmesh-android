package org.valgorithms.rigmesh.network

import org.valgorithms.rigmesh.protocol.PrivacySanitizer
import java.io.Closeable
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * Validated destination specification for a `NetworkRouteKind.LanForward` tunnel stream.
 *
 * Accepts either an explicit `host:port` (IPv4, hostname, or bracketed IPv6 `[addr]:port`) or an
 * opaque host-registered `route_id` (allowing access to allowlisted LAN services without exposing
 * raw LAN IPs on the client). Policy enforcement remains authoritative on the remote host.
 */
sealed class LanForwardTarget {
    abstract val host: String
    abstract val port: Int
    abstract val routeId: String?

    abstract fun displayLabel(): String
    abstract fun sanitizedDisplayLabel(): String

    fun toNetOpenRequest(): NetOpenRequest = NetOpenRequest(
        routeKind = NetworkRouteKind.LanForward,
        host = host,
        port = port,
        routeId = routeId,
    )

    data class HostPort(
        override val host: String,
        override val port: Int,
    ) : LanForwardTarget() {
        override val routeId: String? = null

        init {
            require(host.isNotBlank()) { "LAN forward host must not be blank." }
            require(host.none { it.isISOControl() || it.isWhitespace() || it in FORBIDDEN_HOST_CHARS }) {
                "LAN forward host contains invalid characters."
            }
            require(port in 1..65_535) { "LAN forward port must be in 1..65535." }
        }

        override fun displayLabel(): String =
            if (host.contains(':')) "[$host]:$port" else "$host:$port"

        override fun sanitizedDisplayLabel(): String {
            if (IpRangeMatcher.isIpLiteral(host)) {
                return "[REDACTED_IP]:$port"
            }
            val safeHost = PrivacySanitizer.sanitizeString(host)
            return if (safeHost.contains(':') && !safeHost.startsWith('[')) {
                "[$safeHost]:$port"
            } else {
                "$safeHost:$port"
            }
        }
    }

    data class RouteId(
        val id: String,
    ) : LanForwardTarget() {
        override val host: String = ""
        override val port: Int = 0
        override val routeId: String = id

        init {
            require(ROUTE_ID_REGEX.matches(id)) {
                "Invalid route_id: use 1-64 letters, digits, '.', '_', or '-'."
            }
            require(!IpRangeMatcher.isIpLiteral(id)) {
                "IP targets require a :port (e.g. host:9100)."
            }
        }

        override fun displayLabel(): String = "route:$id"

        override fun sanitizedDisplayLabel(): String = "route:${PrivacySanitizer.sanitizeString(id)}"
    }

    companion object {
        private val ROUTE_ID_REGEX = Regex("^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
        private val FORBIDDEN_HOST_CHARS = setOf('/', '\\', '?', '#', '@', '[', ']')

        fun parse(raw: String): LanForwardTarget {
            val trimmed = raw.trim()
            require(trimmed.isNotEmpty()) {
                "Enter a LAN target as host:port (e.g. 192.168.1.50:9100) or an opaque route_id."
            }
            require(!trimmed.contains("://")) {
                "Enter host:port or route_id without a URL scheme."
            }
            require(trimmed.none { it.isISOControl() || it.isWhitespace() }) {
                "LAN forward target must not contain spaces or control characters."
            }

            if (trimmed.startsWith('[')) {
                val close = trimmed.indexOf(']')
                require(close > 1 && close + 2 <= trimmed.length && trimmed[close + 1] == ':') {
                    "Bracketed IPv6 target must use [host]:port format."
                }
                val host = trimmed.substring(1, close).trim()
                require(host.isNotEmpty() && IpRangeMatcher.isIpLiteral(host) && host.contains(':')) {
                    "Bracketed host must be a valid IPv6 literal."
                }
                val portStr = trimmed.substring(close + 2)
                val port = portStr.toIntOrNull()
                    ?: throw IllegalArgumentException("Invalid LAN forward port: $portStr.")
                require(port in 1..65_535) { "LAN forward port must be in 1..65535." }
                return HostPort(host, port)
            }

            val firstColon = trimmed.indexOf(':')
            if (firstColon >= 0) {
                val lastColon = trimmed.lastIndexOf(':')
                require(firstColon == lastColon) {
                    "IPv6 targets must use bracketed [host]:port format."
                }
                val host = trimmed.substring(0, firstColon).trim()
                require(host.isNotEmpty()) { "LAN forward host must not be empty." }
                val portStr = trimmed.substring(firstColon + 1)
                val port = portStr.toIntOrNull()
                    ?: throw IllegalArgumentException("Invalid LAN forward port: $portStr.")
                require(port in 1..65_535) { "LAN forward port must be in 1..65535." }
                return HostPort(host, port)
            }

            require(!IpRangeMatcher.isIpLiteral(trimmed)) {
                "IP targets require a :port (e.g. $trimmed:9100)."
            }
            require(ROUTE_ID_REGEX.matches(trimmed)) {
                "Invalid route_id: use host:port or 1-64 letters, digits, '.', '_', or '-'."
            }
            return RouteId(trimmed)
        }
    }
}

/**
 * Minimal stream channel abstraction so [LocalTcpForwardServer] works with both live
 * [NetworkTunnelClient.LogicalStream] and deterministic in-memory unit-test channels.
 */
interface ForwardStreamChannel : Closeable {
    fun write(data: ByteArray)
    fun readOrEof(timeoutMs: Long = 500L): NetworkTunnelClient.StreamReadResult
}

internal class LogicalStreamChannelAdapter(
    private val stream: NetworkTunnelClient.LogicalStream,
) : ForwardStreamChannel {
    override fun write(data: ByteArray) = stream.write(data)
    override fun readOrEof(timeoutMs: Long): NetworkTunnelClient.StreamReadResult = stream.readOrEof(timeoutMs)
    override fun close() = stream.close()
}

/**
 * Loopback-only local TCP port forwarder backed by a remote `NetworkRouteKind.LanForward` stream.
 *
 * Strictly enforces [LoopbackBindGuard] so forwarded LAN services are never exposed off-device.
 */
class LocalTcpForwardServer(
    private val streamOpener: () -> ForwardStreamChannel,
    private val bindHost: String = LoopbackBindGuard.DEFAULT_LOOPBACK_HOST,
    private val bindPort: Int = DEFAULT_LOCAL_PORT,
    private val pollTimeoutMs: Long = 500L,
) : Closeable {
    constructor(
        tunnelClient: NetworkTunnelClient,
        target: LanForwardTarget,
        bindHost: String = LoopbackBindGuard.DEFAULT_LOOPBACK_HOST,
        bindPort: Int = DEFAULT_LOCAL_PORT,
        streamOpenTimeoutMs: Long = 8_000L,
        pollTimeoutMs: Long = 500L,
    ) : this(
        streamOpener = {
            LogicalStreamChannelAdapter(
                tunnelClient.openStream(
                    kind = NetworkRouteKind.LanForward,
                    host = target.host,
                    port = target.port,
                    routeId = target.routeId,
                    timeoutMs = streamOpenTimeoutMs,
                ),
            )
        },
        bindHost = bindHost,
        bindPort = bindPort,
        pollTimeoutMs = pollTimeoutMs,
    )

    init {
        LoopbackBindGuard.requireLoopbackBindHost(bindHost)
        require(bindPort in 0..65_535) { "Invalid LAN forward bind port: $bindPort." }
        require(pollTimeoutMs > 0L) { "pollTimeoutMs must be positive." }
    }

    private val running = AtomicBoolean(false)
    private val openSockets = ConcurrentHashMap.newKeySet<Socket>()
    @Volatile private var serverSocket: ServerSocket? = null
    @Volatile private var acceptThread: Thread? = null

    val activeConnections = AtomicInteger(0)
    val totalBytesTx = AtomicLong(0L)
    val totalBytesRx = AtomicLong(0L)
    val failedOpens = AtomicInteger(0)

    @Volatile
    var lastError: String? = null
        private set

    @Volatile
    var boundPort: Int = 0
        private set

    fun isRunning(): Boolean = running.get()

    fun start(): Int {
        check(running.compareAndSet(false, true)) { "LocalTcpForwardServer is already running." }
        val cleanHost = bindHost.trim().trimStart('[').trimEnd(']')
        val ss = ServerSocket()
        try {
            ss.reuseAddress = true
            ss.bind(InetSocketAddress(InetAddress.getByName(cleanHost), bindPort), 32)
        } catch (t: Throwable) {
            running.set(false)
            runCatching { ss.close() }
            throw t
        }
        serverSocket = ss
        boundPort = ss.localPort

        val t = Thread({ acceptLoop(ss) }, "rigmesh-lanfwd-accept").apply {
            isDaemon = true
            start()
        }
        acceptThread = t
        return boundPort
    }

    private fun acceptLoop(ss: ServerSocket) {
        try {
            while (running.get()) {
                val clientSock = ss.accept()
                clientSock.tcpNoDelay = true
                openSockets.add(clientSock)
                if (!running.get()) {
                    openSockets.remove(clientSock)
                    runCatching { clientSock.close() }
                    break
                }
                Thread({ handleClient(clientSock) }, "rigmesh-lanfwd-conn").apply {
                    isDaemon = true
                    start()
                }
            }
        } catch (_: Exception) {
            // Listener closed cleanly or stopped during shutdown.
        } finally {
            running.set(false)
        }
    }

    private fun handleClient(clientSock: Socket) {
        activeConnections.incrementAndGet()
        var stream: ForwardStreamChannel? = null
        try {
            val activeStream = try {
                streamOpener()
            } catch (e: Exception) {
                lastError = PrivacySanitizer.sanitizeString(e.message ?: e.javaClass.simpleName)
                failedOpens.incrementAndGet()
                return
            }
            stream = activeStream
            if (!running.get() || clientSock.isClosed) {
                return
            }
            val inStream = clientSock.getInputStream()
            val outStream = clientSock.getOutputStream()

            val uplink = Thread({
                val buf = ByteArray(16_384)
                try {
                    while (running.get() && !clientSock.isClosed) {
                        val n = inStream.read(buf)
                        if (n <= 0) break
                        activeStream.write(buf.copyOfRange(0, n))
                        totalBytesTx.addAndGet(n.toLong())
                    }
                } catch (_: Exception) {
                } finally {
                    runCatching { activeStream.close() }
                }
            }, "rigmesh-lanfwd-tx").apply {
                isDaemon = true
                start()
            }

            try {
                while (running.get() && !clientSock.isClosed) {
                    when (val res = activeStream.readOrEof(pollTimeoutMs)) {
                        is NetworkTunnelClient.StreamReadResult.Data -> {
                            outStream.write(res.bytes)
                            outStream.flush()
                            totalBytesRx.addAndGet(res.bytes.size.toLong())
                        }

                        NetworkTunnelClient.StreamReadResult.Timeout -> continue
                        NetworkTunnelClient.StreamReadResult.Eof -> break
                    }
                }
            } catch (_: Exception) {
            } finally {
                runCatching { clientSock.close() }
                try {
                    uplink.join(500L)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                }
            }
        } finally {
            openSockets.remove(clientSock)
            runCatching { stream?.close() }
            runCatching { clientSock.close() }
            activeConnections.decrementAndGet()
        }
    }

    override fun close() {
        running.set(false)
        boundPort = 0
        runCatching { serverSocket?.close() }
        serverSocket = null
        acceptThread = null
        val active = openSockets.toList()
        openSockets.clear()
        for (sock in active) {
            runCatching { sock.close() }
        }
    }

    companion object {
        const val DEFAULT_LOCAL_PORT: Int = 10_809
    }
}
