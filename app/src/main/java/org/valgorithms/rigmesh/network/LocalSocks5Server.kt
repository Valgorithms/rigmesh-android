package org.valgorithms.rigmesh.network

import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.InputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * Loopback-only RFC 1928 SOCKS5 CONNECT proxy backed by an active [NetworkTunnelClient].
 *
 * Strictly enforces [LoopbackBindGuard] so the local proxy can never be exposed to LAN/WAN.
 */
class LocalSocks5Server(
    private val tunnelClient: NetworkTunnelClient,
    private val bindHost: String = LoopbackBindGuard.DEFAULT_LOOPBACK_HOST,
    private val bindPort: Int = 10_808,
    private val streamOpenTimeoutMs: Long = 8_000L,
    private val streamReadTimeoutMs: Long = 30_000L,
) : Closeable {
    init {
        LoopbackBindGuard.requireLoopbackBindHost(bindHost)
        require(bindPort in 0..65_535) { "Invalid SOCKS5 bind port: $bindPort." }
    }

    private val running = AtomicBoolean(false)
    @Volatile private var serverSocket: ServerSocket? = null
    @Volatile private var acceptThread: Thread? = null

    val activeConnections = AtomicInteger(0)
    val totalBytesTx = AtomicLong(0L)
    val totalBytesRx = AtomicLong(0L)

    @Volatile
    var boundPort: Int = 0
        private set

    fun start(): Int {
        check(running.compareAndSet(false, true)) { "LocalSocks5Server is already running." }
        val cleanHost = bindHost.trim().trimStart('[').trimEnd(']')
        val ss = ServerSocket()
        ss.reuseAddress = true
        ss.bind(InetSocketAddress(InetAddress.getByName(cleanHost), bindPort), 32)
        serverSocket = ss
        boundPort = ss.localPort

        val t = Thread({ acceptLoop(ss) }, "rigmesh-socks5-accept").apply {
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
                Thread({ handleClient(clientSock) }, "rigmesh-socks5-conn").apply {
                    isDaemon = true
                    start()
                }
            }
        } catch (_: Exception) {
            // Listener closed cleanly or failed during shutdown.
        } finally {
            running.set(false)
        }
    }

    private fun handleClient(clientSock: Socket) {
        activeConnections.incrementAndGet()
        var stream: NetworkTunnelClient.LogicalStream? = null
        try {
            clientSock.soTimeout = 10_000
            val inStream = clientSock.getInputStream()
            val outStream = clientSock.getOutputStream()

            val greetingBytes = readGreetingBytes(inStream) ?: return
            val greeting = Socks5Codec.parseGreeting(greetingBytes)
            if (!greeting.supportsNoAuth()) {
                outStream.write(Socks5Codec.encodeMethodSelection(Socks5Codec.AUTH_NO_ACCEPTABLE))
                outStream.flush()
                return
            }
            outStream.write(Socks5Codec.encodeMethodSelection(Socks5Codec.AUTH_NO_AUTH))
            outStream.flush()

            val reqResult = readConnectRequest(inStream) ?: return
            val req = reqResult.first
            val trailing = reqResult.second

            stream = try {
                tunnelClient.openStream(
                    kind = NetworkRouteKind.InternetProxy,
                    host = req.host,
                    port = req.port,
                    timeoutMs = streamOpenTimeoutMs,
                )
            } catch (e: SecurityException) {
                val msg = (e.message ?: "").lowercase()
                val replyCode = if (msg.contains("ssrf_blocked") || msg.contains("policy_denied")) {
                    Socks5Codec.REPLY_NOT_ALLOWED
                } else {
                    Socks5Codec.REPLY_GENERAL_FAILURE
                }
                outStream.write(Socks5Codec.encodeConnectReply(replyCode))
                outStream.flush()
                return
            } catch (_: Exception) {
                outStream.write(Socks5Codec.encodeConnectReply(Socks5Codec.REPLY_HOST_UNREACHABLE))
                outStream.flush()
                return
            }

            outStream.write(Socks5Codec.encodeConnectReply(Socks5Codec.REPLY_SUCCEEDED))
            outStream.flush()
            clientSock.soTimeout = 0

            if (trailing.isNotEmpty()) {
                stream.write(trailing)
                totalBytesTx.addAndGet(trailing.size.toLong())
            }

            val activeStream = stream
            val uplinkDone = AtomicBoolean(false)
            val uplink = Thread({
                val buf = ByteArray(16_384)
                try {
                    while (running.get()) {
                        val n = inStream.read(buf)
                        if (n <= 0) break
                        activeStream.write(buf.copyOfRange(0, n))
                        totalBytesTx.addAndGet(n.toLong())
                    }
                } catch (_: Exception) {
                } finally {
                    uplinkDone.set(true)
                    try {
                        activeStream.close()
                    } catch (_: Exception) {
                    }
                }
            }, "rigmesh-socks5-tx").apply {
                isDaemon = true
                start()
            }

            try {
                while (running.get()) {
                    val chunk = activeStream.read(streamReadTimeoutMs) ?: break
                    outStream.write(chunk)
                    outStream.flush()
                    totalBytesRx.addAndGet(chunk.size.toLong())
                }
            } catch (_: Exception) {
            } finally {
                try {
                    clientSock.close()
                } catch (_: Exception) {
                }
                try {
                    uplink.join(500L)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                }
            }
        } catch (e: Socks5ProtocolException) {
            runCatching {
                val out = clientSock.getOutputStream()
                out.write(Socks5Codec.encodeConnectReply(e.replyCode))
                out.flush()
            }
        } catch (_: Exception) {
        } finally {
            runCatching { stream?.close() }
            runCatching { clientSock.close() }
            activeConnections.decrementAndGet()
        }
    }

    private fun readGreetingBytes(inStream: InputStream): ByteArray? {
        val header = ByteArray(2)
        if (!readExact(inStream, header, 0, 2)) return null
        val nMethods = header[1].toInt() and 0xFF
        val full = ByteArray(2 + nMethods)
        full[0] = header[0]
        full[1] = header[1]
        if (nMethods > 0 && !readExact(inStream, full, 2, nMethods)) return null
        return full
    }

    private fun readConnectRequest(inStream: InputStream): Pair<Socks5ConnectRequest, ByteArray>? {
        val buf = ByteArrayOutputStream()
        val tmp = ByteArray(256)
        while (buf.size() < 512) {
            val n = inStream.read(tmp)
            if (n <= 0) return null
            buf.write(tmp, 0, n)
            val data = buf.toByteArray()
            if (data.size < 4) continue
            val atyp = data[3]
            val needed = when (atyp) {
                Socks5Codec.ATYP_IPV4 -> 4 + 4 + 2
                Socks5Codec.ATYP_IPV6 -> 4 + 16 + 2
                Socks5Codec.ATYP_DOMAIN -> {
                    if (data.size < 5) continue
                    4 + 1 + (data[4].toInt() and 0xFF) + 2
                }
                else -> {
                    // Let parseConnectRequest throw Socks5ProtocolException(REPLY_ATYP_NOT_SUPPORTED).
                    Socks5Codec.parseConnectRequest(data)
                    return null
                }
            }
            if (data.size >= needed) {
                val req = Socks5Codec.parseConnectRequest(data)
                val trailing = if (data.size > req.consumedBytes) {
                    data.copyOfRange(req.consumedBytes, data.size)
                } else {
                    ByteArray(0)
                }
                return req to trailing
            }
        }
        return null
    }

    private fun readExact(inStream: InputStream, dst: ByteArray, offset: Int, length: Int): Boolean {
        var pos = offset
        val end = offset + length
        while (pos < end) {
            val n = inStream.read(dst, pos, end - pos)
            if (n < 0) return false
            pos += n
        }
        return true
    }

    override fun close() {
        running.set(false)
        boundPort = 0
        try {
            serverSocket?.close()
        } catch (_: Exception) {
        }
        serverSocket = null
        acceptThread = null
    }
}
