package org.valgorithms.rigmesh.network

import org.json.JSONObject
import org.valgorithms.rigmesh.protocol.Frame
import org.valgorithms.rigmesh.protocol.FrameCodec
import org.valgorithms.rigmesh.security.DeviceIdentity
import org.valgorithms.rigmesh.security.SecureSession
import org.valgorithms.rigmesh.security.SessionHandshake
import org.valgorithms.rigmesh.security.TrustStore
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * Live JVM/Android TCP, outer TLS 1.3, Bluetooth RFCOMM, and stream tunnel client speaking
 * RIGMESH-HS-V2 (or V1 fallback), padded AEAD framing, directional forward-secret rekeying,
 * RM01 control frames, and RMX1 stream multiplexing wire-compatible with PHP
 * `Valgorithms\Rigmesh\Network\NetworkServer`.
 */
class NetworkTunnelClient(
    private val identity: DeviceIdentity,
    private val trustStore: TrustStore,
    private val profile: TrafficProfile = TrafficProfile.Auto,
    private val codec: FrameCodec = FrameCodec(),
    private val maxControlFrameBytes: Int = 16_384,
) : Closeable {
    private val profileConfig = TrafficProfileConfig.forProfile(profile)
    private val writeLock = Any()
    private val rekeyLock = Any()
    private val nextStreamId = AtomicLong(1L) // Client opens odd RMX1 stream IDs (1, 3, 5, ...)
    private val rekeyEpoch = AtomicInteger(0)
    private val rekeyPending = AtomicBoolean(false)
    private val closed = AtomicBoolean(false)
    private val streams = ConcurrentHashMap<Long, LogicalStream>()

    @Volatile private var transport: Closeable? = null
    @Volatile private var input: InputStream? = null
    @Volatile private var output: OutputStream? = null
    @Volatile private var txSession: SecureSession? = null
    @Volatile private var rxSession: SecureSession? = null
    @Volatile private var readerThread: Thread? = null

    fun isConnected(): Boolean = !closed.get() && transport != null && txSession != null && rxSession != null

    fun activeCipherSuite(): CipherSuite? = txSession?.cipherSuite

    fun activePaddingBucketBytes(): Int = txSession?.paddingBucketBytes ?: 0

    fun currentRekeyEpoch(): Int = rekeyEpoch.get()

    /**
     * Connect over plain TCP or outer TLS 1.3 encapsulation.
     *
     * Security model: Outer TLS defends against public Wi-Fi DPI/middleboxes; peer identity and
     * forward secrecy are cryptographically verified by the inner Ed25519+X25519 AEAD handshake.
     */
    fun connect(
        host: String,
        port: Int,
        useOuterTls: Boolean = profileConfig.requireOuterTls,
        timeoutMs: Int = 5_000,
        socketProtector: ((Socket) -> Boolean)? = null,
        preferredCiphers: List<CipherSuite> = SecureSession.supportedCipherSuites(),
        paddingBucketBytes: Int = profileConfig.paddingBucketBytes,
    ) {
        check(!isConnected()) { "NetworkTunnelClient is already connected." }

        val rawSocket = Socket()
        var transportSocket: Socket = rawSocket
        try {
            rawSocket.tcpNoDelay = true
            if (socketProtector != null && !socketProtector(rawSocket)) {
                throw IOException("VpnService.protect() rejected outer tunnel socket.")
            }
            rawSocket.connect(InetSocketAddress(host, port), timeoutMs)
            rawSocket.soTimeout = timeoutMs

            transportSocket = if (useOuterTls) {
                val sslFactory = createOuterTlsSocketFactory()
                val ssl = sslFactory.createSocket(rawSocket, host, port, true) as SSLSocket
                ssl.enabledProtocols = ssl.supportedProtocols.filter { it == "TLSv1.3" || it == "TLSv1.2" }.toTypedArray()
                ssl.startHandshake()
                ssl
            } else {
                rawSocket
            }

            connectStreams(
                inStream = transportSocket.getInputStream(),
                outStream = transportSocket.getOutputStream(),
                transportCloseable = transportSocket,
                preferredCiphers = preferredCiphers,
                paddingBucketBytes = paddingBucketBytes,
                onHandshakeComplete = { transportSocket.soTimeout = 0 },
            )
        } catch (t: Throwable) {
            runCatching { transportSocket.close() }
            if (transportSocket !== rawSocket) {
                runCatching { rawSocket.close() }
            }
            throw t
        }
    }

    /**
     * Establish a RIGMESH-HS-V2 (or V1 fallback) encrypted multiplexed tunnel over any
     * full-duplex byte stream (TCP socket, TLS socket, Bluetooth RFCOMM socket, or in-memory pipe).
     */
    fun connectStreams(
        inStream: InputStream,
        outStream: OutputStream,
        transportCloseable: Closeable,
        preferredCiphers: List<CipherSuite> = SecureSession.supportedCipherSuites(),
        paddingBucketBytes: Int = profileConfig.paddingBucketBytes,
        onHandshakeComplete: (() -> Unit)? = null,
    ) {
        check(!isConnected()) { "NetworkTunnelClient is already connected." }
        closed.set(false)

        try {
            val handshake = SessionHandshake(
                identity = identity,
                trustStore = trustStore,
                isServer = false,
                preferredCiphers = preferredCiphers,
                paddingBucketBytes = paddingBucketBytes,
            )
            val clientHello = handshake.createHello().put("op", "handshake_hello")
            outStream.write(codec.encode(Frame(clientHello)))
            outStream.flush()

            val serverFrame = readExactOneRm01Frame(inStream)
            val op = serverFrame.header.optString("op")
            if (op != "handshake_hello") {
                throw SecurityException(serverFrame.header.optString("error", "Handshake rejected by peer."))
            }

            val session = handshake.complete(serverFrame.header)
            onHandshakeComplete?.invoke()

            transport = transportCloseable
            input = inStream
            output = outStream
            txSession = session
            rxSession = session

            val thread = Thread({ readLoop(inStream) }, "rigmesh-net-client-reader").apply {
                isDaemon = true
                start()
            }
            readerThread = thread
        } catch (t: Throwable) {
            runCatching { transportCloseable.close() }
            throw t
        }
    }

    /**
     * Open a logical RMX1 stream, send a single RM01 `net.open`, parse a single leading `net.ready`
     * or `net.error`, and preserve any trailing raw application/VPN bytes intact.
     */
    fun openStream(
        kind: NetworkRouteKind,
        host: String = "",
        port: Int = 0,
        routeId: String? = null,
        timeoutMs: Long = 5_000L,
    ): LogicalStream {
        check(isConnected()) { "NetworkTunnelClient is not connected." }
        val streamId = nextStreamId.getAndAdd(2L)
        val stream = LogicalStream(streamId, this, maxChunkBytes = profileConfig.maxChunkBytes)
        streams[streamId] = stream

        sendMuxFrame(MuxFrame.syn(streamId))
        val openFrame = NetControlCodec.buildNetOpen(NetOpenRequest(kind, host, port, routeId))
        stream.write(codec.encode(openFrame))

        val ctrlBuf = ByteArrayOutputStream()
        val deadline = System.currentTimeMillis() + timeoutMs
        while (true) {
            val remaining = deadline - System.currentTimeMillis()
            if (remaining <= 0L) {
                stream.close()
                throw IOException("Timed out waiting for net.ready response.")
            }
            val chunk = stream.read(remaining) ?: throw IOException("Stream closed before net.ready.")
            ctrlBuf.write(chunk)
            val drained = drainOneRm01(ctrlBuf.toByteArray())
            if (drained != null) {
                val (reply, trailing) = drained
                val op = reply.header.optString("op")
                if (op != NetControlCodec.OP_NET_READY) {
                    val err = if (op == NetControlCodec.OP_NET_ERROR) {
                        val parsed = NetControlCodec.parseNetError(reply)
                        "${parsed.code}: ${parsed.error}"
                    } else {
                        "Unexpected control reply: $op"
                    }
                    stream.close()
                    throw SecurityException(err)
                }
                if (trailing.isNotEmpty()) {
                    stream.pushBack(trailing)
                }
                return stream
            }
        }
    }

    /**
     * Trigger a race-free directional forward-secret session rekey matching PHP `MultiplexedTunnelClient`.
     */
    fun triggerRekey() {
        synchronized(rekeyLock) {
            if (!isConnected() || !rekeyPending.compareAndSet(false, true)) {
                return
            }
            val curTx = txSession ?: run {
                rekeyPending.set(false)
                return
            }
            val nextEpoch = rekeyEpoch.get() + 1
            sendEncrypted(NetControlCodec.buildRekey(nextEpoch))
            // Switch TX immediately so all subsequent outbound frames match the server's new RX epoch.
            txSession = curTx.rekey(nextEpoch)
        }
    }

    fun sendKeepalive(seq: Long) {
        if (isConnected()) {
            sendEncrypted(NetControlCodec.buildKeepalive(seq))
        }
    }

    internal fun sendMuxFrame(frame: MuxFrame) {
        val bytes = frame.encode()
        sendEncrypted(Frame(JSONObject().put("op", NetControlCodec.OP_NET_MUX), bytes))
    }

    internal fun removeStream(streamId: Long) {
        streams.remove(streamId)
    }

    private fun sendEncrypted(inner: Frame) {
        synchronized(writeLock) {
            val out = output ?: throw IOException("Transport output closed.")
            val tx = txSession ?: throw IOException("Session not established.")
            val wireInner = codec.encode(inner)
            val encrypted = tx.encrypt(wireInner)
            val outer = codec.encode(Frame(JSONObject().put("op", "aead"), encrypted))
            out.write(outer)
            out.flush()
        }
    }

    private fun readLoop(inStream: InputStream) {
        val muxBuf = ByteArrayOutputStream()
        try {
            while (!closed.get()) {
                val outer = readExactOneRm01Frame(inStream)
                if (outer.header.optString("op") != "aead") {
                    break
                }
                val rx = rxSession ?: break
                val innerBytes = rx.decrypt(outer.payload)
                val inner = codec.decodeSingle(innerBytes)
                when (inner.header.optString("op")) {
                    NetControlCodec.OP_NET_MUX -> {
                        if (inner.payload.isNotEmpty()) {
                            muxBuf.write(inner.payload)
                            for (muxFrame in MuxFrame.drain(muxBuf)) {
                                dispatchMuxFrame(muxFrame)
                            }
                        }
                    }

                    NetControlCodec.OP_NET_KEEPALIVE -> {
                        val seq = inner.header.optLong("seq", 0L)
                        sendEncrypted(NetControlCodec.buildKeepaliveAck(seq))
                    }

                    NetControlCodec.OP_NET_KEEPALIVE_ACK -> Unit

                    NetControlCodec.OP_NET_REKEY_ACK -> {
                        val epoch = inner.header.optInt("epoch", -1)
                        val expected = rekeyEpoch.get() + 1
                        if (rekeyPending.get() && epoch == expected) {
                            rxSession = rx.rekey(epoch)
                            rekeyEpoch.set(epoch)
                            rekeyPending.set(false)
                        }
                    }

                    else -> break
                }
            }
        } catch (_: Exception) {
            // Connection closed or failed; signal all active logical streams.
        } finally {
            close()
        }
    }

    private fun dispatchMuxFrame(frame: MuxFrame) {
        val stream = streams[frame.streamId] ?: return
        if (frame.hasFlag(MuxFrame.FLAG_WINDOW_UPDATE)) {
            stream.creditWindow(frame.lengthOrWindow)
        }
        if (frame.hasFlag(MuxFrame.FLAG_DATA) && frame.payload.isNotEmpty()) {
            stream.deliverData(frame.payload)
        }
        if (frame.hasFlag(MuxFrame.FLAG_FIN)) {
            stream.markRemoteClosed()
        }
        if (frame.hasFlag(MuxFrame.FLAG_RST)) {
            stream.markReset()
        }
    }

    private fun readExactOneRm01Frame(inStream: InputStream): Frame {
        val prefix = ByteArray(FrameCodec.PREFIX_BYTES)
        readFully(inStream, prefix)
        for (i in 0 until 4) {
            if (prefix[i] != FrameCodec.MAGIC[i]) {
                throw IOException("Invalid RM01 frame magic.")
            }
        }
        val lengths = ByteBuffer.wrap(prefix, 4, 8).order(ByteOrder.BIG_ENDIAN)
        val headerLen = lengths.int
        val payloadLen = lengths.int
        if (headerLen <= 0 || headerLen > FrameCodec.DEFAULT_MAX_HEADER_BYTES ||
            payloadLen < 0 || payloadLen > FrameCodec.DEFAULT_MAX_PAYLOAD_BYTES
        ) {
            throw IOException("RM01 frame lengths out of bounds.")
        }
        val full = ByteArray(FrameCodec.PREFIX_BYTES + headerLen + payloadLen)
        System.arraycopy(prefix, 0, full, 0, FrameCodec.PREFIX_BYTES)
        readFully(inStream, full, FrameCodec.PREFIX_BYTES, headerLen + payloadLen)
        return codec.decodeSingle(full)
    }

    private fun drainOneRm01(bytes: ByteArray): Pair<Frame, ByteArray>? {
        if (bytes.isEmpty()) return null
        if (bytes.size < 4) {
            for (i in bytes.indices) {
                if (bytes[i] != FrameCodec.MAGIC[i]) throw IOException("Invalid control frame magic.")
            }
            return null
        }
        for (i in 0 until 4) {
            if (bytes[i] != FrameCodec.MAGIC[i]) throw IOException("Invalid control frame magic.")
        }
        if (bytes.size < FrameCodec.PREFIX_BYTES) return null
        val lengths = ByteBuffer.wrap(bytes, 4, 8).order(ByteOrder.BIG_ENDIAN)
        val headerLen = lengths.int
        val payloadLen = lengths.int
        val total = FrameCodec.PREFIX_BYTES + headerLen + payloadLen
        if (headerLen <= 0 || payloadLen < 0 || total > maxControlFrameBytes) {
            throw IOException("Control frame size out of bounds.")
        }
        if (bytes.size < total) return null
        val frame = codec.decodeSingle(bytes.copyOfRange(0, total))
        val trailing = if (total < bytes.size) bytes.copyOfRange(total, bytes.size) else ByteArray(0)
        return frame to trailing
    }

    private fun readFully(inStream: InputStream, dst: ByteArray, offset: Int = 0, length: Int = dst.size) {
        var pos = offset
        val end = offset + length
        while (pos < end) {
            val n = inStream.read(dst, pos, end - pos)
            if (n < 0) throw EOFException("Unexpected end of stream.")
            pos += n
        }
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        val active = streams.values.toList()
        streams.clear()
        for (s in active) {
            s.markReset()
        }
        try {
            transport?.close()
        } catch (_: Exception) {
        }
        transport = null
        input = null
        output = null
        txSession = null
        rxSession = null
        rekeyPending.set(false)
    }

    private fun createOuterTlsSocketFactory(): javax.net.ssl.SSLSocketFactory {
        val trustAll = arrayOf<TrustManager>(object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>?, authType: String?) = Unit
            override fun checkServerTrusted(chain: Array<X509Certificate>?, authType: String?) = Unit
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        })
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(null, trustAll, SecureRandom())
        return ctx.socketFactory
    }

    /**
     * Explicit read outcome distinguishing remote EOF/close/reset from a temporary poll timeout.
     */
    sealed class StreamReadResult {
        class Data(val bytes: ByteArray) : StreamReadResult()
        object Timeout : StreamReadResult()
        object Eof : StreamReadResult()
    }

    /**
     * Bidirectional RMX1 logical stream with credit-based flow control.
     */
    class LogicalStream internal constructor(
        val streamId: Long,
        private val client: NetworkTunnelClient,
        private val maxChunkBytes: Int = 32_768,
        initialWindowBytes: Long = 65_536L,
    ) : Closeable {
        private val sendWindow = AtomicLong(initialWindowBytes)
        private val windowMonitor = Object()
        private val recvConsumedSinceUpdate = AtomicLong(0L)
        private val windowUpdateThreshold = initialWindowBytes / 2L
        private val inbox = LinkedBlockingQueue<ByteArray>()
        private val eofMarker = ByteArray(0)
        private val localClosed = AtomicBoolean(false)
        private val remoteClosed = AtomicBoolean(false)
        private val eofReached = AtomicBoolean(false)
        private val pushbackLock = Any()
        private var pushback: ByteArray = ByteArray(0)

        val isEof: Boolean
            get() = eofReached.get()

        val isRemoteClosed: Boolean
            get() = remoteClosed.get()

        val isClosed: Boolean
            get() = localClosed.get() || eofReached.get()

        fun write(data: ByteArray) {
            var offset = 0
            while (offset < data.size) {
                check(!localClosed.get()) { "Stream $streamId is closed for writing." }
                val allowed: Int
                synchronized(windowMonitor) {
                    while (sendWindow.get() <= 0L && !localClosed.get() && !remoteClosed.get()) {
                        windowMonitor.wait(50L)
                    }
                    check(!localClosed.get()) { "Stream $streamId is closed." }
                    val avail = sendWindow.get().coerceAtLeast(1L)
                    allowed = minOf(data.size - offset, maxChunkBytes, avail.toInt())
                    sendWindow.addAndGet(-allowed.toLong())
                }
                val chunk = data.copyOfRange(offset, offset + allowed)
                client.sendMuxFrame(MuxFrame.data(streamId, chunk))
                offset += allowed
            }
        }

        fun read(timeoutMs: Long = 5_000L): ByteArray? = when (val res = readOrEof(timeoutMs)) {
            is StreamReadResult.Data -> res.bytes
            StreamReadResult.Timeout, StreamReadResult.Eof -> null
        }

        fun readOrEof(timeoutMs: Long = 5_000L): StreamReadResult {
            synchronized(pushbackLock) {
                if (pushback.isNotEmpty()) {
                    val out = pushback
                    pushback = ByteArray(0)
                    return StreamReadResult.Data(out)
                }
            }
            if (eofReached.get() || localClosed.get()) {
                return StreamReadResult.Eof
            }
            val item = inbox.poll(timeoutMs, TimeUnit.MILLISECONDS)
            if (item == null) {
                return if (eofReached.get() || localClosed.get() || (remoteClosed.get() && inbox.isEmpty())) {
                    eofReached.set(remoteClosed.get())
                    StreamReadResult.Eof
                } else {
                    StreamReadResult.Timeout
                }
            }
            if (item === eofMarker) {
                eofReached.set(true)
                return StreamReadResult.Eof
            }
            val consumed = recvConsumedSinceUpdate.addAndGet(item.size.toLong())
            if (consumed >= windowUpdateThreshold && !remoteClosed.get() && !localClosed.get()) {
                val inc = recvConsumedSinceUpdate.getAndSet(0L)
                if (inc > 0L) {
                    try {
                        client.sendMuxFrame(MuxFrame.windowUpdate(streamId, inc))
                    } catch (_: Exception) {
                    }
                }
            }
            return StreamReadResult.Data(item)
        }

        internal fun pushBack(bytes: ByteArray) {
            if (bytes.isEmpty()) return
            synchronized(pushbackLock) {
                pushback = bytes + pushback
            }
        }

        internal fun deliverData(payload: ByteArray) {
            if (payload.isNotEmpty()) {
                inbox.offer(payload)
            }
        }

        internal fun creditWindow(increment: Long) {
            synchronized(windowMonitor) {
                sendWindow.addAndGet(increment)
                windowMonitor.notifyAll()
            }
        }

        internal fun markRemoteClosed() {
            if (remoteClosed.compareAndSet(false, true)) {
                inbox.offer(eofMarker)
                synchronized(windowMonitor) { windowMonitor.notifyAll() }
                if (localClosed.get()) {
                    client.removeStream(streamId)
                }
            }
        }

        internal fun markReset() {
            localClosed.set(true)
            remoteClosed.set(true)
            eofReached.set(true)
            inbox.offer(eofMarker)
            synchronized(windowMonitor) { windowMonitor.notifyAll() }
            client.removeStream(streamId)
        }

        override fun close() {
            if (localClosed.compareAndSet(false, true)) {
                try {
                    client.sendMuxFrame(MuxFrame.fin(streamId))
                } catch (_: Exception) {
                }
                synchronized(windowMonitor) { windowMonitor.notifyAll() }
                client.removeStream(streamId)
            }
        }
    }
}
