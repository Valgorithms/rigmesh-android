package org.valgorithms.rigmesh.wan

import org.json.JSONObject
import org.valgorithms.rigmesh.protocol.Frame
import org.valgorithms.rigmesh.protocol.FrameCodec
import org.valgorithms.rigmesh.security.DeviceIdentity
import org.valgorithms.rigmesh.security.SecureSession
import org.valgorithms.rigmesh.security.SessionHandshake
import org.valgorithms.rigmesh.security.TrustStore
import java.io.Closeable
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketTimeoutException
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * Single-socket encrypted UDP client wire-compatible with PHP Rigmesh UdpTransportServer:
 * - 0x01: Mutual Ed25519+X25519 handshake with 64-packet UDP anti-replay window
 * - 0x02: Encrypted RM01 RPC frame request/response
 * - 0x03/0x04: Hole-punch / RTT probe ping-pong
 * - 0x05: Fire-and-forget encrypted datagrams (RMMS media & RMHI input fast-path)
 */
class AndroidUdpTransportClient(
    private val host: String,
    private val port: Int,
    private val identity: DeviceIdentity,
    private val trustStore: TrustStore,
    private val codec: FrameCodec = FrameCodec(),
    private val timeoutMs: Int = 3000,
) : Closeable {
    private val socket = DatagramSocket().apply {
        try {
            receiveBufferSize = 4 * 1024 * 1024
        } catch (_: Exception) {
        }
        try {
            sendBufferSize = 4 * 1024 * 1024
        } catch (_: Exception) {
        }
    }
    private val targetAddress: InetAddress = InetAddress.getByName(host)
    private val rng = SecureRandom()
    private val nextReqId = AtomicInteger(1)
    private val sendLock = Any()
    private val bgRunning = AtomicBoolean(false)
    private val pendingRpcs = ConcurrentHashMap<Int, CompletableFuture<Frame>>()
    private val pendingProbes = ConcurrentHashMap<String, CompletableFuture<Double>>()
    private val lastSendTimeNs = AtomicLong(0L)
    private var keepaliveExecutor: ScheduledExecutorService? = null
    private var keepaliveFuture: ScheduledFuture<*>? = null
    private var rxThread: Thread? = null
    @Volatile private var session: SecureSession? = null
    @Volatile private var sessionToken: ByteArray? = null
    @Volatile private var datagramListener: ((ByteArray) -> Unit)? = null

    val isConnected: Boolean
        get() = session != null && sessionToken != null && !socket.isClosed

    fun onDatagram(listener: (ByteArray) -> Unit) {
        datagramListener = listener
    }

    fun startBackgroundReceiver(keepaliveIntervalSeconds: Long = DEFAULT_KEEPALIVE_INTERVAL_SECONDS) {
        check(isConnected) { "Cannot start background UDP receiver before connect()." }
        if (!bgRunning.compareAndSet(false, true)) return
        val thread = Thread({
            val recvBuf = ByteArray(65535)
            val pkt = DatagramPacket(recvBuf, recvBuf.size)
            try {
                socket.soTimeout = 500
            } catch (_: Exception) {
            }
            while (bgRunning.get() && !socket.isClosed) {
                val activeSession = session ?: break
                val token = sessionToken ?: break
                try {
                    pkt.setLength(recvBuf.size)
                    socket.receive(pkt)
                    if (pkt.length == 9 && (pkt.data[0].toInt() and 0xFF) == PKT_PROBE_ACK) {
                        val nonceHex = probeNonceHex(pkt.data, 1)
                        pendingProbes.remove(nonceHex)?.complete(System.nanoTime().toDouble())
                        continue
                    }
                    if (pkt.length <= 17) continue
                    val type = pkt.data[0].toInt() and 0xFF
                    if (type != PKT_DATAGRAM && type != PKT_RPC) continue
                    var tokenMatch = true
                    for (i in 0 until 16) {
                        if (pkt.data[1 + i] != token[i]) {
                            tokenMatch = false
                            break
                        }
                    }
                    if (!tokenMatch) continue
                    val plaintext = try {
                        activeSession.decrypt(pkt.data.copyOfRange(17, pkt.length))
                    } catch (_: Exception) {
                        continue
                    }
                    if (type == PKT_DATAGRAM) {
                        datagramListener?.invoke(plaintext)
                    } else {
                        val decoded = try {
                            codec.decodeSingle(plaintext)
                        } catch (_: Exception) {
                            continue
                        }
                        if (decoded.header.has("req_id")) {
                            pendingRpcs.remove(decoded.header.getInt("req_id"))?.complete(decoded)
                        } else if (pendingRpcs.size == 1) {
                            val onlyKey = pendingRpcs.keys.firstOrNull()
                            if (onlyKey != null) {
                                pendingRpcs.remove(onlyKey)?.complete(decoded)
                            }
                        }
                    }
                } catch (_: SocketTimeoutException) {
                    continue
                } catch (_: Exception) {
                    if (!bgRunning.get() || socket.isClosed) break
                }
            }
        }, "rigmesh-udp-rx").apply {
            isDaemon = true
            start()
        }
        rxThread = thread
        if (keepaliveIntervalSeconds > 0L) {
            val interval = keepaliveIntervalSeconds.coerceIn(5L, 55L)
            val exec = Executors.newSingleThreadScheduledExecutor { r ->
                Thread(r, "rigmesh-udp-keepalive").apply { isDaemon = true }
            }
            keepaliveExecutor = exec
            keepaliveFuture = exec.scheduleAtFixedRate({
                if (!bgRunning.get() || !isConnected) return@scheduleAtFixedRate
                val idleNs = System.nanoTime() - lastSendTimeNs.get()
                if (lastSendTimeNs.get() == 0L || idleNs >= TimeUnit.SECONDS.toNanos(interval)) {
                    try {
                        sendKeepaliveProbe()
                    } catch (_: Exception) {
                    }
                }
            }, interval, interval, TimeUnit.SECONDS)
        }
    }

    fun sendKeepaliveProbe() {
        val nonce = ByteArray(8).also { rng.nextBytes(it) }
        val req = byteArrayOf(PKT_PROBE.toByte()) + nonce
        synchronized(sendLock) {
            if (!socket.isClosed) {
                socket.send(DatagramPacket(req, req.size, targetAddress, port))
                lastSendTimeNs.set(System.nanoTime())
            }
        }
    }

    fun stopBackgroundReceiver() {
        bgRunning.set(false)
        keepaliveFuture?.cancel(true)
        keepaliveFuture = null
        keepaliveExecutor?.shutdownNow()
        keepaliveExecutor = null
        val err = IllegalStateException("UDP receiver stopped.")
        for (key in pendingRpcs.keys.toList()) {
            pendingRpcs.remove(key)?.completeExceptionally(err)
        }
        for (key in pendingProbes.keys.toList()) {
            pendingProbes.remove(key)?.completeExceptionally(err)
        }
        rxThread = null
    }

    fun probeRttMs(
        probeTimeoutMs: Int = 1500,
        maxAttempts: Int = DEFAULT_PROBE_MAX_ATTEMPTS,
    ): Double = runWithRetry(maxAttempts = maxAttempts) {
        probeRttMsOnce(probeTimeoutMs)
    }

    private fun probeRttMsOnce(probeTimeoutMs: Int): Double {
        val nonce = ByteArray(8).also { rng.nextBytes(it) }
        val req = byteArrayOf(PKT_PROBE.toByte()) + nonce
        if (bgRunning.get()) {
            val nonceHex = probeNonceHex(nonce, 0)
            val future = CompletableFuture<Double>()
            pendingProbes[nonceHex] = future
            val startNs = System.nanoTime()
            try {
                synchronized(sendLock) {
                    socket.send(DatagramPacket(req, req.size, targetAddress, port))
                    lastSendTimeNs.set(System.nanoTime())
                }
                val recvNs = future.get(probeTimeoutMs.toLong(), TimeUnit.MILLISECONDS)
                return ((recvNs - startNs) / 1_000_000.0).coerceAtLeast(0.0)
            } catch (_: TimeoutException) {
                throw SocketTimeoutException("UDP RTT probe timed out.")
            } catch (e: ExecutionException) {
                throw (e.cause ?: e)
            } finally {
                pendingProbes.remove(nonceHex)
            }
        }
        synchronized(this) {
            socket.soTimeout = probeTimeoutMs
            val startNs = System.nanoTime()
            synchronized(sendLock) {
                socket.send(DatagramPacket(req, req.size, targetAddress, port))
                lastSendTimeNs.set(System.nanoTime())
            }

            val recvBuf = ByteArray(2048)
            val deadline = System.nanoTime() + probeTimeoutMs * 1_000_000L
            while (System.nanoTime() < deadline) {
                val pkt = DatagramPacket(recvBuf, recvBuf.size)
                socket.receive(pkt)
                if (pkt.length == 9 && (pkt.data[0].toInt() and 0xFF) == PKT_PROBE_ACK) {
                    val echoed = pkt.data.copyOfRange(1, 9)
                    if (echoed.contentEquals(nonce)) {
                        return (System.nanoTime() - startNs) / 1_000_000.0
                    }
                }
            }
            throw SocketTimeoutException("UDP RTT probe timed out.")
        }
    }

    @Synchronized
    fun connect(maxAttempts: Int = DEFAULT_CONNECT_MAX_ATTEMPTS) {
        if (isConnected) return
        runWithRetry(maxAttempts = maxAttempts) {
            connectOnce()
        }
    }

    private fun connectOnce() {
        if (isConnected) return
        val handshake = SessionHandshake(identity, trustStore, isServer = false)
        val payloadJson = JSONObject()
            .put("client_hello", handshake.createHello())
            .toString()
            .toByteArray(StandardCharsets.UTF_8)
        val packet = byteArrayOf(PKT_HANDSHAKE.toByte()) + payloadJson
        socket.soTimeout = timeoutMs
        synchronized(sendLock) {
            socket.send(DatagramPacket(packet, packet.size, targetAddress, port))
            lastSendTimeNs.set(System.nanoTime())
        }

        val recvBuf = ByteArray(8192)
        val recvPkt = DatagramPacket(recvBuf, recvBuf.size)
        socket.receive(recvPkt)
        if (recvPkt.length < 2 || (recvPkt.data[0].toInt() and 0xFF) != PKT_HANDSHAKE) {
            throw SecurityException("Invalid UDP handshake reply.")
        }
        val body = String(recvPkt.data, 1, recvPkt.length - 1, StandardCharsets.UTF_8)
        val obj = JSONObject(body)
        if (obj.has("error")) {
            throw SecurityException(obj.optString("error", "UDP handshake rejected."))
        }
        val serverHello = obj.getJSONObject("server_hello")
        val token = Base64.getDecoder().decode(obj.getString("session_token"))
        if (token.size != 16) {
            throw SecurityException("Invalid UDP session token length.")
        }
        session = handshake.complete(serverHello, allowOutOfOrderWindow = true)
        sessionToken = token
    }

    fun sendFrame(
        op: String,
        extraHeader: JSONObject = JSONObject(),
        payload: ByteArray = ByteArray(0),
        rpcTimeoutMs: Int = timeoutMs,
        maxAttempts: Int = DEFAULT_RPC_MAX_ATTEMPTS,
    ): Frame {
        connect()
        val reqId = nextReqId.getAndIncrement()
        return runWithRetry(maxAttempts = maxAttempts) {
            sendFrameAttempt(op, extraHeader, payload, rpcTimeoutMs, reqId)
        }
    }

    private fun sendFrameAttempt(
        op: String,
        extraHeader: JSONObject,
        payload: ByteArray,
        rpcTimeoutMs: Int,
        reqId: Int,
    ): Frame {
        val activeSession = session ?: error("UDP session missing.")
        val token = sessionToken ?: error("UDP token missing.")
        val header = JSONObject(extraHeader.toString())
            .put("op", op)
            .put("req_id", reqId)
        val wire = codec.encode(Frame(header, payload))

        if (bgRunning.get()) {
            val future = CompletableFuture<Frame>()
            pendingRpcs[reqId] = future
            try {
                synchronized(sendLock) {
                    val outPacket = byteArrayOf(PKT_RPC.toByte()) + token + activeSession.encrypt(wire)
                    socket.send(DatagramPacket(outPacket, outPacket.size, targetAddress, port))
                    lastSendTimeNs.set(System.nanoTime())
                }
                return future.get(rpcTimeoutMs.toLong(), TimeUnit.MILLISECONDS)
            } catch (_: TimeoutException) {
                throw SocketTimeoutException("UDP RPC '$op' timed out.")
            } catch (e: ExecutionException) {
                throw (e.cause ?: e)
            } finally {
                pendingRpcs.remove(reqId)
            }
        }

        synchronized(this) {
            synchronized(sendLock) {
                val encrypted = activeSession.encrypt(wire)
                val outPacket = byteArrayOf(PKT_RPC.toByte()) + token + encrypted
                socket.soTimeout = rpcTimeoutMs
                socket.send(DatagramPacket(outPacket, outPacket.size, targetAddress, port))
                lastSendTimeNs.set(System.nanoTime())
            }

            val recvBuf = ByteArray(65535)
            val deadline = System.nanoTime() + rpcTimeoutMs * 1_000_000L
            while (System.nanoTime() < deadline) {
                val pkt = DatagramPacket(recvBuf, recvBuf.size)
                socket.receive(pkt)
                if (pkt.length <= 17) continue
                val type = pkt.data[0].toInt() and 0xFF
                val pktToken = pkt.data.copyOfRange(1, 17)
                if (!pktToken.contentEquals(token)) continue
                val ciphertext = pkt.data.copyOfRange(17, pkt.length)
                val plaintext = try {
                    activeSession.decrypt(ciphertext)
                } catch (_: Exception) {
                    continue
                }
                if (type == PKT_DATAGRAM) {
                    datagramListener?.invoke(plaintext)
                    continue
                }
                if (type == PKT_RPC) {
                    val decoded = codec.decodeSingle(plaintext)
                    if (decoded.header.optInt("req_id", reqId) == reqId) {
                        return decoded
                    }
                }
            }
            throw SocketTimeoutException("UDP RPC '$op' timed out.")
        }
    }

    fun sendDatagram(payload: ByteArray) {
        connect()
        val activeSession = session ?: error("UDP session missing.")
        val token = sessionToken ?: error("UDP token missing.")
        synchronized(sendLock) {
            val packet = byteArrayOf(PKT_DATAGRAM.toByte()) + token + activeSession.encrypt(payload)
            socket.send(DatagramPacket(packet, packet.size, targetAddress, port))
            lastSendTimeNs.set(System.nanoTime())
        }
    }

    @Synchronized
    fun receiveDatagram(recvTimeoutMs: Int = 1000): ByteArray? {
        val activeSession = session ?: return null
        val token = sessionToken ?: return null
        socket.soTimeout = recvTimeoutMs
        val recvBuf = ByteArray(65535)
        return try {
            val pkt = DatagramPacket(recvBuf, recvBuf.size)
            socket.receive(pkt)
            if (pkt.length <= 17) return null
            if ((pkt.data[0].toInt() and 0xFF) != PKT_DATAGRAM) return null
            if (!pkt.data.copyOfRange(1, 17).contentEquals(token)) return null
            val plaintext = activeSession.decrypt(pkt.data.copyOfRange(17, pkt.length))
            datagramListener?.invoke(plaintext)
            plaintext
        } catch (_: SocketTimeoutException) {
            null
        }
    }

    override fun close() {
        stopBackgroundReceiver()
        session = null
        sessionToken = null
        socket.close()
    }

    companion object {
        const val PKT_HANDSHAKE = 0x01
        const val PKT_RPC = 0x02
        const val PKT_PROBE = 0x03
        const val PKT_PROBE_ACK = 0x04
        const val PKT_DATAGRAM = 0x05

        const val DEFAULT_PROBE_MAX_ATTEMPTS = 2
        const val DEFAULT_CONNECT_MAX_ATTEMPTS = 3
        const val DEFAULT_RPC_MAX_ATTEMPTS = 2
        const val DEFAULT_RETRY_BACKOFF_MS = 100L
        // Stay comfortably below UdpTransportServer's 90s idle timeout.
        const val DEFAULT_KEEPALIVE_INTERVAL_SECONDS = 25L

        private fun probeNonceHex(data: ByteArray, offset: Int): String {
            val sb = StringBuilder(16)
            for (i in 0 until 8) {
                val v = data[offset + i].toInt() and 0xFF
                sb.append("0123456789abcdef"[v ushr 4])
                sb.append("0123456789abcdef"[v and 0x0F])
            }
            return sb.toString()
        }

        /**
         * Bounded exponential backoff retry helper for single-shot UDP timeout failures.
         * Non-timeout exceptions (e.g., SecurityException) propagate immediately.
         */
        fun <T> runWithRetry(
            maxAttempts: Int = DEFAULT_RPC_MAX_ATTEMPTS,
            initialBackoffMs: Long = DEFAULT_RETRY_BACKOFF_MS,
            sleepFn: (Long) -> Unit = { Thread.sleep(it) },
            block: (attempt: Int) -> T,
        ): T {
            val attempts = maxAttempts.coerceAtLeast(1)
            var lastTimeout: SocketTimeoutException? = null
            var backoff = initialBackoffMs.coerceAtLeast(0L)
            for (attempt in 1..attempts) {
                try {
                    return block(attempt)
                } catch (e: SocketTimeoutException) {
                    lastTimeout = e
                    if (attempt < attempts && backoff > 0L) {
                        sleepFn(backoff)
                        backoff = (backoff * 2L).coerceAtMost(1_000L)
                    }
                }
            }
            throw lastTimeout ?: SocketTimeoutException("UDP request timed out.")
        }
    }
}

/**
 * Default-closed loopback/LAN UDP test & worker server matching PHP UdpTransportServer framing.
 * Does not bind a socket until start() is called explicitly.
 */
class AndroidUdpLoopbackServer(
    private val identity: DeviceIdentity,
    private val trustStore: TrustStore,
    private val handler: (Frame, String) -> Frame,
    private val datagramHandler: ((ByteArray, String) -> Unit)? = null,
    private val enableStunResponder: Boolean = false,
    private val codec: FrameCodec = FrameCodec(),
    private val trustStoreProvider: () -> TrustStore = { trustStore },
) : Closeable {
    private data class SessionEntry(
        val session: SecureSession,
        val tokenBytes: ByteArray,
        var peerAddr: InetAddress,
        var peerPort: Int,
    )

    private val sessions = ConcurrentHashMap<String, SessionEntry>()
    private val sendLock = Any()
    private val running = AtomicBoolean(false)
    private val rng = SecureRandom()
    private var socket: DatagramSocket? = null
    private var thread: Thread? = null

    val boundPort: Int
        get() = socket?.localPort ?: 0

    fun start(bindAddress: String = "127.0.0.1", port: Int = 0): Int {
        check(running.compareAndSet(false, true)) { "UDP server already running." }
        val sock = DatagramSocket(port, InetAddress.getByName(bindAddress))
        try {
            sock.receiveBufferSize = 4 * 1024 * 1024
        } catch (_: Exception) {
        }
        try {
            sock.sendBufferSize = 4 * 1024 * 1024
        } catch (_: Exception) {
        }
        socket = sock
        val worker = Thread({
            val buf = ByteArray(65535)
            while (running.get() && !sock.isClosed) {
                try {
                    val pkt = DatagramPacket(buf, buf.size)
                    sock.receive(pkt)
                    handlePacket(sock, pkt.data.copyOf(pkt.length), pkt.address, pkt.port)
                } catch (_: Exception) {
                    if (!running.get()) break
                }
            }
        }, "rigmesh-android-udp-srv").apply {
            isDaemon = true
            start()
        }
        thread = worker
        return sock.localPort
    }

    fun activeSessionPeerIds(): Set<String> {
        val trust = trustStoreProvider()
        val out = linkedSetOf<String>()
        for (entry in sessions.values) {
            val peer = trust.get(entry.session.remotePeerId)
            if (peer != null && !peer.revoked) {
                out.add(entry.session.remotePeerId)
            }
        }
        return out
    }

    fun sendDatagramToFirstPeer(payload: ByteArray): Boolean {
        val sock = socket ?: return false
        val entry = sessions.values.firstOrNull() ?: return false
        val trust = trustStoreProvider()
        val peer = trust.get(entry.session.remotePeerId)
        if (peer == null || peer.revoked) return false
        val encrypted = entry.session.encrypt(payload)
        val out = ByteArray(17 + encrypted.size)
        out[0] = AndroidUdpTransportClient.PKT_DATAGRAM.toByte()
        System.arraycopy(entry.tokenBytes, 0, out, 1, 16)
        System.arraycopy(encrypted, 0, out, 17, encrypted.size)
        synchronized(sendLock) {
            sock.send(DatagramPacket(out, out.size, entry.peerAddr, entry.peerPort))
        }
        return true
    }

    fun sendDatagramToPeer(peerId: String, payload: ByteArray): Boolean =
        sendDatagramsToPeer(peerId, listOf(payload)) > 0

    fun sendDatagramsToPeer(peerId: String, payloads: List<ByteArray>): Int {
        if (payloads.isEmpty()) return 0
        val sock = socket ?: return 0
        val trust = trustStoreProvider()
        val peer = trust.get(peerId)
        if (peer == null || peer.revoked) return 0
        val targets = sessions.values.filter { it.session.remotePeerId == peerId }
        if (targets.isEmpty()) return 0
        var sentCount = 0
        for (entry in targets) {
            val addr = entry.peerAddr
            val port = entry.peerPort
            val token = entry.tokenBytes
            val encryptedList = ArrayList<ByteArray>(payloads.size)
            for (payload in payloads) {
                val enc = entry.session.encrypt(payload)
                val out = ByteArray(17 + enc.size)
                out[0] = AndroidUdpTransportClient.PKT_DATAGRAM.toByte()
                System.arraycopy(token, 0, out, 1, 16)
                System.arraycopy(enc, 0, out, 17, enc.size)
                encryptedList.add(out)
            }
            synchronized(sendLock) {
                for (out in encryptedList) {
                    try {
                        sock.send(DatagramPacket(out, out.size, addr, port))
                        sentCount++
                    } catch (_: Exception) {
                        break
                    }
                }
            }
        }
        return sentCount
    }

    private fun handlePacket(sock: DatagramSocket, data: ByteArray, peerAddr: InetAddress, peerPort: Int) {
        if (data.isEmpty()) return
        if (enableStunResponder && data.size >= 20 &&
            data[0] == 0.toByte() && data[1] == 1.toByte() &&
            data[4] == 0x21.toByte() && data[5] == 0x12.toByte() &&
            data[6] == 0xA4.toByte() && data[7] == 0x42.toByte()
        ) {
            val txnId = data.copyOfRange(8, 20)
            val resp = StunProbeClient.encodeXorBindingResponse(txnId, peerAddr.address, peerPort)
            synchronized(sendLock) {
                sock.send(DatagramPacket(resp, resp.size, peerAddr, peerPort))
            }
            return
        }

        val type = data[0].toInt() and 0xFF
        val body = data.copyOfRange(1, data.size)

        if (type == AndroidUdpTransportClient.PKT_PROBE) {
            val ack = byteArrayOf(AndroidUdpTransportClient.PKT_PROBE_ACK.toByte()) + body
            synchronized(sendLock) {
                sock.send(DatagramPacket(ack, ack.size, peerAddr, peerPort))
            }
            return
        }

        if (type == AndroidUdpTransportClient.PKT_HANDSHAKE) {
            val reply = try {
                val msg = JSONObject(String(body, StandardCharsets.UTF_8))
                val clientHello = msg.getJSONObject("client_hello")
                val hs = SessionHandshake(identity, trustStoreProvider(), isServer = true)
                val session = hs.complete(clientHello, allowOutOfOrderWindow = true)
                val token = ByteArray(16).also { rng.nextBytes(it) }
                sessions[bytesToHex(token)] = SessionEntry(session, token, peerAddr, peerPort)
                JSONObject()
                    .put("server_hello", hs.createHello())
                    .put("session_token", Base64.getEncoder().encodeToString(token))
            } catch (e: Exception) {
                JSONObject().put("error", e.message ?: "handshake failed")
            }
            val wire = byteArrayOf(AndroidUdpTransportClient.PKT_HANDSHAKE.toByte()) +
                reply.toString().toByteArray(StandardCharsets.UTF_8)
            synchronized(sendLock) {
                sock.send(DatagramPacket(wire, wire.size, peerAddr, peerPort))
            }
            return
        }

        if ((type != AndroidUdpTransportClient.PKT_RPC && type != AndroidUdpTransportClient.PKT_DATAGRAM) || body.size <= 16) {
            return
        }
        val token = body.copyOfRange(0, 16)
        val tokenKey = bytesToHex(token)
        val entry = sessions[tokenKey] ?: return
        val trusted = trustStoreProvider().get(entry.session.remotePeerId)
        if (trusted == null || trusted.revoked) {
            sessions.remove(tokenKey)
            return
        }
        val prevRecvSeq = entry.session.recvSeq()
        val ciphertext = body.copyOfRange(16, body.size)
        val plaintext = try {
            entry.session.decrypt(ciphertext)
        } catch (_: Exception) {
            return
        }
        if (entry.session.recvSeq() > prevRecvSeq) {
            entry.peerAddr = peerAddr
            entry.peerPort = peerPort
        }

        if (type == AndroidUdpTransportClient.PKT_DATAGRAM) {
            datagramHandler?.invoke(plaintext, entry.session.remotePeerId)
            return
        }

        val req = codec.decodeSingle(plaintext)
        val reply = handler(req, entry.session.remotePeerId)
        val replyHeader = JSONObject(reply.header.toString())
        if (req.header.has("req_id") && !replyHeader.has("req_id")) {
            replyHeader.put("req_id", req.header.getInt("req_id"))
        }
        val outWire = codec.encode(Frame(replyHeader, reply.payload))
        val outEnc = entry.session.encrypt(outWire)
        val outPkt = ByteArray(17 + outEnc.size)
        outPkt[0] = AndroidUdpTransportClient.PKT_RPC.toByte()
        System.arraycopy(entry.tokenBytes, 0, outPkt, 1, 16)
        System.arraycopy(outEnc, 0, outPkt, 17, outEnc.size)
        synchronized(sendLock) {
            sock.send(DatagramPacket(outPkt, outPkt.size, peerAddr, peerPort))
        }
    }

    override fun close() {
        running.set(false)
        sessions.clear()
        socket?.close()
        socket = null
        thread = null
    }

    private fun bytesToHex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }
}
