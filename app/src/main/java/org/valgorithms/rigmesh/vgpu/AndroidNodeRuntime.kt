package org.valgorithms.rigmesh.vgpu

import org.json.JSONObject
import org.valgorithms.rigmesh.hardware.HardwareSnapshot
import org.valgorithms.rigmesh.policy.MobileSharePolicy
import org.valgorithms.rigmesh.protocol.Frame
import org.valgorithms.rigmesh.protocol.FrameCodec
import org.valgorithms.rigmesh.security.DeviceIdentity
import org.valgorithms.rigmesh.security.SecureSession
import org.valgorithms.rigmesh.security.SessionHandshake
import org.valgorithms.rigmesh.security.TrustStore
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Opt-in encrypted RM01 TCP worker server. Does NOT bind or listen until start() is explicitly called.
 */
class AndroidWorkerServer(
    private val identity: DeviceIdentity,
    private val trustStore: TrustStore,
    private val inventoryProvider: () -> JSONObject,
    private val poolStatusProvider: () -> JSONObject = {
        JSONObject()
            .put("pool_id", "android-local")
            .put("display_name", "Rigmesh Virtual Pooled GPU")
            .put("active_backend_key", "peer-android:GPU.0")
    },
    private val codec: FrameCodec = FrameCodec(),
    private val policyProvider: () -> MobileSharePolicy = {
        MobileSharePolicy(listenerEnabled = true, allowOnBattery = true, wifiOnly = true)
    },
    private val snapshotProvider: () -> HardwareSnapshot = { defaultOkSnapshot },
) {
    private val shadowResources = ConcurrentHashMap<String, ByteArray>()
    private var serverSocket: ServerSocket? = null
    private var acceptThread: Thread? = null
    private val running = AtomicBoolean(false)

    val boundPort: Int
        get() = serverSocket?.localPort ?: 0

    fun shadowResourceCount(): Int = shadowResources.size

    fun start(bindAddress: String = "127.0.0.1", port: Int = 0): Int {
        check(running.compareAndSet(false, true)) { "Worker server is already running." }
        val server = ServerSocket(port, 8, InetAddress.getByName(bindAddress))
        serverSocket = server
        val thread = Thread({
            while (running.get()) {
                val client = try {
                    server.accept()
                } catch (_: Exception) {
                    break
                }
                Thread({ handleClient(client) }, "rigmesh-android-conn").apply {
                    isDaemon = true
                    start()
                }
            }
        }, "rigmesh-android-accept")
        thread.isDaemon = true
        thread.start()
        acceptThread = thread
        return server.localPort
    }

    private fun handleClient(socket: Socket) {
        socket.use { sock ->
            sock.soTimeout = 5000
            val input = sock.getInputStream()
            val output = sock.getOutputStream()
            val buf = ByteArrayOutputStream()
            val chunk = ByteArray(16384)
            val handshake = SessionHandshake(identity, trustStore, isServer = true)
            var session: SecureSession? = null

            try {
                while (true) {
                    val read = input.read(chunk)
                    if (read <= 0) break
                    buf.write(chunk, 0, read)
                    val frames = codec.drain(buf)
                    for (frame in frames) {
                        if (session == null) {
                            if (frame.header.optString("op") != "handshake_hello") {
                                output.write(codec.encode(Frame(JSONObject().put("op", "handshake_error").put("error", "handshake required"))))
                                output.flush()
                                return
                            }
                            session = try {
                                handshake.complete(frame.header)
                            } catch (e: Exception) {
                                output.write(codec.encode(Frame(JSONObject().put("op", "handshake_error").put("error", e.message ?: "untrusted"))))
                                output.flush()
                                return
                            }
                            val serverHello = handshake.createHello().put("op", "handshake_hello")
                            output.write(codec.encode(Frame(serverHello)))
                            output.flush()
                            continue
                        }

                        if (frame.header.optString("op") != "aead") {
                            return
                        }
                        val plainWire = session.decrypt(frame.payload)
                        val inner = codec.decodeSingle(plainWire)
                        val reply = dispatch(inner)
                        val encrypted = session.encrypt(codec.encode(reply))
                        output.write(codec.encode(Frame(JSONObject().put("op", "aead"), encrypted)))
                        output.flush()
                    }
                }
            } catch (_: Exception) {
                // Close untrusted/malformed connections quietly.
            }
        }
    }

    private fun dispatch(inner: Frame): Frame {
        val op = inner.header.optString("op")
        return when (op) {
            "ping" -> Frame(JSONObject().put("ok", true).put("pong", true))
            "inventory" -> Frame(JSONObject().put("ok", true).put("inventory", inventoryProvider()))
            "pool_status" -> Frame(JSONObject().put("ok", true).put("pool", poolStatusProvider()))
            "sync_resource" -> {
                val guard = checkGuardrail()
                if (guard != null) return guard
                val handleId = inner.header.optString("handle_id").trim()
                if (handleId.isEmpty()) {
                    return Frame(JSONObject().put("ok", false).put("error", "missing handle_id"))
                }
                shadowResources[handleId] = inner.payload.copyOf()
                Frame(
                    JSONObject()
                        .put("ok", true)
                        .put("op", "sync_resource")
                        .put("handle_id", handleId)
                        .put("bytes", inner.payload.size)
                )
            }
            "compute" -> {
                val guard = checkGuardrail()
                if (guard != null) return guard
                val handleId = inner.header.optString("handle_id").trim()
                val inputBytes = if (inner.payload.isNotEmpty() || handleId.isEmpty()) {
                    inner.payload
                } else {
                    shadowResources[handleId]
                        ?: return Frame(JSONObject().put("ok", false).put("error", "unknown handle_id"))
                }
                val mode = inner.header.optString("mode", "echo")
                val outBytes = if (mode == "add100_u32le") add100U32Le(inputBytes) else inputBytes
                if (handleId.isNotEmpty() && mode == "add100_u32le") {
                    shadowResources[handleId] = outBytes.copyOf()
                }
                Frame(
                    JSONObject()
                        .put("ok", true)
                        .put("op", "compute")
                        .put("mode", mode)
                        .put("bytes", outBytes.size),
                    outBytes,
                )
            }
            else -> Frame(JSONObject().put("ok", false).put("error", "unknown op: $op"))
        }
    }

    private fun checkGuardrail(): Frame? {
        val snap = snapshotProvider()
        val verdict = policyProvider().evaluateSharing(
            batteryPercent = snap.batteryPercent,
            isCharging = snap.isCharging,
            thermalStatus = snap.thermalStatus,
            onWifi = true,
        )
        return if (verdict.allowed) {
            null
        } else {
            Frame(
                JSONObject()
                    .put("ok", false)
                    .put("error", "guardrail_blocked")
                    .put("reason", verdict.reason)
            )
        }
    }

    fun stop() {
        running.set(false)
        try {
            serverSocket?.close()
        } catch (_: Exception) {
        }
        serverSocket = null
        acceptThread = null
    }

    companion object {
        val defaultOkSnapshot = HardwareSnapshot(
            cpuCores = 1,
            abi = "unknown",
            apiLevel = 35,
            hasVulkan = false,
            vulkanVersion = null,
            glesVersion = null,
            hasNnapi = false,
            totalRamBytes = null,
            batteryPercent = 100,
            isCharging = true,
            thermalStatus = 0,
            provenance = "simulated",
        )

        fun add100U32Le(input: ByteArray): ByteArray {
            require(input.size % 4 == 0) { "add100_u32le expects input length divisible by 4." }
            val out = ByteArray(input.size)
            val srcBuf = ByteBuffer.wrap(input).order(ByteOrder.LITTLE_ENDIAN)
            val dstBuf = ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN)
            while (srcBuf.hasRemaining()) {
                dstBuf.putInt(srcBuf.int + 100)
            }
            return out
        }
    }
}

/**
 * Paired Android client consuming a desktop/server rigmesh node and its unified virtual GPU pool.
 */
class AndroidPoolClient(
    private val identity: DeviceIdentity,
    private val trustStore: TrustStore,
    private val codec: FrameCodec = FrameCodec(),
) {
    fun request(
        host: String,
        port: Int,
        op: String,
        extraHeader: JSONObject = JSONObject(),
        payload: ByteArray = ByteArray(0),
        timeoutMs: Int = 5000,
    ): Frame {
        Socket(host, port).use { sock ->
            sock.soTimeout = timeoutMs
            val input = sock.getInputStream()
            val output = sock.getOutputStream()
            val buf = ByteArrayOutputStream()
            val chunk = ByteArray(16384)

            val handshake = SessionHandshake(identity, trustStore, isServer = false)
            val hello = handshake.createHello().put("op", "handshake_hello")
            output.write(codec.encode(Frame(hello)))
            output.flush()

            val serverFrame = readNextFrame(input, buf, chunk)
            if (serverFrame.header.optString("op") != "handshake_hello") {
                throw SecurityException(serverFrame.header.optString("error", "Handshake rejected."))
            }
            val session = handshake.complete(serverFrame.header)

            val innerHeader = JSONObject(extraHeader.toString()).put("op", op)
            val encrypted = session.encrypt(codec.encode(Frame(innerHeader, payload)))
            output.write(codec.encode(Frame(JSONObject().put("op", "aead"), encrypted)))
            output.flush()

            val replyOuter = readNextFrame(input, buf, chunk)
            if (replyOuter.header.optString("op") != "aead") {
                throw SecurityException("Unencrypted frame received after handshake.")
            }
            val replyPlain = session.decrypt(replyOuter.payload)
            return codec.decodeSingle(replyPlain)
        }
    }

    private fun readNextFrame(
        input: java.io.InputStream,
        buf: ByteArrayOutputStream,
        chunk: ByteArray,
    ): Frame {
        while (true) {
            val frames = codec.drain(buf)
            if (frames.isNotEmpty()) return frames[0]
            val read = input.read(chunk)
            if (read <= 0) throw IllegalStateException("Peer closed connection before replying.")
            buf.write(chunk, 0, read)
        }
    }
}
