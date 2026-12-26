package org.valgorithms.rigmesh.vgpu

import org.json.JSONArray
import org.json.JSONObject
import org.valgorithms.rigmesh.hardware.AndroidTelemetryProvider
import org.valgorithms.rigmesh.hardware.HardwareSnapshot
import org.valgorithms.rigmesh.policy.MobileSharePolicy
import org.valgorithms.rigmesh.protocol.Frame
import org.valgorithms.rigmesh.protocol.FrameCodec
import org.valgorithms.rigmesh.protocol.PrivacySanitizer
import org.valgorithms.rigmesh.security.DeviceIdentity
import org.valgorithms.rigmesh.security.SecureSession
import org.valgorithms.rigmesh.security.SessionHandshake
import org.valgorithms.rigmesh.security.TrustStore
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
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
    private val trustStoreProvider: () -> TrustStore = { trustStore },
    private val updateTriggerHandler: (() -> JSONObject)? = null,
    private val telemetryProvider: AndroidTelemetryProvider? = null,
    private val wifiProvider: (() -> Boolean)? = null,
    private val agentFrameHandler: ((Frame, String) -> Frame)? = null,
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
            val handshake = SessionHandshake(identity, trustStoreProvider(), isServer = true)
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
                        val reply = dispatch(inner, session.remotePeerId)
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

    private fun dispatch(inner: Frame, remotePeerId: String): Frame {
        val op = inner.header.optString("op")
        if (op.startsWith("agent_")) {
            return agentFrameHandler?.invoke(inner, remotePeerId)
                ?: Frame(JSONObject().put("ok", false).put("agent_error", "Agent control handler is not configured."))
        }
        return when (op) {
            "ping" -> Frame(JSONObject().put("ok", true).put("pong", true))
            "inventory" -> Frame(JSONObject().put("ok", true).put("inventory", inventoryProvider()))
            "capabilities" -> Frame(JSONObject().put("ok", true).put("profile", buildCapabilityProfile()))
            "pool_status" -> Frame(JSONObject().put("ok", true).put("pool", poolStatusProvider()))
            "status" -> {
                val header = JSONObject()
                    .put("ok", true)
                    .put("peer_id", identity.peerId)
                    .put("os_env", "android")
                    .put("running", running.get())
                    .put("bound_port", boundPort)
                    .put("shadow_resources", shadowResources.size)
                    .put("pool", poolStatusProvider())
                val telemetry = telemetryProvider?.snapshot()
                if (telemetry != null) {
                    header.put("android_telemetry", telemetry.toJson())
                    header.put("provenance", telemetry.provenance)
                } else {
                    header.put("provenance", "untested")
                }
                Frame(PrivacySanitizer.sanitizeJson(header))
            }
            "metrics" -> {
                val header = JSONObject()
                    .put("ok", true)
                    .put("peer_id", identity.peerId)
                    .put("os_env", "android")
                    .put("shadow_resources", shadowResources.size)
                val telemetry = telemetryProvider?.snapshot()
                if (telemetry != null) {
                    header.put("android_telemetry", telemetry.toJson())
                    header.put("provenance", telemetry.provenance)
                } else {
                    header.put("provenance", "untested")
                }
                Frame(PrivacySanitizer.sanitizeJson(header))
            }
            "trigger_update" -> {
                val res = updateTriggerHandler?.invoke()
                    ?: JSONObject().put("ok", true).put("action", "unsupported")
                Frame(res)
            }
            "run" -> {
                val guard = checkGuardrail()
                if (guard != null) return guard
                val req = inner.header.optJSONObject("capability_requirement")
                if (req != null) {
                    val profile = buildCapabilityProfile()
                    val missing = missingRequirements(profile, req)
                    if (missing.isNotEmpty()) {
                        return Frame(
                            JSONObject()
                                .put("error", "capability_unsupported")
                                .put("missing_requirements", JSONArray(missing))
                        )
                    }
                }
                val workloadId = inner.header.optString("workload_id", "default")
                val outBytes = ("android:" + String(inner.payload, StandardCharsets.UTF_8))
                    .toByteArray(StandardCharsets.UTF_8)
                Frame(
                    JSONObject()
                        .put("ok", true)
                        .put("executed_on", "android")
                        .put("peer_id", identity.peerId)
                        .put("workload_id", workloadId),
                    outBytes,
                )
            }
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

    private fun buildCapabilityProfile(): JSONObject {
        val snap = snapshotProvider()
        val inv = inventoryProvider()
        val devices = inv.optJSONArray("devices") ?: JSONArray()
        val features = linkedSetOf("android")
        if (snap.abi.isNotBlank() && snap.abi != "unknown") {
            features.add(snap.abi.trim().lowercase())
        }
        if (snap.hasVulkan) {
            features.add("vulkan")
        }
        if (snap.hasNnapi) {
            features.add("nnapi")
        }
        if (!snap.glesVersion.isNullOrBlank()) {
            features.add("gles")
        }

        val healthy = policyProvider().evaluateSharing(
            batteryPercent = snap.batteryPercent,
            isCharging = snap.isCharging,
            thermalStatus = snap.thermalStatus,
            onWifi = wifiProvider?.invoke() ?: snap.onWifi,
        ).allowed

        val profile = JSONObject()
            .put("peer_id", identity.peerId)
            .put("label", "android-node")
            .put("os_env", "android")
            .put("devices", devices)
            .put("features", JSONArray(features.toList()))
            .put("offered_scopes", JSONArray(listOf("observe", "compute")))
            .put("healthy", healthy)
            .put("is_local", false)
            .put("available_ram_bytes", snap.totalRamBytes ?: JSONObject.NULL)
            .put("provenance", snap.provenance)
        return PrivacySanitizer.sanitizeJson(profile)
    }

    private fun missingRequirements(profile: JSONObject, req: JSONObject): List<String> {
        val missing = mutableListOf<String>()

        val reqOsEnvs = req.optJSONArray("required_os_envs")
        if (reqOsEnvs != null && reqOsEnvs.length() > 0) {
            var osMatch = false
            for (i in 0 until reqOsEnvs.length()) {
                if (reqOsEnvs.optString(i).trim().equals("android", ignoreCase = true)) {
                    osMatch = true
                    break
                }
            }
            if (!osMatch) {
                missing.add("os_env:android")
            }
        }

        val devices = profile.optJSONArray("devices") ?: JSONArray()
        val reqVendors = req.optJSONArray("required_vendors")
        if (reqVendors != null && reqVendors.length() > 0) {
            var vendorMatch = false
            for (i in 0 until reqVendors.length()) {
                val target = reqVendors.optString(i).trim().lowercase()
                if (target.isEmpty() || target == "android") {
                    vendorMatch = true
                    break
                }
                for (d in 0 until devices.length()) {
                    val dev = devices.optJSONObject(d) ?: continue
                    val vendor = dev.optString("vendor", "").lowercase()
                    val name = dev.optString("name", "").lowercase()
                    if (vendor.contains(target) || name.contains(target)) {
                        vendorMatch = true
                        break
                    }
                }
                if (vendorMatch) break
            }
            if (!vendorMatch) {
                missing.add("vendor")
            }
        }

        val featureSet = mutableSetOf<String>()
        val profFeatures = profile.optJSONArray("features")
        if (profFeatures != null) {
            for (i in 0 until profFeatures.length()) {
                val f = profFeatures.optString(i).trim().lowercase()
                if (f.isNotEmpty()) featureSet.add(f)
            }
        }
        for (d in 0 until devices.length()) {
            val dev = devices.optJSONObject(d) ?: continue
            val backend = dev.optString("backend", "").trim().lowercase()
            if (backend.isNotEmpty()) featureSet.add(backend)
        }

        val reqFeatures = req.optJSONArray("required_features")
        if (reqFeatures != null) {
            for (i in 0 until reqFeatures.length()) {
                val needed = reqFeatures.optString(i).trim().lowercase()
                if (needed.isNotEmpty() && needed !in featureSet) {
                    missing.add("feature:$needed")
                }
            }
        }

        val reqAnyFeatures = req.optJSONArray("required_any_features")
        if (reqAnyFeatures != null && reqAnyFeatures.length() > 0) {
            var anyMatch = false
            for (i in 0 until reqAnyFeatures.length()) {
                val needed = reqAnyFeatures.optString(i).trim().lowercase()
                if (needed.isNotEmpty() && needed in featureSet) {
                    anyMatch = true
                    break
                }
            }
            if (!anyMatch) {
                missing.add("any_feature")
            }
        }

        return missing
    }

    private fun checkGuardrail(): Frame? {
        val snap = snapshotProvider()
        val verdict = policyProvider().evaluateSharing(
            batteryPercent = snap.batteryPercent,
            isCharging = snap.isCharging,
            thermalStatus = snap.thermalStatus,
            onWifi = wifiProvider?.invoke() ?: snap.onWifi,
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
        Socket().use { sock ->
            sock.connect(InetSocketAddress(host, port), timeoutMs)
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
