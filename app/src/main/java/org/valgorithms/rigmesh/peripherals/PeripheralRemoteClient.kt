package org.valgorithms.rigmesh.peripherals

import org.json.JSONArray
import org.json.JSONObject
import org.valgorithms.rigmesh.protocol.Frame
import org.valgorithms.rigmesh.vgpu.AndroidPoolClient
import org.valgorithms.rigmesh.wan.AndroidUdpTransportClient

/**
 * Remote peripheral client supporting encrypted UDP RMHI datagram fast-path and TCP RPC fallback.
 */
class PeripheralRemoteClient(
    private val udpClient: AndroidUdpTransportClient? = null,
    private val tcpClient: AndroidPoolClient? = null,
    private val host: String = "",
    private val port: Int = 0,
    private val buttonUpRedundantCopies: Int = DEFAULT_BUTTON_UP_REDUNDANT_COPIES,
    private val buttonUpSpacingMs: Long = DEFAULT_BUTTON_UP_SPACING_MS,
    private val sleepFn: (Long) -> Unit = { Thread.sleep(it) },
) {
    fun acquireLease(
        scopes: List<String>,
        ttlSeconds: Int = 3600,
        idleTimeoutSeconds: Int = 300,
        requestFocusLock: Boolean = true,
    ): JSONObject {
        val scopeArr = JSONArray()
        scopes.forEach { scopeArr.put(it) }
        val reply = sendRpc(
            "peripheral_lease_acquire",
            JSONObject()
                .put("scopes", scopeArr)
                .put("ttl_seconds", ttlSeconds)
                .put("idle_timeout_seconds", idleTimeoutSeconds)
                .put("request_focus_lock", requestFocusLock),
        )
        if (reply.header.has("error") || !reply.header.optBoolean("ok", true)) {
            throw SecurityException(reply.header.optString("error", "Peripheral request rejected."))
        }
        return reply.header.optJSONObject("lease") ?: JSONObject()
    }

    internal fun acquireViewerInputLease(
        ttlSeconds: Int = 3600,
        idleTimeoutSeconds: Int = 300,
        requestFocusLock: Boolean = true,
    ): JSONObject = try {
        acquireLease(
            scopes = DEFAULT_VIEWER_INPUT_SCOPES,
            ttlSeconds = ttlSeconds,
            idleTimeoutSeconds = idleTimeoutSeconds,
            requestFocusLock = requestFocusLock,
        )
    } catch (_: SecurityException) {
        acquireLease(
            scopes = LEGACY_VIEWER_INPUT_SCOPES,
            ttlSeconds = ttlSeconds,
            idleTimeoutSeconds = idleTimeoutSeconds,
            requestFocusLock = requestFocusLock,
        )
    }

    fun releaseLease(leaseId: String? = null): JSONObject {
        val header = JSONObject()
        if (!leaseId.isNullOrBlank()) {
            header.put("lease_id", leaseId)
        }
        return sendRpc("peripheral_lease_release", header).header
    }

    fun sendEvent(
        event: HidEvent,
        preferDatagram: Boolean = true,
        applicationId: String? = null,
    ): JSONObject? {
        if (preferDatagram && udpClient != null && event.kind != InputEventKind.CLIPBOARD_SYNC) {
            sendDatagramEvent(event) { payload -> udpClient.sendDatagram(payload) }
            return null
        }
        val header = JSONObject().put("event", event.toJson())
        if (!applicationId.isNullOrBlank()) {
            header.put("application_id", applicationId)
        }
        return sendRpc("peripheral_event", header).header
    }

    fun releaseAll(): JSONObject {
        val reply = sendRpc("peripheral_release_all")
        if (reply.header.has("error") || !reply.header.optBoolean("ok", true)) {
            throw SecurityException(reply.header.optString("error", "Peripheral request rejected."))
        }
        return reply.header
    }

    fun status(): JSONObject {
        val reply = sendRpc("peripheral_status")
        if (reply.header.has("error") || !reply.header.optBoolean("ok", true)) {
            throw SecurityException(reply.header.optString("error", "Peripheral request rejected."))
        }
        return reply.header
    }

    internal fun sendDatagramEvent(event: HidEvent, sender: (ByteArray) -> Unit) {
        val encoded = InputPacketCodec.encode(event)
        sender(encoded)
        if (event.kind == InputEventKind.POINTER_BUTTON && !event.pressed) {
            val extraCopies = buttonUpRedundantCopies.coerceIn(0, 3)
            for (i in 0 until extraCopies) {
                if (buttonUpSpacingMs > 0L) {
                    sleepFn(buttonUpSpacingMs)
                }
                sender(encoded)
            }
        }
    }

    private fun sendRpc(op: String, extraHeader: JSONObject = JSONObject()): Frame {
        if (udpClient != null) {
            return udpClient.sendFrame(op, extraHeader)
        }
        val tcp = tcpClient ?: throw IllegalStateException("No UDP or TCP transport configured for PeripheralRemoteClient.")
        return tcp.request(host, port, op, extraHeader)
    }

    companion object {
        const val DEFAULT_BUTTON_UP_REDUNDANT_COPIES = 1
        const val DEFAULT_BUTTON_UP_SPACING_MS = 12L
        val DEFAULT_VIEWER_INPUT_SCOPES: List<String> = listOf("input_pointer", "input_keyboard", "input_gamepad")
        val LEGACY_VIEWER_INPUT_SCOPES: List<String> = listOf("input_pointer", "input_gamepad")
    }
}
