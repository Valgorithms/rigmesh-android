package org.valgorithms.rigmesh.network

import org.json.JSONObject
import org.valgorithms.rigmesh.protocol.Frame
import org.valgorithms.rigmesh.protocol.PrivacySanitizer
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets

data class NetOpenRequest(
    val streamId: Long,
    val routeKind: NetworkRouteKind,
    val targetHost: String?,
    val targetPort: Int,
    val protocol: String = "tcp",
    val routeId: String? = null,
)

data class NetReadyResponse(
    val streamId: Long,
    val boundPort: Int? = null,
    val cipherSuite: CipherSuite? = null,
    val activePathKind: NetworkPathKind? = null,
)

data class NetErrorResponse(
    val streamId: Long,
    val code: String,
    val error: String,
)

/**
 * Codec for RM01 network-sharing control frames (`net.open`, `net.ready`, `net.error`).
 */
object NetControlCodec {
    const val OP_NET_OPEN = "net.open"
    const val OP_NET_READY = "net.ready"
    const val OP_NET_ERROR = "net.error"

    fun buildNetOpen(request: NetOpenRequest): Frame {
        require(request.streamId in 1L..MuxFrame.MAX_UINT32) { "Invalid stream_id: ${request.streamId}." }
        require(request.targetPort in 1..65_535) { "Invalid target_port: ${request.targetPort}." }
        val proto = request.protocol.trim().lowercase()
        require(proto == "tcp" || proto == "udp") { "Unsupported transport protocol: ${request.protocol}." }

        val hdr = JSONObject()
            .put("op", OP_NET_OPEN)
            .put("stream_id", request.streamId)
            .put("route_kind", request.routeKind.wireName)
            .put("target_port", request.targetPort)
            .put("protocol", proto)
        if (!request.targetHost.isNullOrBlank()) {
            hdr.put("target_host", request.targetHost.trim())
        }
        if (!request.routeId.isNullOrBlank()) {
            hdr.put("route_id", PrivacySanitizer.sanitizeString(request.routeId))
        }
        return Frame(hdr)
    }

    fun parseNetOpen(frame: Frame): NetOpenRequest {
        require(frame.header.optString("op") == OP_NET_OPEN) {
            "Expected $OP_NET_OPEN frame, got '${frame.header.optString("op")}'."
        }
        val streamId = frame.header.optLong("stream_id", -1L)
        require(streamId in 1L..MuxFrame.MAX_UINT32) { "Invalid stream_id in net.open." }
        val routeKind = NetworkRouteKind.fromWireName(frame.header.optString("route_kind"))
            ?: throw IllegalArgumentException("Invalid route_kind in net.open.")
        val targetPort = frame.header.optInt("target_port", -1)
        require(targetPort in 1..65_535) { "Invalid target_port in net.open." }
        val proto = frame.header.optString("protocol", "tcp").trim().lowercase()
        require(proto == "tcp" || proto == "udp") { "Invalid protocol in net.open." }
        val targetHost = if (frame.header.has("target_host") && !frame.header.isNull("target_host")) {
            frame.header.optString("target_host").takeIf { it.isNotBlank() }
        } else {
            null
        }
        val routeId = if (frame.header.has("route_id") && !frame.header.isNull("route_id")) {
            frame.header.optString("route_id").takeIf { it.isNotBlank() }
        } else {
            null
        }
        return NetOpenRequest(
            streamId = streamId,
            routeKind = routeKind,
            targetHost = targetHost,
            targetPort = targetPort,
            protocol = proto,
            routeId = routeId,
        )
    }

    fun buildNetReady(response: NetReadyResponse): Frame {
        require(response.streamId in 1L..MuxFrame.MAX_UINT32) { "Invalid stream_id: ${response.streamId}." }
        val hdr = JSONObject()
            .put("op", OP_NET_READY)
            .put("ok", true)
            .put("stream_id", response.streamId)
        if (response.boundPort != null) {
            require(response.boundPort in 1..65_535) { "Invalid bound_port: ${response.boundPort}." }
            hdr.put("bound_port", response.boundPort)
        }
        if (response.cipherSuite != null) {
            hdr.put("cipher_suite", response.cipherSuite.wireName)
        }
        if (response.activePathKind != null) {
            hdr.put("active_path_kind", response.activePathKind.wireName)
        }
        return Frame(hdr)
    }

    fun parseNetReady(frame: Frame): NetReadyResponse {
        require(frame.header.optString("op") == OP_NET_READY) {
            "Expected $OP_NET_READY frame, got '${frame.header.optString("op")}'."
        }
        val streamId = frame.header.optLong("stream_id", -1L)
        require(streamId in 1L..MuxFrame.MAX_UINT32) { "Invalid stream_id in net.ready." }
        val boundPort = if (frame.header.has("bound_port") && !frame.header.isNull("bound_port")) {
            frame.header.optInt("bound_port").also { require(it in 1..65_535) }
        } else {
            null
        }
        val cipher = if (frame.header.has("cipher_suite") && !frame.header.isNull("cipher_suite")) {
            CipherSuite.fromWireName(frame.header.optString("cipher_suite"))
        } else {
            null
        }
        val path = if (frame.header.has("active_path_kind") && !frame.header.isNull("active_path_kind")) {
            NetworkPathKind.fromWireName(frame.header.optString("active_path_kind"))
        } else {
            null
        }
        return NetReadyResponse(
            streamId = streamId,
            boundPort = boundPort,
            cipherSuite = cipher,
            activePathKind = path,
        )
    }

    fun buildNetError(streamId: Long, code: String, message: String): Frame {
        require(streamId in 0L..MuxFrame.MAX_UINT32) { "Invalid stream_id: $streamId." }
        require(code.isNotBlank()) { "Error code must not be blank." }
        val hdr = JSONObject()
            .put("op", OP_NET_ERROR)
            .put("ok", false)
            .put("stream_id", streamId)
            .put("code", code.trim())
            .put("error", PrivacySanitizer.sanitizeString(message))
        return Frame(hdr)
    }

    fun parseNetError(frame: Frame): NetErrorResponse {
        require(frame.header.optString("op") == OP_NET_ERROR) {
            "Expected $OP_NET_ERROR frame, got '${frame.header.optString("op")}'."
        }
        val streamId = frame.header.optLong("stream_id", -1L)
        require(streamId in 0L..MuxFrame.MAX_UINT32) { "Invalid stream_id in net.error." }
        val code = frame.header.optString("code", "net_error").ifBlank { "net_error" }
        val err = PrivacySanitizer.sanitizeString(frame.header.optString("error", ""))
        return NetErrorResponse(streamId = streamId, code = code, error = err)
    }
}

/**
 * Wire-compatible RMX1 stream multiplexer frame matching `Valgorithms\Rigmesh\Transport\Mux\MuxFrame`
 * and `Valgorithms\Rigmesh\Protocol\Framing\StreamMuxFrame`.
 *
 * Exact 13-byte fixed header + variable payload:
 *   4 bytes: ASCII magic "RMX1"
 *   4 bytes: big-endian uint32 streamId
 *   1 byte:  uint8 flags (SYN=0x01 | DATA=0x02 | WINDOW_UPDATE=0x04 | FIN=0x08 | RST=0x10)
 *   4 bytes: big-endian uint32 lengthOrWindow
 *   N bytes: payload (empty for WINDOW_UPDATE and non-DATA control frames)
 */
data class MuxFrame(
    val streamId: Long,
    val flags: Int,
    val lengthOrWindow: Long,
    val payload: ByteArray = ByteArray(0),
) {
    init {
        require(streamId in 0L..MAX_UINT32) { "Mux stream ID out of uint32 range: $streamId." }
        require(flags > 0 && (flags and KNOWN_FLAGS.inv()) == 0) {
            "Invalid mux frame flags: 0x${flags.toString(16)}."
        }
        require(lengthOrWindow in 0L..MAX_UINT32) { "Mux lengthOrWindow out of uint32 range: $lengthOrWindow." }

        if ((flags and FLAG_WINDOW_UPDATE) != 0) {
            require(flags == FLAG_WINDOW_UPDATE) {
                "WINDOW_UPDATE cannot be combined with other mux flags."
            }
            require(lengthOrWindow > 0L) {
                "WINDOW_UPDATE increment must be positive."
            }
            require(payload.isEmpty()) {
                "WINDOW_UPDATE frame must not carry a payload."
            }
        } else {
            require(payload.size <= MAX_PAYLOAD_BYTES) {
                "Mux payload exceeds max size (${payload.size} > $MAX_PAYLOAD_BYTES)."
            }
            require(payload.size.toLong() == lengthOrWindow) {
                "Mux lengthOrWindow ($lengthOrWindow) does not match payload length (${payload.size})."
            }
            require(payload.isEmpty() || (flags and FLAG_DATA) != 0) {
                "Non-empty mux frame payload requires FLAG_DATA."
            }
        }
    }

    fun hasFlag(flag: Int): Boolean = (flags and flag) != 0

    fun encode(maxPayloadBytes: Int = MAX_PAYLOAD_BYTES): ByteArray {
        assertMaxPayloadBytes(maxPayloadBytes)
        require(payload.size <= maxPayloadBytes) {
            "Mux payload exceeds configured max size (${payload.size} > $maxPayloadBytes)."
        }

        val buf = ByteBuffer.allocate(HEADER_BYTES + payload.size).order(ByteOrder.BIG_ENDIAN)
        buf.put(MAGIC)
        buf.putInt((streamId and 0xFFFF_FFFFL).toInt())
        buf.put((flags and 0xFF).toByte())
        buf.putInt((lengthOrWindow and 0xFFFF_FFFFL).toInt())
        if (payload.isNotEmpty()) {
            buf.put(payload)
        }
        return buf.array()
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is MuxFrame) return false
        return streamId == other.streamId &&
            flags == other.flags &&
            lengthOrWindow == other.lengthOrWindow &&
            payload.contentEquals(other.payload)
    }

    override fun hashCode(): Int {
        var result = streamId.hashCode()
        result = 31 * result + flags
        result = 31 * result + lengthOrWindow.hashCode()
        result = 31 * result + payload.contentHashCode()
        return result
    }

    companion object {
        val MAGIC: ByteArray = "RMX1".toByteArray(StandardCharsets.US_ASCII)
        const val HEADER_BYTES: Int = 13

        const val FLAG_SYN: Int = 0x01
        const val FLAG_DATA: Int = 0x02
        const val FLAG_WINDOW_UPDATE: Int = 0x04
        const val FLAG_FIN: Int = 0x08
        const val FLAG_RST: Int = 0x10

        const val MAX_PAYLOAD_BYTES: Int = 1_048_576
        const val MAX_UINT32: Long = 0xFFFF_FFFFL
        private const val KNOWN_FLAGS: Int =
            FLAG_SYN or FLAG_DATA or FLAG_WINDOW_UPDATE or FLAG_FIN or FLAG_RST

        fun syn(streamId: Long): MuxFrame = MuxFrame(streamId, FLAG_SYN, 0L)

        fun data(streamId: Long, payload: ByteArray, fin: Boolean = false): MuxFrame {
            val f = FLAG_DATA or if (fin) FLAG_FIN else 0
            return MuxFrame(streamId, f, payload.size.toLong(), payload)
        }

        fun windowUpdate(streamId: Long, increment: Long): MuxFrame =
            MuxFrame(streamId, FLAG_WINDOW_UPDATE, increment)

        fun fin(streamId: Long): MuxFrame = MuxFrame(streamId, FLAG_FIN, 0L)

        fun rst(streamId: Long): MuxFrame = MuxFrame(streamId, FLAG_RST, 0L)

        /**
         * Extract all complete RMX1 frames from [buffer], retaining any trailing partial frame bytes.
         */
        fun drain(
            buffer: ByteArrayOutputStream,
            maxPayloadBytes: Int = MAX_PAYLOAD_BYTES,
        ): List<MuxFrame> {
            assertMaxPayloadBytes(maxPayloadBytes)
            val data = buffer.toByteArray()
            val frames = mutableListOf<MuxFrame>()
            var offset = 0

            while (data.size - offset >= HEADER_BYTES) {
                for (i in 0 until 4) {
                    if (data[offset + i] != MAGIC[i]) {
                        throw IllegalArgumentException("Invalid RMX1 frame magic.")
                    }
                }
                val hdr = ByteBuffer.wrap(data, offset + 4, 9).order(ByteOrder.BIG_ENDIAN)
                val streamId = hdr.int.toLong() and 0xFFFF_FFFFL
                val flags = hdr.get().toInt() and 0xFF
                val lengthOrWindow = hdr.int.toLong() and 0xFFFF_FFFFL

                if (flags <= 0 || (flags and KNOWN_FLAGS.inv()) != 0) {
                    throw IllegalArgumentException("Invalid RMX1 frame flags: 0x${flags.toString(16)}.")
                }

                if ((flags and FLAG_WINDOW_UPDATE) != 0) {
                    if (flags != FLAG_WINDOW_UPDATE) {
                        throw IllegalArgumentException("RMX1 WINDOW_UPDATE cannot be combined with other flags.")
                    }
                    if (lengthOrWindow <= 0L) {
                        throw IllegalArgumentException("RMX1 WINDOW_UPDATE increment must be positive.")
                    }
                    frames.add(MuxFrame(streamId, flags, lengthOrWindow))
                    offset += HEADER_BYTES
                    continue
                }

                if (lengthOrWindow > maxPayloadBytes.toLong()) {
                    throw IllegalArgumentException("RMX1 payload length out of bounds: $lengthOrWindow.")
                }
                if (lengthOrWindow > 0L && (flags and FLAG_DATA) == 0) {
                    throw IllegalArgumentException("RMX1 non-empty payload requires FLAG_DATA.")
                }

                val frameSize = HEADER_BYTES.toLong() + lengthOrWindow
                if ((data.size - offset).toLong() < frameSize) {
                    break
                }

                val payloadLen = lengthOrWindow.toInt()
                val payload = if (payloadLen > 0) {
                    data.copyOfRange(offset + HEADER_BYTES, offset + HEADER_BYTES + payloadLen)
                } else {
                    ByteArray(0)
                }
                frames.add(MuxFrame(streamId, flags, lengthOrWindow, payload))
                offset += frameSize.toInt()
            }

            if (offset > 0) {
                buffer.reset()
                if (offset < data.size) {
                    buffer.write(data, offset, data.size - offset)
                }
            }
            return frames
        }

        fun decodeSingle(bytes: ByteArray, maxPayloadBytes: Int = MAX_PAYLOAD_BYTES): MuxFrame {
            val buf = ByteArrayOutputStream()
            buf.write(bytes)
            val frames = drain(buf, maxPayloadBytes)
            if (frames.size != 1 || buf.size() != 0) {
                throw IllegalArgumentException("Expected exactly one complete RMX1 frame.")
            }
            return frames[0]
        }

        private fun assertMaxPayloadBytes(maxPayloadBytes: Int) {
            require(maxPayloadBytes in 0..MAX_PAYLOAD_BYTES) {
                "Invalid maxPayloadBytes: $maxPayloadBytes."
            }
        }
    }
}
