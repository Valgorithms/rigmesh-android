package org.valgorithms.rigmesh.network

import org.json.JSONObject
import org.valgorithms.rigmesh.protocol.Frame
import org.valgorithms.rigmesh.protocol.PrivacySanitizer
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets

data class NetOpenRequest(
    val routeKind: NetworkRouteKind,
    val host: String = "",
    val port: Int = 0,
    val routeId: String? = null,
)

data class NetReadyResponse(
    val routeId: String? = null,
)

data class NetErrorResponse(
    val code: String,
    val error: String,
)

/**
 * Codec for RM01 network-sharing control frames wire-compatible with
 * `Valgorithms\Rigmesh\Network\Protocol\NetControlFrame`:
 *   - Inside RMX1 stream: `net.open`, `net.ready`, `net.error`
 *   - Inside outer AEAD session: `net.mux`, `net.keepalive`, `net.keepalive_ack`, `net.rekey`, `net.rekey_ack`
 */
object NetControlCodec {
    const val OP_NET_OPEN = "net.open"
    const val OP_NET_READY = "net.ready"
    const val OP_NET_ERROR = "net.error"
    const val OP_NET_KEEPALIVE = "net.keepalive"
    const val OP_NET_KEEPALIVE_ACK = "net.keepalive_ack"
    const val OP_NET_REKEY = "net.rekey"
    const val OP_NET_REKEY_ACK = "net.rekey_ack"
    const val OP_NET_MUX = "net.mux"

    fun buildNetOpen(request: NetOpenRequest): Frame {
        val hasRouteId = !request.routeId.isNullOrBlank()
        val allowsZeroPort = hasRouteId || request.routeKind == NetworkRouteKind.VpnExit
        if (allowsZeroPort) {
            require(request.port in 0..65_535) { "Invalid port: ${request.port}." }
        } else {
            require(request.port in 1..65_535) { "Invalid port: ${request.port}." }
        }

        val hdr = JSONObject()
            .put("op", OP_NET_OPEN)
            .put("kind", request.routeKind.wireName)
            .put("host", request.host.trim())
            .put("port", request.port)
        if (hasRouteId) {
            hdr.put("route_id", PrivacySanitizer.sanitizeString(request.routeId!!))
        }
        return Frame(hdr)
    }

    fun parseNetOpen(frame: Frame): NetOpenRequest {
        require(frame.header.optString("op") == OP_NET_OPEN) {
            "Expected $OP_NET_OPEN frame, got '${frame.header.optString("op")}'."
        }
        val routeKind = NetworkRouteKind.fromWireName(frame.header.optString("kind"))
            ?: throw IllegalArgumentException("Invalid kind in net.open.")
        val routeId = if (frame.header.has("route_id") && !frame.header.isNull("route_id")) {
            frame.header.optString("route_id").trim().takeIf { it.isNotEmpty() }
        } else {
            null
        }
        val port = frame.header.optInt("port", -1)
        if (routeId != null || routeKind == NetworkRouteKind.VpnExit) {
            require(port in 0..65_535) { "Invalid port in net.open." }
        } else {
            require(port in 1..65_535) { "Invalid port in net.open." }
        }
        val host = if (frame.header.has("host") && !frame.header.isNull("host")) {
            frame.header.optString("host").trim()
        } else {
            ""
        }
        return NetOpenRequest(
            routeKind = routeKind,
            host = host,
            port = port,
            routeId = routeId,
        )
    }

    fun buildNetReady(response: NetReadyResponse = NetReadyResponse()): Frame {
        val hdr = JSONObject().put("op", OP_NET_READY)
        if (!response.routeId.isNullOrBlank()) {
            hdr.put("route_id", PrivacySanitizer.sanitizeString(response.routeId))
        }
        return Frame(hdr)
    }

    fun parseNetReady(frame: Frame): NetReadyResponse {
        require(frame.header.optString("op") == OP_NET_READY) {
            "Expected $OP_NET_READY frame, got '${frame.header.optString("op")}'."
        }
        val routeId = if (frame.header.has("route_id") && !frame.header.isNull("route_id")) {
            PrivacySanitizer.sanitizeString(frame.header.optString("route_id").trim()).takeIf { it.isNotEmpty() }
        } else {
            null
        }
        return NetReadyResponse(routeId = routeId)
    }

    fun buildNetError(code: String, message: String): Frame {
        require(code.isNotBlank()) { "Error code must not be blank." }
        val hdr = JSONObject()
            .put("op", OP_NET_ERROR)
            .put("code", code.trim())
            .put("error", PrivacySanitizer.sanitizeString(message))
        return Frame(hdr)
    }

    fun parseNetError(frame: Frame): NetErrorResponse {
        require(frame.header.optString("op") == OP_NET_ERROR) {
            "Expected $OP_NET_ERROR frame, got '${frame.header.optString("op")}'."
        }
        val code = frame.header.optString("code", "net_error").ifBlank { "net_error" }
        val err = PrivacySanitizer.sanitizeString(frame.header.optString("error", ""))
        return NetErrorResponse(code = code, error = err)
    }

    fun buildKeepalive(seq: Long): Frame {
        require(seq >= 0L) { "Keepalive sequence must be non-negative." }
        return Frame(JSONObject().put("op", OP_NET_KEEPALIVE).put("seq", seq))
    }

    fun buildKeepaliveAck(seq: Long): Frame {
        require(seq >= 0L) { "Keepalive sequence must be non-negative." }
        return Frame(JSONObject().put("op", OP_NET_KEEPALIVE_ACK).put("seq", seq))
    }

    fun buildRekey(epoch: Int): Frame {
        require(epoch >= 1) { "Rekey epoch must be >= 1." }
        return Frame(JSONObject().put("op", OP_NET_REKEY).put("epoch", epoch))
    }

    fun buildRekeyAck(epoch: Int): Frame {
        require(epoch >= 1) { "Rekey epoch must be >= 1." }
        return Frame(JSONObject().put("op", OP_NET_REKEY_ACK).put("epoch", epoch))
    }

    fun buildMuxData(muxBytes: ByteArray): Frame =
        Frame(JSONObject().put("op", OP_NET_MUX), muxBytes)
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
