package org.valgorithms.rigmesh.protocol

import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets

data class Frame(
    val header: JSONObject,
    val payload: ByteArray = ByteArray(0),
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is Frame) return false
        return header.toString() == other.header.toString() && payload.contentEquals(other.payload)
    }

    override fun hashCode(): Int {
        return 31 * header.toString().hashCode() + payload.contentHashCode()
    }
}

/**
 * Wire-compatible RM01 codec matching Valgorithms/rigmesh-protocol:
 *   4 bytes: ASCII "RM01"
 *   4 bytes: big-endian uint32 header JSON byte length
 *   4 bytes: big-endian uint32 raw payload byte length
 *   N bytes: UTF-8 JSON header
 *   M bytes: raw binary payload
 */
class FrameCodec(
    private val maxHeaderBytes: Int = DEFAULT_MAX_HEADER_BYTES,
    private val maxPayloadBytes: Int = DEFAULT_MAX_PAYLOAD_BYTES,
) {
    init {
        require(maxHeaderBytes > 0 && maxPayloadBytes >= 0) { "Invalid frame size limits." }
    }

    fun encode(frame: Frame): ByteArray {
        val headerBytes = frame.header.toString().toByteArray(StandardCharsets.UTF_8)
        val payloadBytes = frame.payload
        require(headerBytes.size <= maxHeaderBytes) {
            "Header exceeds max size (${headerBytes.size} > $maxHeaderBytes)."
        }
        require(payloadBytes.size <= maxPayloadBytes) {
            "Payload exceeds max size (${payloadBytes.size} > $maxPayloadBytes)."
        }

        val out = ByteBuffer.allocate(PREFIX_BYTES + headerBytes.size + payloadBytes.size)
            .order(ByteOrder.BIG_ENDIAN)
        out.put(MAGIC)
        out.putInt(headerBytes.size)
        out.putInt(payloadBytes.size)
        out.put(headerBytes)
        out.put(payloadBytes)
        return out.array()
    }

    fun drain(buffer: ByteArrayOutputStream): List<Frame> {
        val data = buffer.toByteArray()
        val frames = mutableListOf<Frame>()
        var offset = 0

        while (data.size - offset >= PREFIX_BYTES) {
            for (i in 0 until 4) {
                if (data[offset + i] != MAGIC[i]) {
                    throw IllegalArgumentException("Invalid frame magic.")
                }
            }
            val lengths = ByteBuffer.wrap(data, offset + 4, 8).order(ByteOrder.BIG_ENDIAN)
            val headerLen = lengths.int
            val payloadLen = lengths.int

            if (headerLen <= 0 || headerLen > maxHeaderBytes) {
                throw IllegalArgumentException("Frame header length out of bounds: $headerLen.")
            }
            if (payloadLen < 0 || payloadLen > maxPayloadBytes) {
                throw IllegalArgumentException("Frame payload length out of bounds: $payloadLen.")
            }

            val totalSize = PREFIX_BYTES.toLong() + headerLen.toLong() + payloadLen.toLong()
            if ((data.size - offset).toLong() < totalSize) {
                break
            }

            val headerStr = String(data, offset + PREFIX_BYTES, headerLen, StandardCharsets.UTF_8)
            val headerObj = JSONObject(headerStr)
            val payloadStart = offset + PREFIX_BYTES + headerLen
            val payload = data.copyOfRange(payloadStart, payloadStart + payloadLen)
            frames.add(Frame(headerObj, payload))
            offset += totalSize.toInt()
        }

        if (offset > 0) {
            buffer.reset()
            if (offset < data.size) {
                buffer.write(data, offset, data.size - offset)
            }
        }
        return frames
    }

    fun decodeSingle(bytes: ByteArray): Frame {
        val buf = ByteArrayOutputStream()
        buf.write(bytes)
        val frames = drain(buf)
        if (frames.size != 1 || buf.size() != 0) {
            throw IllegalArgumentException("Expected exactly one complete RM01 frame.")
        }
        return frames[0]
    }

    companion object {
        val MAGIC: ByteArray = "RM01".toByteArray(StandardCharsets.US_ASCII)
        const val PREFIX_BYTES = 12
        const val DEFAULT_MAX_HEADER_BYTES = 262_144
        const val DEFAULT_MAX_PAYLOAD_BYTES = 16_777_216
    }
}
