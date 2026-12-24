package org.valgorithms.rigmesh.stream

import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.math.ceil

enum class MediaTrack(val wireValue: String, val byteCode: Int) {
    VIDEO("video", 1),
    AUDIO("audio", 2);

    companion object {
        fun fromByte(code: Int): MediaTrack = when (code) {
            1 -> VIDEO
            2 -> AUDIO
            else -> throw IllegalArgumentException("Invalid RMMS track byte: $code")
        }

        fun fromWire(value: String): MediaTrack = when (value.lowercase()) {
            "audio" -> AUDIO
            else -> VIDEO
        }
    }
}

data class EncodedMediaFrame(
    val track: MediaTrack,
    val frameId: Long,
    val ptsUs: Long,
    val isKeyframe: Boolean,
    val codec: String,
    val payload: ByteArray,
    val width: Int = 0,
    val height: Int = 0,
)

data class MediaFragment(
    val track: MediaTrack,
    val isKeyframe: Boolean,
    val endOfFrame: Boolean,
    val frameId: Long,
    val fragIndex: Int,
    val fragCount: Int,
    val ptsUs: Long,
    val payload: ByteArray,
)

/**
 * 30-byte binary MTU-safe packet framing for video and Opus audio over UDP (RMMS v1).
 * Byte-for-byte compatible with PHP Valgorithms\Rigmesh\Stream\Packet\MediaPacketCodec.
 */
object MediaPacketCodec {
    const val MAGIC = "RMMS"
    const val VERSION = 1
    const val HEADER_BYTES = 30
    const val DEFAULT_MAX_FRAGMENT_PAYLOAD = 1170

    private const val FLAG_KEYFRAME = 0x01
    private const val FLAG_END_OF_FRAME = 0x02
    const val FLAG_AEAD_AUTHENTICATED = 0x04

    private val CRC16_TABLE = IntArray(256) { i ->
        var crc = i shl 8
        for (b in 0 until 8) {
            crc = if ((crc and 0x8000) != 0) {
                ((crc shl 1) xor 0x1021) and 0xFFFF
            } else {
                (crc shl 1) and 0xFFFF
            }
        }
        crc and 0xFFFF
    }

    fun fragment(
        frame: EncodedMediaFrame,
        maxFragmentPayloadBytes: Int = DEFAULT_MAX_FRAGMENT_PAYLOAD,
        skipCrc: Boolean = false,
    ): List<ByteArray> {
        require(maxFragmentPayloadBytes >= 16) { "Fragment payload size must be at least 16 bytes." }
        val totalLen = frame.payload.size
        val fragCount = if (totalLen == 0) 1 else ceil(totalLen.toDouble() / maxFragmentPayloadBytes).toInt()
        require(fragCount <= 65535) { "Frame requires more than 65535 fragments." }

        var baseFlags = 0
        if (frame.isKeyframe) baseFlags = baseFlags or FLAG_KEYFRAME
        if (skipCrc) baseFlags = baseFlags or FLAG_AEAD_AUTHENTICATED
        val frameIdInt = (frame.frameId and 0xFFFFFFFFL).toInt()
        val trackByte = frame.track.byteCode.toByte()

        val out = ArrayList<ByteArray>(fragCount)
        for (i in 0 until fragCount) {
            val start = i * maxFragmentPayloadBytes
            val end = minOf(totalLen, start + maxFragmentPayloadBytes)
            val chunkLen = end - start
            val flags = if (i == fragCount - 1) baseFlags or FLAG_END_OF_FRAME else baseFlags
            val crc = if (skipCrc || chunkLen == 0) {
                if (skipCrc) 0 else 0xFFFF
            } else {
                crc16Ccitt(frame.payload, start, chunkLen)
            }

            val pkt = ByteArray(HEADER_BYTES + chunkLen)
            val buf = ByteBuffer.wrap(pkt).order(ByteOrder.BIG_ENDIAN)
            buf.put('R'.code.toByte())
            buf.put('M'.code.toByte())
            buf.put('M'.code.toByte())
            buf.put('S'.code.toByte())
            buf.put(VERSION.toByte())
            buf.put(trackByte)
            buf.put(flags.toByte())
            buf.put(0.toByte())
            buf.putInt(frameIdInt)
            buf.putShort((i and 0xFFFF).toShort())
            buf.putShort((fragCount and 0xFFFF).toShort())
            buf.putLong(frame.ptsUs)
            buf.putInt(chunkLen)
            buf.putShort((crc and 0xFFFF).toShort())
            if (chunkLen > 0) {
                System.arraycopy(frame.payload, start, pkt, HEADER_BYTES, chunkLen)
            }
            out.add(pkt)
        }
        return out
    }

    fun decode(packet: ByteArray): MediaFragment {
        require(packet.size >= HEADER_BYTES) { "RMMS packet shorter than 30-byte header." }
        require(
            packet[0] == 'R'.code.toByte() &&
                packet[1] == 'M'.code.toByte() &&
                packet[2] == 'M'.code.toByte() &&
                packet[3] == 'S'.code.toByte(),
        ) { "Invalid RMMS packet magic." }

        val buf = ByteBuffer.wrap(packet).order(ByteOrder.BIG_ENDIAN)
        buf.position(4)
        val ver = buf.get().toInt() and 0xFF
        val trackByte = buf.get().toInt() and 0xFF
        val flags = buf.get().toInt() and 0xFF
        buf.get() // reserved
        val frameId = buf.int.toLong() and 0xFFFFFFFFL
        val fragIdx = buf.short.toInt() and 0xFFFF
        val fragCnt = buf.short.toInt() and 0xFFFF
        val ptsUs = buf.long
        val payloadLen = buf.int.toLong() and 0xFFFFFFFFL
        val expectedCrc = buf.short.toInt() and 0xFFFF

        require(ver == VERSION) { "Unsupported RMMS version: $ver" }
        val track = MediaTrack.fromByte(trackByte)
        require(fragCnt >= 1 && fragIdx < fragCnt) { "Invalid RMMS fragment bounds." }

        val actualLen = (packet.size - HEADER_BYTES).toLong()
        require(actualLen == payloadLen) { "RMMS payload length mismatch." }

        val skipCrc = (flags and FLAG_AEAD_AUTHENTICATED) != 0
        if (!skipCrc) {
            val computedCrc = crc16Ccitt(packet, HEADER_BYTES, packet.size - HEADER_BYTES)
            require(computedCrc == expectedCrc) { "RMMS CRC-16 integrity check failed." }
        }
        val payload = packet.copyOfRange(HEADER_BYTES, packet.size)

        return MediaFragment(
            track = track,
            isKeyframe = (flags and FLAG_KEYFRAME) != 0,
            endOfFrame = (flags and FLAG_END_OF_FRAME) != 0,
            frameId = frameId,
            fragIndex = fragIdx,
            fragCount = fragCnt,
            ptsUs = ptsUs,
            payload = payload,
        )
    }

    fun crc16Ccitt(data: ByteArray, offset: Int = 0, length: Int = data.size - offset): Int {
        var crc = 0xFFFF
        val end = offset + length
        for (i in offset until end) {
            val idx = ((crc ushr 8) xor (data[i].toInt() and 0xFF)) and 0xFF
            crc = ((crc shl 8) xor CRC16_TABLE[idx]) and 0xFFFF
        }
        return crc and 0xFFFF
    }
}
