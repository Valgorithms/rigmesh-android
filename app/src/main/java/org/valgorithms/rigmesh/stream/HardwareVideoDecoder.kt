package org.valgorithms.rigmesh.stream

import android.media.MediaCodec
import android.media.MediaFormat
import android.os.Build
import android.view.Surface
import java.nio.ByteBuffer

/**
 * Pure JVM Annex-B H.264 NAL parser (unit-testable without Android runtime).
 */
object AnnexBParser {
    private val START_CODE_4 = byteArrayOf(0, 0, 0, 1)

    fun splitNalUnits(data: ByteArray): List<ByteArray> {
        val starts = mutableListOf<Pair<Int, Int>>()
        var i = 0
        while (i <= data.size - 3) {
            if (i <= data.size - 4 &&
                data[i] == 0.toByte() &&
                data[i + 1] == 0.toByte() &&
                data[i + 2] == 0.toByte() &&
                data[i + 3] == 1.toByte()
            ) {
                starts.add(i to 4)
                i += 4
            } else if (data[i] == 0.toByte() &&
                data[i + 1] == 0.toByte() &&
                data[i + 2] == 1.toByte()
            ) {
                starts.add(i to 3)
                i += 3
            } else {
                i += 1
            }
        }
        if (starts.isEmpty()) {
            return emptyList()
        }
        val out = mutableListOf<ByteArray>()
        for (idx in starts.indices) {
            val (pos, codeLen) = starts[idx]
            val nalStart = pos + codeLen
            val nalEnd = if (idx + 1 < starts.size) starts[idx + 1].first else data.size
            if (nalEnd > nalStart) {
                out.add(data.copyOfRange(nalStart, nalEnd))
            }
        }
        return out
    }

    fun h264NalType(nal: ByteArray): Int = if (nal.isEmpty()) -1 else (nal[0].toInt() and 0x1F)

    fun withStartCode(nal: ByteArray): ByteArray = START_CODE_4 + nal

    fun extractH264SpsPps(data: ByteArray): Pair<ByteArray, ByteArray>? {
        var sps: ByteArray? = null
        var pps: ByteArray? = null
        for (nal in splitNalUnits(data)) {
            when (h264NalType(nal)) {
                7 -> sps = withStartCode(nal)
                8 -> pps = withStartCode(nal)
            }
        }
        return if (sps != null && pps != null) sps to pps else null
    }

    fun containsH264Keyframe(data: ByteArray): Boolean = scanH264Header(data).hasKeyframe

    data class H264HeaderScan(val hasKeyframe: Boolean, val sps: ByteArray?, val pps: ByteArray?)

    /**
     * Single-pass Annex-B scan that avoids allocating NAL copies for P/B slices.
     */
    fun scanH264Header(data: ByteArray): H264HeaderScan {
        var hasKey = false
        var sps: ByteArray? = null
        var pps: ByteArray? = null
        val size = data.size
        var i = 0
        var prevNalStart = -1
        var prevNalType = -1

        fun finalizeNal(nalEnd: Int) {
            if (prevNalStart < 0 || nalEnd <= prevNalStart) return
            if (prevNalType == 7 || prevNalType == 8) {
                val len = nalEnd - prevNalStart
                val out = ByteArray(4 + len)
                out[0] = 0; out[1] = 0; out[2] = 0; out[3] = 1
                System.arraycopy(data, prevNalStart, out, 4, len)
                if (prevNalType == 7) sps = out else pps = out
            }
        }

        while (i <= size - 3) {
            val codeLen = if (i <= size - 4 &&
                data[i] == 0.toByte() &&
                data[i + 1] == 0.toByte() &&
                data[i + 2] == 0.toByte() &&
                data[i + 3] == 1.toByte()
            ) {
                4
            } else if (data[i] == 0.toByte() && data[i + 1] == 0.toByte() && data[i + 2] == 1.toByte()) {
                3
            } else {
                0
            }
            if (codeLen > 0) {
                finalizeNal(i)
                val nalPos = i + codeLen
                if (nalPos < size) {
                    val nalType = data[nalPos].toInt() and 0x1F
                    if (nalType == 5) hasKey = true
                    prevNalStart = nalPos
                    prevNalType = nalType
                } else {
                    prevNalStart = -1
                    prevNalType = -1
                }
                i += codeLen
            } else {
                i += 1
            }
        }
        finalizeNal(size)
        return H264HeaderScan(hasKey, sps, pps)
    }
}

/**
 * Hardware-accelerated low-latency H.264 Annex-B decoder rendering directly to a SurfaceView Surface.
 */
class HardwareVideoDecoder(
    private val surface: Surface,
    private val codecMime: String = MediaFormat.MIMETYPE_VIDEO_AVC,
    private val initialWidth: Int = 1280,
    private val initialHeight: Int = 720,
    private val onFormatChanged: ((Int, Int) -> Unit)? = null,
) {
    private var codec: MediaCodec? = null
    private var cachedSps: ByteArray? = null
    private var cachedPps: ByteArray? = null
    private var awaitingKeyframe: Boolean = true
    private var released: Boolean = false
    private val bufferInfo = MediaCodec.BufferInfo()

    @Synchronized
    fun decodeFrame(frame: EncodedMediaFrame): Boolean {
        if (released || frame.track != MediaTrack.VIDEO || frame.payload.isEmpty()) {
            return false
        }

        val isKeyframe: Boolean
        if (codec == null || awaitingKeyframe || frame.isKeyframe) {
            val scan = AnnexBParser.scanH264Header(frame.payload)
            if (scan.sps != null && scan.pps != null) {
                cachedSps = scan.sps
                cachedPps = scan.pps
            }
            isKeyframe = frame.isKeyframe || scan.hasKeyframe
        } else {
            isKeyframe = false
        }

        if (codec == null) {
            if (!isKeyframe || cachedSps == null || cachedPps == null) {
                return false
            }
            if (!initCodec(cachedSps!!, cachedPps!!)) {
                return false
            }
            awaitingKeyframe = false
        } else if (awaitingKeyframe) {
            if (!isKeyframe) {
                return false
            }
            awaitingKeyframe = false
        }

        val activeCodec = codec ?: return false
        return try {
            val inIdx = activeCodec.dequeueInputBuffer(10_000L)
            if (inIdx >= 0) {
                val inputBuf = activeCodec.getInputBuffer(inIdx)
                if (inputBuf != null) {
                    inputBuf.clear()
                    if (frame.payload.size <= inputBuf.capacity()) {
                        inputBuf.put(frame.payload)
                        val flags = if (isKeyframe) MediaCodec.BUFFER_FLAG_KEY_FRAME else 0
                        activeCodec.queueInputBuffer(inIdx, 0, frame.payload.size, frame.ptsUs, flags)
                    } else {
                        activeCodec.queueInputBuffer(inIdx, 0, 0, frame.ptsUs, 0)
                        awaitingKeyframe = true
                        return false
                    }
                }
            } else {
                return false
            }

            while (true) {
                val outIdx = activeCodec.dequeueOutputBuffer(bufferInfo, 0L)
                when {
                    outIdx >= 0 -> activeCodec.releaseOutputBuffer(outIdx, true)
                    outIdx == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED -> {
                        val fmt = activeCodec.outputFormat
                        val w = if (fmt.containsKey(MediaFormat.KEY_WIDTH)) fmt.getInteger(MediaFormat.KEY_WIDTH) else initialWidth
                        val h = if (fmt.containsKey(MediaFormat.KEY_HEIGHT)) fmt.getInteger(MediaFormat.KEY_HEIGHT) else initialHeight
                        onFormatChanged?.invoke(w, h)
                    }
                    else -> break
                }
            }
            true
        } catch (_: Exception) {
            awaitingKeyframe = true
            false
        }
    }

    @Synchronized
    fun primeWithKeyframe(frame: EncodedMediaFrame): Boolean {
        if (released || codec != null || frame.track != MediaTrack.VIDEO || frame.payload.isEmpty()) {
            return false
        }

        val scan = AnnexBParser.scanH264Header(frame.payload)
        if (scan.sps != null && scan.pps != null) {
            cachedSps = scan.sps
            cachedPps = scan.pps
        }
        val isKeyframe = frame.isKeyframe || scan.hasKeyframe
        if (!isKeyframe || cachedSps == null || cachedPps == null) {
            return false
        }
        if (!initCodec(cachedSps!!, cachedPps!!)) {
            return false
        }
        val activeCodec = codec ?: return false
        awaitingKeyframe = true
        return try {
            val inIdx = activeCodec.dequeueInputBuffer(20_000L)
            if (inIdx < 0) {
                return false
            }
            val inputBuf = activeCodec.getInputBuffer(inIdx) ?: return false
            inputBuf.clear()
            if (frame.payload.size > inputBuf.capacity()) {
                activeCodec.queueInputBuffer(inIdx, 0, 0, frame.ptsUs, 0)
                return false
            }
            inputBuf.put(frame.payload)
            activeCodec.queueInputBuffer(inIdx, 0, frame.payload.size, frame.ptsUs, MediaCodec.BUFFER_FLAG_KEY_FRAME)

            val deadlineNs = System.nanoTime() + 80_000_000L
            while (System.nanoTime() < deadlineNs && !released) {
                val outIdx = activeCodec.dequeueOutputBuffer(bufferInfo, 10_000L)
                when {
                    outIdx >= 0 -> {
                        activeCodec.releaseOutputBuffer(outIdx, true)
                        return true
                    }
                    outIdx == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED -> {
                        val fmt = activeCodec.outputFormat
                        val w = if (fmt.containsKey(MediaFormat.KEY_WIDTH)) fmt.getInteger(MediaFormat.KEY_WIDTH) else initialWidth
                        val h = if (fmt.containsKey(MediaFormat.KEY_HEIGHT)) fmt.getInteger(MediaFormat.KEY_HEIGHT) else initialHeight
                        onFormatChanged?.invoke(w, h)
                    }
                    outIdx == MediaCodec.INFO_TRY_AGAIN_LATER -> {
                        // Wait until deadline for the primed keyframe output.
                    }
                    else -> break
                }
            }
            false
        } catch (_: Exception) {
            false
        }
    }

    @Synchronized
    fun requestKeyframeWait() {
        awaitingKeyframe = true
    }

    @Synchronized
    fun release() {
        released = true
        val active = codec
        codec = null
        if (active != null) {
            try {
                active.stop()
            } catch (_: Exception) {
            }
            try {
                active.release()
            } catch (_: Exception) {
            }
        }
    }

    private fun initCodec(sps: ByteArray, pps: ByteArray): Boolean {
        return try {
            val format = MediaFormat.createVideoFormat(codecMime, initialWidth, initialHeight).apply {
                setByteBuffer("csd-0", ByteBuffer.wrap(sps))
                setByteBuffer("csd-1", ByteBuffer.wrap(pps))
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    setInteger(MediaFormat.KEY_LOW_LATENCY, 1)
                }
            }
            val created = MediaCodec.createDecoderByType(codecMime)
            created.configure(format, surface, null, 0)
            created.start()
            codec = created
            true
        } catch (_: Exception) {
            false
        }
    }
}
