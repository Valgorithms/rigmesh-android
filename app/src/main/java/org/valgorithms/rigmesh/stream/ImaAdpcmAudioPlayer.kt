package org.valgorithms.rigmesh.stream

import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioTrack
import android.os.Build

/**
 * Pure Kotlin Intel/DVI IMA-ADPCM 48 kHz stereo decoder matching native stream_host_protocol.h
 * and browser ViewerUi/DesktopUi decoders bit-for-bit.
 * Block format: [int16_le predL][uint8 idxL][uint8 0][int16_le predR][uint8 idxR][uint8 0]
 * followed by packed interleaved nibbles: (nibbleL & 0x0F) | ((nibbleR & 0x0F) << 4).
 */
object ImaAdpcmDecoder {
    private val STEP_TABLE = intArrayOf(
        7, 8, 9, 10, 11, 12, 13, 14, 16, 17,
        19, 21, 23, 25, 28, 31, 34, 37, 41, 45,
        50, 55, 60, 66, 73, 80, 88, 97, 107, 118,
        130, 143, 157, 173, 190, 209, 230, 253, 279, 307,
        337, 371, 408, 449, 494, 544, 598, 658, 724, 796,
        876, 963, 1060, 1166, 1282, 1411, 1552, 1707, 1878, 2066,
        2272, 2499, 2749, 3024, 3327, 3660, 4026, 4428, 4871, 5358,
        5894, 6484, 7132, 7845, 8630, 9493, 10442, 11487, 12635, 13899,
        15289, 16818, 18500, 20350, 22385, 24623, 27086, 29794, 32767,
    )
    private val INDEX_TABLE = intArrayOf(
        -1, -1, -1, -1, 2, 4, 6, 8,
        -1, -1, -1, -1, 2, 4, 6, 8,
    )

    const val HEADER_BYTES = 8
    const val SAMPLE_RATE_HZ = 48_000

    fun decodeStereoBlock(bytes: ByteArray): ShortArray? {
        if (bytes.size < HEADER_BYTES) return null
        var predL = (bytes[0].toInt() and 0xFF) or ((bytes[1].toInt() and 0xFF) shl 8)
        if (predL and 0x8000 != 0) predL -= 0x10000
        var idxL = (bytes[2].toInt() and 0xFF).coerceIn(0, 88)

        var predR = (bytes[4].toInt() and 0xFF) or ((bytes[5].toInt() and 0xFF) shl 8)
        if (predR and 0x8000 != 0) predR -= 0x10000
        var idxR = (bytes[6].toInt() and 0xFF).coerceIn(0, 88)

        val numSamples = bytes.size - HEADER_BYTES
        val out = ShortArray(numSamples * 2)
        for (i in 0 until numSamples) {
            val packed = bytes[HEADER_BYTES + i].toInt() and 0xFF

            val nL = packed and 0x0F
            val sL = STEP_TABLE[idxL]
            var dL = sL shr 3
            if (nL and 4 != 0) dL += sL
            if (nL and 2 != 0) dL += sL shr 1
            if (nL and 1 != 0) dL += sL shr 2
            predL = if (nL and 8 != 0) predL - dL else predL + dL
            if (predL > 32767) predL = 32767 else if (predL < -32768) predL = -32768
            idxL = (idxL + INDEX_TABLE[nL]).coerceIn(0, 88)
            out[i * 2] = predL.toShort()

            val nR = (packed shr 4) and 0x0F
            val sR = STEP_TABLE[idxR]
            var dR = sR shr 3
            if (nR and 4 != 0) dR += sR
            if (nR and 2 != 0) dR += sR shr 1
            if (nR and 1 != 0) dR += sR shr 2
            predR = if (nR and 8 != 0) predR - dR else predR + dR
            if (predR > 32767) predR = 32767 else if (predR < -32768) predR = -32768
            idxR = (idxR + INDEX_TABLE[nR]).coerceIn(0, 88)
            out[i * 2 + 1] = predR.toShort()
        }
        return out
    }
}

/**
 * Low-latency AudioTrack playout wrapper for remote 48 kHz stereo IMA-ADPCM blocks.
 */
class ImaAdpcmAudioPlayer {
    private var track: AudioTrack? = null

    fun playBlock(adpcmBlock: ByteArray) {
        val pcm = ImaAdpcmDecoder.decodeStereoBlock(adpcmBlock) ?: return
        if (pcm.isEmpty()) return
        val active = ensureTrack() ?: return
        try {
            active.write(pcm, 0, pcm.size, AudioTrack.WRITE_NON_BLOCKING)
        } catch (_: Exception) {
        }
    }

    private fun ensureTrack(): AudioTrack? {
        track?.let { return it }
        return try {
            val minBuf = AudioTrack.getMinBufferSize(
                ImaAdpcmDecoder.SAMPLE_RATE_HZ,
                AudioFormat.CHANNEL_OUT_STEREO,
                AudioFormat.ENCODING_PCM_16BIT,
            ).coerceAtLeast(480 * 2 * 2)
            val attrs = AudioAttributes.Builder()
                .setUsage(AudioAttributes.USAGE_GAME)
                .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                .build()
            val fmt = AudioFormat.Builder()
                .setSampleRate(ImaAdpcmDecoder.SAMPLE_RATE_HZ)
                .setChannelMask(AudioFormat.CHANNEL_OUT_STEREO)
                .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                .build()
            val builder = AudioTrack.Builder()
                .setAudioAttributes(attrs)
                .setAudioFormat(fmt)
                .setBufferSizeInBytes(minBuf)
                .setTransferMode(AudioTrack.MODE_STREAM)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                builder.setPerformanceMode(AudioTrack.PERFORMANCE_MODE_LOW_LATENCY)
            }
            builder.build().also {
                it.play()
                track = it
            }
        } catch (_: Exception) {
            null
        }
    }

    fun release() {
        val t = track ?: return
        track = null
        try {
            t.stop()
        } catch (_: Exception) {
        }
        try {
            t.release()
        } catch (_: Exception) {
        }
    }
}
