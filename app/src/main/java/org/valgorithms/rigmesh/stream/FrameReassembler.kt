package org.valgorithms.rigmesh.stream

import java.io.ByteArrayOutputStream

/**
 * Bounded out-of-order MTU fragment reassembler with dropped-frame and IDR recovery signaling.
 * Port of PHP Valgorithms\Rigmesh\Stream\Packet\FrameReassembler.
 */
class FrameReassembler(private val maxBufferedFrames: Int = 8) {
    private class BufferEntry(
        val track: MediaTrack,
        val frameId: Long,
        val ptsUs: Long,
        val isKeyframe: Boolean,
        val fragCount: Int,
        val frags: MutableMap<Int, ByteArray> = HashMap(),
    )

    private val buffers = LinkedHashMap<String, BufferEntry>()
    private var droppedVideoFramesCount: Long = 0L
    private var lastCompletedVideoFrameId: Long = 0L
    private var idrRecoveryNeeded: Boolean = false

    fun ingest(
        packet: ByteArray,
        videoCodec: String = "h265",
        audioCodec: String = "opus",
    ): EncodedMediaFrame? {
        val part = MediaPacketCodec.decode(packet)
        val key = "${part.track.wireValue}:${part.frameId}"

        var entry = buffers[key]
        if (entry == null) {
            if (part.track == MediaTrack.VIDEO && lastCompletedVideoFrameId > 0L && part.frameId < lastCompletedVideoFrameId) {
                return null
            }
            entry = BufferEntry(
                track = part.track,
                frameId = part.frameId,
                ptsUs = part.ptsUs,
                isKeyframe = part.isKeyframe,
                fragCount = part.fragCount,
            )
            buffers[key] = entry
            evictIfNeeded(part.track, part.frameId)
        }

        entry.frags[part.fragIndex] = part.payload
        if (entry.frags.size < entry.fragCount) {
            return null
        }

        buffers.remove(key)
        val out = ByteArrayOutputStream()
        for (i in 0 until entry.fragCount) {
            val chunk = entry.frags[i]
            if (chunk != null) {
                out.write(chunk)
            }
        }

        if (entry.track == MediaTrack.VIDEO) {
            if (lastCompletedVideoFrameId > 0L && entry.frameId > lastCompletedVideoFrameId + 1L) {
                evictOlderVideoBuffers(entry.frameId)
                droppedVideoFramesCount += (entry.frameId - lastCompletedVideoFrameId - 1L)
                idrRecoveryNeeded = true
            }
            if (entry.frameId > lastCompletedVideoFrameId) {
                lastCompletedVideoFrameId = entry.frameId
            }
            if (entry.isKeyframe) {
                idrRecoveryNeeded = false
            }
        }

        return EncodedMediaFrame(
            track = entry.track,
            frameId = entry.frameId,
            ptsUs = entry.ptsUs,
            isKeyframe = entry.isKeyframe,
            codec = if (entry.track == MediaTrack.VIDEO) videoCodec else audioCodec,
            payload = out.toByteArray(),
        )
    }

    fun droppedVideoFrames(): Long = droppedVideoFramesCount

    fun needsIdrRecovery(): Boolean = idrRecoveryNeeded

    fun consumeIdrRecoveryFlag(): Boolean {
        val current = idrRecoveryNeeded
        idrRecoveryNeeded = false
        return current
    }

    private fun evictIfNeeded(newTrack: MediaTrack, newFrameId: Long) {
        while (buffers.size > maxBufferedFrames) {
            val first = buffers.entries.firstOrNull() ?: break
            val old = first.value
            buffers.remove(first.key)
            if (old.track == MediaTrack.VIDEO) {
                droppedVideoFramesCount++
                idrRecoveryNeeded = true
            }
        }
        if (newTrack == MediaTrack.VIDEO) {
            val iter = buffers.entries.iterator()
            while (iter.hasNext()) {
                val entry = iter.next().value
                if (entry.track == MediaTrack.VIDEO && entry.frameId + 2L <= newFrameId) {
                    iter.remove()
                    droppedVideoFramesCount++
                    idrRecoveryNeeded = true
                }
            }
        }
    }

    private fun evictOlderVideoBuffers(currentFrameId: Long) {
        val iter = buffers.entries.iterator()
        while (iter.hasNext()) {
            val entry = iter.next().value
            if (entry.track == MediaTrack.VIDEO && entry.frameId < currentFrameId) {
                iter.remove()
            }
        }
    }
}
