package org.valgorithms.rigmesh.stream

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
        val frags: Array<ByteArray?> = arrayOfNulls(fragCount),
        var receivedCount: Int = 0,
        var totalBytes: Int = 0,
    )

    private val buffers = LinkedHashMap<Long, BufferEntry>()
    private var droppedVideoFramesCount: Long = 0L
    private var lastCompletedVideoFrameId: Long = 0L
    private var idrRecoveryNeeded: Boolean = false

    fun ingest(
        packet: ByteArray,
        videoCodec: String = "h265",
        audioCodec: String = "opus",
    ): EncodedMediaFrame? {
        val part = MediaPacketCodec.decode(packet)
        val key = (part.frameId shl 2) or part.track.byteCode.toLong()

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

        if (part.fragIndex < entry.frags.size) {
            val prev = entry.frags[part.fragIndex]
            entry.frags[part.fragIndex] = part.payload
            if (prev == null) {
                entry.receivedCount++
                entry.totalBytes += part.payload.size
            } else {
                entry.totalBytes += (part.payload.size - prev.size)
            }
        }
        if (entry.receivedCount < entry.fragCount) {
            return null
        }

        buffers.remove(key)
        val assembled = if (entry.fragCount == 1) {
            entry.frags[0] ?: ByteArray(0)
        } else {
            val out = ByteArray(entry.totalBytes)
            var offset = 0
            for (i in 0 until entry.fragCount) {
                val chunk = entry.frags[i]
                if (chunk != null) {
                    System.arraycopy(chunk, 0, out, offset, chunk.size)
                    offset += chunk.size
                }
            }
            out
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
            payload = assembled,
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
