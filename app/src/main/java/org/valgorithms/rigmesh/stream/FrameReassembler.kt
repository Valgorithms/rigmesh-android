package org.valgorithms.rigmesh.stream

/**
 * Bounded out-of-order MTU fragment reassembler with dropped-frame and IDR recovery signaling.
 * Port of PHP Valgorithms\Rigmesh\Stream\Packet\FrameReassembler.
 */
class FrameReassembler(
    private val maxBufferedFrames: Int = DEFAULT_MAX_BUFFERED_FRAMES,
    private val evictionWindowFrames: Int = LAN_EVICTION_WINDOW_FRAMES,
) {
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
    private val evictedVideoFrameIds = LinkedHashSet<Long>()
    private val maxTrackedEvictions: Int = maxOf(DEFAULT_MAX_TRACKED_EVICTIONS, maxBufferedFrames * 4)
    private var evictedFloorFrameId: Long = -1L
    private var completedVideoFramesCount: Long = 0L
    private var droppedVideoFramesCount: Long = 0L
    private var lastCompletedVideoFrameId: Long = -1L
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
            if (part.track == MediaTrack.VIDEO &&
                ((lastCompletedVideoFrameId >= 0L && part.frameId < lastCompletedVideoFrameId) ||
                    part.frameId <= evictedFloorFrameId ||
                    part.frameId in evictedVideoFrameIds)
            ) {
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
            if (part.track == MediaTrack.VIDEO && part.frameId <= evictedFloorFrameId) {
                return null
            }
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
            completedVideoFramesCount++
            val previousLast = lastCompletedVideoFrameId
            if (previousLast >= 0L && entry.frameId > previousLast + 1L) {
                evictOlderVideoBuffers(entry.frameId, previousLast)
                val gapStart = maxOf(previousLast, evictedFloorFrameId)
                val uncountedRange = (entry.frameId - gapStart - 1L).coerceAtLeast(0L)
                val alreadyCounted = countAndPruneEvicted(afterFrameId = gapStart, upToFrameId = entry.frameId)
                droppedVideoFramesCount += (uncountedRange - alreadyCounted).coerceAtLeast(0L)
                idrRecoveryNeeded = true
            } else if (entry.frameId > previousLast) {
                countAndPruneEvicted(afterFrameId = entry.frameId, upToFrameId = entry.frameId)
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

    fun completedVideoFrames(): Long = completedVideoFramesCount

    fun droppedVideoFrames(): Long = droppedVideoFramesCount

    fun needsIdrRecovery(): Boolean = idrRecoveryNeeded

    fun consumeIdrRecoveryFlag(): Boolean {
        val current = idrRecoveryNeeded
        idrRecoveryNeeded = false
        return current
    }

    internal fun trackedEvictionCount(): Int = evictedVideoFrameIds.size

    private fun evictIfNeeded(newTrack: MediaTrack, newFrameId: Long) {
        var evictedAny = false
        while (buffers.size > maxBufferedFrames) {
            val first = buffers.entries.firstOrNull() ?: break
            val old = first.value
            buffers.remove(first.key)
            if (old.track == MediaTrack.VIDEO) {
                recordEvictedVideoFrame(old.frameId, deferCompact = true)
                evictedAny = true
            }
        }
        if (newTrack == MediaTrack.VIDEO) {
            val window = evictionWindowFrames.coerceAtLeast(1).toLong()
            val iter = buffers.entries.iterator()
            while (iter.hasNext()) {
                val entry = iter.next().value
                if (entry.track == MediaTrack.VIDEO && entry.frameId + window <= newFrameId) {
                    iter.remove()
                    recordEvictedVideoFrame(entry.frameId, deferCompact = true)
                    evictedAny = true
                }
            }
        }
        if (evictedAny) {
            compactEvictedFrames()
        }
    }

    private fun evictOlderVideoBuffers(currentFrameId: Long, previousLastCompletedFrameId: Long) {
        var evictedAny = false
        val iter = buffers.entries.iterator()
        while (iter.hasNext()) {
            val entry = iter.next().value
            if (entry.track == MediaTrack.VIDEO && entry.frameId < currentFrameId) {
                iter.remove()
                if (entry.frameId <= previousLastCompletedFrameId) {
                    recordEvictedVideoFrame(entry.frameId, deferCompact = true)
                    evictedAny = true
                }
            }
        }
        if (evictedAny) {
            compactEvictedFrames()
        }
    }

    private fun recordEvictedVideoFrame(frameId: Long, deferCompact: Boolean = false) {
        if (frameId <= evictedFloorFrameId) {
            return
        }
        if (evictedVideoFrameIds.add(frameId)) {
            droppedVideoFramesCount++
            idrRecoveryNeeded = true
            if (!deferCompact) {
                compactEvictedFrames()
            }
        }
    }

    private fun compactEvictedFrames() {
        val oldFloor = evictedFloorFrameId
        var base = maxOf(evictedFloorFrameId, lastCompletedVideoFrameId)
        while (base >= 0L && evictedVideoFrameIds.remove(base + 1L)) {
            evictedFloorFrameId = base + 1L
            base = evictedFloorFrameId
        }
        while (evictedVideoFrameIds.size > maxTrackedEvictions) {
            val minId = evictedVideoFrameIds.minOrNull() ?: break
            evictedVideoFrameIds.remove(minId)
            base = maxOf(evictedFloorFrameId, lastCompletedVideoFrameId)
            if (minId > base) {
                if (base >= 0L) {
                    droppedVideoFramesCount += (minId - base - 1L)
                }
                evictedFloorFrameId = minId
            }
            var next = maxOf(evictedFloorFrameId, lastCompletedVideoFrameId)
            while (next >= 0L && evictedVideoFrameIds.remove(next + 1L)) {
                evictedFloorFrameId = next + 1L
                next = evictedFloorFrameId
            }
        }
        if (evictedFloorFrameId > oldFloor) {
            val iter = buffers.entries.iterator()
            while (iter.hasNext()) {
                val entry = iter.next().value
                if (entry.track == MediaTrack.VIDEO && entry.frameId <= evictedFloorFrameId) {
                    iter.remove()
                }
            }
        }
    }

    private fun countAndPruneEvicted(afterFrameId: Long, upToFrameId: Long): Long {
        var count = 0L
        val iter = evictedVideoFrameIds.iterator()
        while (iter.hasNext()) {
            val id = iter.next()
            if (id <= upToFrameId) {
                if (id > afterFrameId && id < upToFrameId) {
                    count++
                }
                iter.remove()
            }
        }
        return count
    }

    companion object {
        const val DEFAULT_MAX_BUFFERED_FRAMES = 8
        const val DEFAULT_MAX_TRACKED_EVICTIONS = 64
        const val LAN_EVICTION_WINDOW_FRAMES = 2
        const val WAN_MAX_BUFFERED_FRAMES = 16
        const val WAN_EVICTION_WINDOW_FRAMES = 6

        fun forNetworkMode(isLan: Boolean): FrameReassembler = if (isLan) {
            FrameReassembler(
                maxBufferedFrames = DEFAULT_MAX_BUFFERED_FRAMES,
                evictionWindowFrames = LAN_EVICTION_WINDOW_FRAMES,
            )
        } else {
            FrameReassembler(
                maxBufferedFrames = WAN_MAX_BUFFERED_FRAMES,
                evictionWindowFrames = WAN_EVICTION_WINDOW_FRAMES,
            )
        }
    }
}
