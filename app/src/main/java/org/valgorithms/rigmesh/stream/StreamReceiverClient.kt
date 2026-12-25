package org.valgorithms.rigmesh.stream

import org.json.JSONObject
import org.valgorithms.rigmesh.protocol.Frame
import org.valgorithms.rigmesh.vgpu.AndroidPoolClient
import org.valgorithms.rigmesh.wan.AndroidUdpTransportClient
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.math.abs

data class ReceiverFeedbackStats(
    val sessionId: String,
    val rttMs: Double,
    val lossRatio: Double,
    val jitterMs: Double,
    val decodeQueueDepth: Int = 0,
    val requestIdr: Boolean = false,
) {
    fun toJson(): JSONObject {
        val safeLossRatio = if (lossRatio.isFinite()) lossRatio.coerceIn(0.0, 1.0) else 0.0
        val packetLossPercent = (safeLossRatio * 100.0).coerceIn(0.0, 100.0)
        val safeRttMs = if (rttMs.isFinite() && rttMs >= 0.0) rttMs else 0.0
        val safeJitterMs = if (jitterMs.isFinite() && jitterMs >= 0.0) jitterMs else 0.0
        return JSONObject()
            .put("session_id", sessionId)
            .put("rtt_ms", safeRttMs)
            .put("loss_ratio", safeLossRatio)
            .put("packet_loss_percent", packetLossPercent)
            .put("jitter_ms", safeJitterMs)
            .put("decode_queue_depth", decodeQueueDepth.coerceAtLeast(0))
            .put("request_idr", requestIdr)
    }
}

/**
 * Pure JVM rolling telemetry tracker for live ABR feedback:
 * - EWMA RTT + RFC 3550-style RTT jitter estimate
 * - Windowed packet loss ratio from FrameReassembler completed vs dropped frame deltas
 * - Sticky request_idr preservation across throttled immediate IDR sends until emitted on a tick
 */
class RollingFeedbackTracker(initialRttMs: Double = 0.0) {
    private val lock = Any()
    private var lastRttSampleMs: Double? = if (initialRttMs.isFinite() && initialRttMs >= 0.0) initialRttMs else null
    private var smoothedRttMs: Double = if (initialRttMs.isFinite() && initialRttMs >= 0.0) initialRttMs else 0.0
    private var jitterMs: Double = 0.0
    private var lastCompletedFrames: Long = 0L
    private var lastDroppedFrames: Long = 0L
    private val stickyIdrRequested = AtomicBoolean(false)

    fun recordRttSample(sampleMs: Double) {
        if (!sampleMs.isFinite() || sampleMs < 0.0) return
        synchronized(lock) {
            val prev = lastRttSampleMs
            if (prev == null) {
                smoothedRttMs = sampleMs
                jitterMs = 0.0
            } else {
                val diff = abs(sampleMs - prev)
                jitterMs += (diff - jitterMs) / 16.0
                smoothedRttMs = (smoothedRttMs * 0.75) + (sampleMs * 0.25)
            }
            lastRttSampleMs = sampleMs
        }
    }

    fun markIdrRequested() {
        stickyIdrRequested.set(true)
    }

    fun currentRttMs(): Double = synchronized(lock) { smoothedRttMs }

    fun currentJitterMs(): Double = synchronized(lock) { jitterMs }

    fun isIdrPending(): Boolean = stickyIdrRequested.get()

    fun buildFeedbackStats(
        sessionId: String,
        reassembler: FrameReassembler,
        decodeQueueDepth: Int = 0,
    ): ReceiverFeedbackStats {
        val flagFromReassembler = reassembler.consumeIdrRecoveryFlag()
        val requestIdr = stickyIdrRequested.getAndSet(false) || flagFromReassembler
        val completed = reassembler.completedVideoFrames()
        val dropped = reassembler.droppedVideoFrames()
        val rtt: Double
        val jitter: Double
        val lossRatio: Double
        synchronized(lock) {
            val deltaCompleted = (completed - lastCompletedFrames).coerceAtLeast(0L)
            val deltaDropped = (dropped - lastDroppedFrames).coerceAtLeast(0L)
            lastCompletedFrames = completed
            lastDroppedFrames = dropped
            val total = deltaCompleted + deltaDropped
            lossRatio = when {
                total > 0L -> (deltaDropped.toDouble() / total.toDouble()).coerceIn(0.0, 1.0)
                requestIdr -> 0.05
                else -> 0.0
            }
            rtt = smoothedRttMs
            jitter = jitterMs
        }
        return ReceiverFeedbackStats(
            sessionId = sessionId,
            rttMs = rtt,
            lossRatio = lossRatio,
            jitterMs = jitter,
            decodeQueueDepth = decodeQueueDepth,
            requestIdr = requestIdr,
        )
    }
}

/**
 * Adaptive RMMS stream receiver supporting either encrypted UDP transport (with live
 * datagram reassembly) or paired TCP fallback.
 */
class StreamReceiverClient(
    private val udpClient: AndroidUdpTransportClient? = null,
    private val tcpClient: AndroidPoolClient? = null,
    private val host: String = "",
    private val port: Int = 0,
    val reassembler: FrameReassembler = FrameReassembler(),
) {
    private var videoCodec: String = "h265"
    private var audioCodec: String = "opus"
    private var frameListener: ((EncodedMediaFrame) -> Unit)? = null
    @Volatile var onIdrNeeded: (() -> Unit)? = null

    init {
        udpClient?.onDatagram { datagram ->
            val assembled = ingestDatagram(datagram)
            if (reassembler.needsIdrRecovery()) {
                onIdrNeeded?.invoke()
            }
            if (assembled != null) {
                frameListener?.invoke(assembled)
            }
        }
    }

    fun onFrame(listener: (EncodedMediaFrame) -> Unit) {
        frameListener = listener
    }

    fun ingestDatagram(datagram: ByteArray): EncodedMediaFrame? {
        val frame = try {
            reassembler.ingest(datagram, videoCodec, audioCodec)
        } catch (_: Exception) {
            return null
        }
        return frame
    }

    fun openSession(
        applicationId: String,
        profileJson: JSONObject? = null,
        preferSkipCrc: Boolean = (udpClient != null),
        maxFragmentPayload: Int? = null,
    ): JSONObject {
        val header = JSONObject().put("application_id", applicationId)
        if (profileJson != null) {
            header.put("profile", profileJson)
        }
        if (preferSkipCrc) {
            header.put("rmms_skip_crc", true)
        }
        if (maxFragmentPayload != null) {
            header.put("max_fragment_payload", maxFragmentPayload.coerceIn(512, 1400))
        }
        val reply = sendRpc("stream_open", header)
        if (reply.header.has("error") || !reply.header.optBoolean("ok", true)) {
            throw SecurityException(reply.header.optString("error", "Stream session rejected."))
        }
        val session = reply.header.optJSONObject("session") ?: JSONObject()
        val profile = session.optJSONObject("profile")
        if (profile != null) {
            videoCodec = profile.optString("video_codec", videoCodec)
            audioCodec = profile.optString("audio_codec", audioCodec)
        }
        return session
    }

    fun pullFrame(sessionId: String, track: MediaTrack = MediaTrack.VIDEO): EncodedMediaFrame {
        val reply = sendRpc(
            "stream_pull_frame",
            JSONObject()
                .put("session_id", sessionId)
                .put("track", track.wireValue),
        )
        val meta = reply.header.optJSONObject("frame") ?: JSONObject()
        return EncodedMediaFrame(
            track = MediaTrack.fromWire(meta.optString("track", track.wireValue)),
            frameId = meta.optLong("frame_id", 0L),
            ptsUs = meta.optLong("pts_us", 0L),
            isKeyframe = meta.optBoolean("is_keyframe", false),
            codec = meta.optString("codec", ""),
            payload = reply.payload,
            width = meta.optInt("width", 0),
            height = meta.optInt("height", 0),
        )
    }

    fun sendFeedback(stats: ReceiverFeedbackStats): JSONObject {
        return sendRpc("stream_feedback", JSONObject().put("feedback", stats.toJson())).header
    }

    fun requestIdr(sessionId: String): JSONObject {
        return sendRpc(
            "stream_request_idr",
            JSONObject().put("session_id", sessionId),
            maxAttempts = IDR_REQUEST_MAX_ATTEMPTS,
        ).header
    }

    fun closeSession(sessionId: String): JSONObject {
        return sendRpc("stream_close", JSONObject().put("session_id", sessionId)).header
    }

    fun status(): JSONObject {
        return sendRpc("stream_status").header
    }

    private fun sendRpc(
        op: String,
        extraHeader: JSONObject = JSONObject(),
        maxAttempts: Int = AndroidUdpTransportClient.DEFAULT_RPC_MAX_ATTEMPTS,
    ): Frame {
        if (udpClient != null) {
            return udpClient.sendFrame(op, extraHeader, maxAttempts = maxAttempts)
        }
        val tcp = tcpClient ?: throw IllegalStateException("No UDP or TCP transport configured for StreamReceiverClient.")
        return tcp.request(host, port, op, extraHeader)
    }

    companion object {
        const val LAN_MAX_FRAGMENT_PAYLOAD = 1400
        // 1152 + 71 (RMMS/AEAD/UDP overhead) + 48 (IPv6+outer) = 1271 B <= 1280 B IPv6 min MTU.
        const val WAN_MAX_FRAGMENT_PAYLOAD = 1152
        const val IDR_REQUEST_MAX_ATTEMPTS = 3

        fun maxFragmentPayloadForMode(isLan: Boolean): Int =
            if (isLan) LAN_MAX_FRAGMENT_PAYLOAD else WAN_MAX_FRAGMENT_PAYLOAD
    }
}
