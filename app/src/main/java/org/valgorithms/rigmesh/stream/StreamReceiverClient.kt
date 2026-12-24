package org.valgorithms.rigmesh.stream

import org.json.JSONObject
import org.valgorithms.rigmesh.protocol.Frame
import org.valgorithms.rigmesh.vgpu.AndroidPoolClient
import org.valgorithms.rigmesh.wan.AndroidUdpTransportClient

data class ReceiverFeedbackStats(
    val sessionId: String,
    val rttMs: Double,
    val lossRatio: Double,
    val jitterMs: Double,
    val decodeQueueDepth: Int = 0,
    val requestIdr: Boolean = false,
) {
    fun toJson(): JSONObject = JSONObject()
        .put("session_id", sessionId)
        .put("rtt_ms", rttMs)
        .put("loss_ratio", lossRatio)
        .put("jitter_ms", jitterMs)
        .put("decode_queue_depth", decodeQueueDepth)
        .put("request_idr", requestIdr)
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
        return sendRpc("stream_request_idr", JSONObject().put("session_id", sessionId)).header
    }

    fun closeSession(sessionId: String): JSONObject {
        return sendRpc("stream_close", JSONObject().put("session_id", sessionId)).header
    }

    fun status(): JSONObject {
        return sendRpc("stream_status").header
    }

    private fun sendRpc(op: String, extraHeader: JSONObject = JSONObject()): Frame {
        if (udpClient != null) {
            return udpClient.sendFrame(op, extraHeader)
        }
        val tcp = tcpClient ?: throw IllegalStateException("No UDP or TCP transport configured for StreamReceiverClient.")
        return tcp.request(host, port, op, extraHeader)
    }
}
