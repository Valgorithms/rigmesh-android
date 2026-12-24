package org.valgorithms.rigmesh.stream

import android.hardware.display.DisplayManager
import android.hardware.display.VirtualDisplay
import android.media.MediaCodec
import android.media.MediaCodecInfo
import android.media.MediaFormat
import android.media.projection.MediaProjection
import android.os.Bundle
import android.view.Surface
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Hardware-accelerated H.264 screen encoder using MediaProjection VirtualDisplay -> MediaCodec Surface.
 */
class AndroidScreenEncoder(
    private val mediaProjection: MediaProjection,
    val width: Int,
    val height: Int,
    private val densityDpi: Int,
    val fps: Int = 30,
    val bitrateKbps: Int = 2500,
    private val onEncodedFrame: (EncodedMediaFrame) -> Unit,
) {
    private val running = AtomicBoolean(false)
    private val frameCounter = AtomicLong(1L)
    private var codec: MediaCodec? = null
    private var inputSurface: Surface? = null
    private var virtualDisplay: VirtualDisplay? = null
    private var drainThread: Thread? = null
    @Volatile private var codecConfigBytes: ByteArray? = null

    fun start() {
        if (!running.compareAndSet(false, true)) return
        val format = MediaFormat.createVideoFormat(MediaFormat.MIMETYPE_VIDEO_AVC, width, height).apply {
            setInteger(MediaFormat.KEY_COLOR_FORMAT, MediaCodecInfo.CodecCapabilities.COLOR_FormatSurface)
            setInteger(MediaFormat.KEY_BIT_RATE, bitrateKbps * 1000)
            setInteger(MediaFormat.KEY_BITRATE_MODE, MediaCodecInfo.EncoderCapabilities.BITRATE_MODE_CBR)
            setInteger(MediaFormat.KEY_FRAME_RATE, fps)
            setInteger(MediaFormat.KEY_I_FRAME_INTERVAL, 2)
            setInteger(MediaFormat.KEY_PRIORITY, 0)
            if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.R) {
                setInteger(MediaFormat.KEY_LATENCY, 0)
            }
            setLong(MediaFormat.KEY_REPEAT_PREVIOUS_FRAME_AFTER, 100_000L)
        }

        val enc = MediaCodec.createEncoderByType(MediaFormat.MIMETYPE_VIDEO_AVC)
        enc.configure(format, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE)
        val surface = enc.createInputSurface()
        enc.start()

        val display = mediaProjection.createVirtualDisplay(
            "RigmeshScreen",
            width,
            height,
            densityDpi,
            DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR,
            surface,
            null,
            null,
        )

        codec = enc
        inputSurface = surface
        virtualDisplay = display

        val worker = Thread({ drainLoop(enc) }, "rigmesh-screen-enc").apply {
            isDaemon = true
            start()
        }
        drainThread = worker
    }

    fun requestKeyFrame() {
        val active = codec ?: return
        try {
            val bundle = Bundle().apply {
                putInt(MediaCodec.PARAMETER_KEY_REQUEST_SYNC_FRAME, 0)
            }
            active.setParameters(bundle)
        } catch (_: Exception) {
        }
    }

    fun stop() {
        if (!running.compareAndSet(true, false)) return
        try {
            drainThread?.interrupt()
        } catch (_: Exception) {
        }
        drainThread = null
        try {
            virtualDisplay?.release()
        } catch (_: Exception) {
        }
        virtualDisplay = null
        try {
            inputSurface?.release()
        } catch (_: Exception) {
        }
        inputSurface = null
        val enc = codec
        codec = null
        if (enc != null) {
            try {
                enc.stop()
            } catch (_: Exception) {
            }
            try {
                enc.release()
            } catch (_: Exception) {
            }
        }
        codecConfigBytes = null
    }

    private fun drainLoop(enc: MediaCodec) {
        val info = MediaCodec.BufferInfo()
        while (running.get()) {
            val outIdx = try {
                enc.dequeueOutputBuffer(info, 25_000L)
            } catch (_: Exception) {
                break
            }
            if (outIdx < 0) continue

            try {
                val outBuf = enc.getOutputBuffer(outIdx) ?: continue
                if (info.size <= 0) continue
                outBuf.position(info.offset)
                outBuf.limit(info.offset + info.size)
                val chunk = ByteArray(info.size)
                outBuf.get(chunk)

                if ((info.flags and MediaCodec.BUFFER_FLAG_CODEC_CONFIG) != 0) {
                    codecConfigBytes = chunk
                    continue
                }

                val isKey = (info.flags and MediaCodec.BUFFER_FLAG_KEY_FRAME) != 0
                val payload = if (isKey) {
                    val cfg = codecConfigBytes
                    if (cfg != null && AnnexBParser.extractH264SpsPps(chunk) == null) {
                        cfg + chunk
                    } else {
                        chunk
                    }
                } else {
                    chunk
                }

                val frame = EncodedMediaFrame(
                    track = MediaTrack.VIDEO,
                    frameId = frameCounter.getAndIncrement(),
                    ptsUs = info.presentationTimeUs.coerceAtLeast(0L),
                    isKeyframe = isKey,
                    codec = "h264",
                    payload = payload,
                    width = width,
                    height = height,
                )
                onEncodedFrame(frame)
            } finally {
                try {
                    enc.releaseOutputBuffer(outIdx, false)
                } catch (_: Exception) {
                }
            }
        }
    }
}
