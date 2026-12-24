package org.valgorithms.rigmesh.stream

data class ViewportSize(val width: Int, val height: Int)

enum class VideoScaleMode {
    FIT,
    FILL,
}

/**
 * Pure JVM aspect-ratio sizing helper for SurfaceView rendering inside inline or fullscreen slots.
 */
object VideoViewportLayout {
    fun computeSurfaceSize(
        containerWidth: Int,
        containerHeight: Int,
        videoWidth: Int,
        videoHeight: Int,
        scaleMode: VideoScaleMode = VideoScaleMode.FIT,
    ): ViewportSize {
        if (containerWidth <= 0 || containerHeight <= 0) {
            return ViewportSize(0, 0)
        }
        if (videoWidth <= 0 || videoHeight <= 0 || scaleMode == VideoScaleMode.FILL) {
            return ViewportSize(containerWidth, containerHeight)
        }
        val videoAspect = videoWidth.toDouble() / videoHeight.toDouble()
        val containerAspect = containerWidth.toDouble() / containerHeight.toDouble()
        return if (containerAspect > videoAspect) {
            val width = (containerHeight * videoAspect).toInt().coerceIn(1, containerWidth)
            ViewportSize(width, containerHeight)
        } else {
            val height = (containerWidth / videoAspect).toInt().coerceIn(1, containerHeight)
            ViewportSize(containerWidth, height)
        }
    }
}

enum class TouchTapAction {
    NONE,
    LEFT_CLICK,
    RIGHT_CLICK,
}

/**
 * Pure JVM classifier distinguishing single-finger taps, two-finger right-click taps, and drags.
 */
object TouchGestureClassifier {
    fun classifyTap(
        maxPointerCount: Int,
        movedDistancePx: Float,
        durationMs: Long,
    ): TouchTapAction {
        if (maxPointerCount == 1 && movedDistancePx < 18f && durationMs in 0L..259L) {
            return TouchTapAction.LEFT_CLICK
        }
        if (maxPointerCount == 2 && movedDistancePx < 28f && durationMs in 0L..319L) {
            return TouchTapAction.RIGHT_CLICK
        }
        return TouchTapAction.NONE
    }
}
