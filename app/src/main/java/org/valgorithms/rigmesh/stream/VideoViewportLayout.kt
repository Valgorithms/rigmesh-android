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

data class VideoViewportTransform(
    val scale: Float = 1.0f,
    val translateX: Float = 0.0f,
    val translateY: Float = 0.0f,
)

/**
 * Pure JVM pinch-zoom and pan state with bounded scale (1.0..4.0) and pan clamping
 * to visible viewport bounds.
 */
class VideoViewportZoomState(
    val minScale: Float = DEFAULT_MIN_SCALE,
    val maxScale: Float = DEFAULT_MAX_SCALE,
) {
    private var scale: Float = minScale
    private var translateX: Float = 0.0f
    private var translateY: Float = 0.0f

    val isZoomed: Boolean
        get() = scale > minScale + 0.001f

    fun currentTransform(viewportWidth: Float, viewportHeight: Float): VideoViewportTransform {
        val clamped = clampPan(translateX, translateY, scale, viewportWidth, viewportHeight)
        translateX = clamped.first
        translateY = clamped.second
        return VideoViewportTransform(scale, translateX, translateY)
    }

    fun setScale(
        targetScale: Float,
        viewportWidth: Float,
        viewportHeight: Float,
        focusOffsetX: Float = 0.0f,
        focusOffsetY: Float = 0.0f,
    ): VideoViewportTransform {
        val safeTarget = if (targetScale.isFinite()) targetScale else minScale
        val newScale = safeTarget.coerceIn(minScale, maxScale)
        if (newScale <= minScale + 0.001f) {
            return reset()
        }
        val ratio = if (scale > 0f) newScale / scale else 1f
        val nextTx = translateX + (focusOffsetX - translateX) * (1f - ratio)
        val nextTy = translateY + (focusOffsetY - translateY) * (1f - ratio)
        scale = newScale
        val clamped = clampPan(nextTx, nextTy, scale, viewportWidth, viewportHeight)
        translateX = clamped.first
        translateY = clamped.second
        return VideoViewportTransform(scale, translateX, translateY)
    }

    fun zoomBy(
        scaleFactor: Float,
        viewportWidth: Float,
        viewportHeight: Float,
        focusOffsetX: Float = 0.0f,
        focusOffsetY: Float = 0.0f,
    ): VideoViewportTransform {
        val safeFactor = if (scaleFactor.isFinite() && scaleFactor > 0f) scaleFactor else 1.0f
        return setScale(scale * safeFactor, viewportWidth, viewportHeight, focusOffsetX, focusOffsetY)
    }

    fun panBy(
        deltaX: Float,
        deltaY: Float,
        viewportWidth: Float,
        viewportHeight: Float,
    ): VideoViewportTransform {
        val dx = if (deltaX.isFinite()) deltaX else 0f
        val dy = if (deltaY.isFinite()) deltaY else 0f
        val clamped = clampPan(translateX + dx, translateY + dy, scale, viewportWidth, viewportHeight)
        translateX = clamped.first
        translateY = clamped.second
        return VideoViewportTransform(scale, translateX, translateY)
    }

    fun scalePointerDelta(delta: Float): Float =
        if (scale > 0f && delta.isFinite()) delta / scale else delta

    fun reset(): VideoViewportTransform {
        scale = minScale
        translateX = 0.0f
        translateY = 0.0f
        return VideoViewportTransform(scale, translateX, translateY)
    }

    companion object {
        const val DEFAULT_MIN_SCALE = 1.0f
        const val DEFAULT_MAX_SCALE = 4.0f

        fun clampPan(
            translateX: Float,
            translateY: Float,
            scale: Float,
            viewportWidth: Float,
            viewportHeight: Float,
        ): Pair<Float, Float> {
            if (!scale.isFinite() || scale <= 1.0f || viewportWidth <= 0f || viewportHeight <= 0f) {
                return 0.0f to 0.0f
            }
            val maxPanX = (viewportWidth * (scale - 1.0f)) / 2.0f
            val maxPanY = (viewportHeight * (scale - 1.0f)) / 2.0f
            val safeTx = if (translateX.isFinite()) translateX else 0f
            val safeTy = if (translateY.isFinite()) translateY else 0f
            return safeTx.coerceIn(-maxPanX, maxPanX) to safeTy.coerceIn(-maxPanY, maxPanY)
        }
    }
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
