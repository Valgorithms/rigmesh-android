package org.valgorithms.rigmesh.stream

data class CaptureSize(val width: Int, val height: Int)

/**
 * Pure JVM helper computing hardware-encoder-friendly (divisible by 16) screen capture dimensions.
 */
object ScreenCaptureGeometry {
    fun computeEncodedSize(
        displayWidth: Int,
        displayHeight: Int,
        maxLongEdge: Int = 1280,
    ): CaptureSize {
        if (displayWidth <= 0 || displayHeight <= 0) {
            return CaptureSize(720, 1280)
        }
        val longEdge = maxOf(displayWidth, displayHeight)
        val safeMax = maxOf(160, maxLongEdge)
        val scale = if (longEdge > safeMax) safeMax.toDouble() / longEdge.toDouble() else 1.0
        val scaledW = (displayWidth * scale).toInt()
        val scaledH = (displayHeight * scale).toInt()
        val alignedW = maxOf(160, (scaledW / 16) * 16)
        val alignedH = maxOf(160, (scaledH / 16) * 16)
        return CaptureSize(alignedW, alignedH)
    }
}
