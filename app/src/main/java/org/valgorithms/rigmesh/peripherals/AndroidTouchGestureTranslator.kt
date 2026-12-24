package org.valgorithms.rigmesh.peripherals

data class ScreenPoint(val x: Float, val y: Float)

enum class AndroidGlobalAction {
    BACK,
    HOME,
    RECENTS,
}

sealed class TranslatedAndroidAction {
    data class TouchStroke(val points: List<ScreenPoint>, val durationMs: Long) : TranslatedAndroidAction()
    data class GlobalNav(val action: AndroidGlobalAction) : TranslatedAndroidAction()
    data object ReleaseAll : TranslatedAndroidAction()
}

/**
 * Pure JVM translator converting RMHI HID events into Android touch strokes and global navigation actions.
 */
class AndroidTouchGestureTranslator(
    private val screenWidthProvider: () -> Int,
    private val screenHeightProvider: () -> Int,
    private val clockMsProvider: () -> Long = { System.currentTimeMillis() },
) {
    private var normX: Int = 32767
    private var normY: Int = 32767
    private var pointerDown: Boolean = false
    private var downTimeMs: Long = 0L
    private val strokePoints = mutableListOf<ScreenPoint>()

    @Synchronized
    fun translate(event: HidEvent): TranslatedAndroidAction? {
        val w = screenWidthProvider().coerceAtLeast(1)
        val h = screenHeightProvider().coerceAtLeast(1)

        return when (event.kind) {
            InputEventKind.POINTER_MOVE_ABS -> {
                normX = event.dx.coerceIn(0, 65535)
                normY = event.dy.coerceIn(0, 65535)
                if (pointerDown) {
                    appendPoint(toScreenPoint(normX, normY, w, h))
                }
                null
            }
            InputEventKind.POINTER_MOVE_REL -> {
                val deltaNormX = (event.dx.toDouble() / w.toDouble() * 65535.0).toInt()
                val deltaNormY = (event.dy.toDouble() / h.toDouble() * 65535.0).toInt()
                normX = (normX + deltaNormX).coerceIn(0, 65535)
                normY = (normY + deltaNormY).coerceIn(0, 65535)
                if (pointerDown) {
                    appendPoint(toScreenPoint(normX, normY, w, h))
                }
                null
            }
            InputEventKind.POINTER_BUTTON -> {
                when (event.code) {
                    0 -> {
                        if (event.pressed) {
                            pointerDown = true
                            downTimeMs = clockMsProvider()
                            strokePoints.clear()
                            strokePoints.add(toScreenPoint(normX, normY, w, h))
                            null
                        } else if (pointerDown) {
                            pointerDown = false
                            val endPt = toScreenPoint(normX, normY, w, h)
                            if (strokePoints.isEmpty()) {
                                strokePoints.add(endPt)
                            } else if (strokePoints.last() != endPt) {
                                appendPoint(endPt)
                            }
                            val duration = (clockMsProvider() - downTimeMs).coerceIn(45L, 1200L)
                            val copy = strokePoints.toList()
                            strokePoints.clear()
                            TranslatedAndroidAction.TouchStroke(copy, duration)
                        } else {
                            null
                        }
                    }
                    1 -> {
                        if (event.pressed) TranslatedAndroidAction.GlobalNav(AndroidGlobalAction.BACK) else null
                    }
                    else -> null
                }
            }
            InputEventKind.POINTER_WHEEL -> {
                if (event.wheelX == 0 && event.wheelY == 0) {
                    null
                } else {
                    val cx = (normX / 65535f) * w.toFloat()
                    val cy = (normY / 65535f) * h.toFloat()
                    val stepY = (h * 0.16f).coerceIn(80f, 360f)
                    val stepX = (w * 0.16f).coerceIn(80f, 360f)
                    val startX = cx.coerceIn(16f, (w - 16).coerceAtLeast(16).toFloat())
                    val startY = cy.coerceIn(16f, (h - 16).coerceAtLeast(16).toFloat())
                    val endX = (startX - event.wheelX.coerceIn(-4, 4) * stepX).coerceIn(16f, (w - 16).coerceAtLeast(16).toFloat())
                    // Positive wheelY scrolls UP -> finger drags DOWN on screen.
                    val endY = (startY + event.wheelY.coerceIn(-4, 4) * stepY).coerceIn(16f, (h - 16).coerceAtLeast(16).toFloat())
                    TranslatedAndroidAction.TouchStroke(
                        points = listOf(ScreenPoint(startX, startY), ScreenPoint(endX, endY)),
                        durationMs = 220L,
                    )
                }
            }
            InputEventKind.KEY_DOWN -> {
                when (event.code) {
                    0x29 -> TranslatedAndroidAction.GlobalNav(AndroidGlobalAction.BACK)
                    0x4A -> TranslatedAndroidAction.GlobalNav(AndroidGlobalAction.HOME)
                    0x65 -> TranslatedAndroidAction.GlobalNav(AndroidGlobalAction.RECENTS)
                    else -> null
                }
            }
            InputEventKind.RELEASE_ALL -> {
                pointerDown = false
                strokePoints.clear()
                TranslatedAndroidAction.ReleaseAll
            }
            else -> null
        }
    }

    private fun appendPoint(pt: ScreenPoint) {
        if (strokePoints.size < MAX_STROKE_POINTS) {
            strokePoints.add(pt)
        } else {
            strokePoints[MAX_STROKE_POINTS - 1] = pt
        }
    }

    private fun toScreenPoint(nx: Int, ny: Int, width: Int, height: Int): ScreenPoint {
        val x = ((nx / 65535f) * (width - 1).coerceAtLeast(0)).coerceIn(0f, (width - 1).coerceAtLeast(0).toFloat())
        val y = ((ny / 65535f) * (height - 1).coerceAtLeast(0)).coerceIn(0f, (height - 1).coerceAtLeast(0).toFloat())
        return ScreenPoint(x, y)
    }

    companion object {
        const val MAX_STROKE_POINTS = 32
    }
}
