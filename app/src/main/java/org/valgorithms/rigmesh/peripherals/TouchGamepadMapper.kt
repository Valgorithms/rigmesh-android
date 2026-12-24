package org.valgorithms.rigmesh.peripherals

import java.util.concurrent.atomic.AtomicLong
import kotlin.math.roundToInt

/**
 * Maps Android touch gestures, keys, and virtual gamepad inputs into sequenced RMHI HidEvents.
 */
class TouchGamepadMapper(
    private val timeUsProvider: () -> Long = { System.nanoTime() / 1000L },
    private val gamepadSlot: Int = 0,
) {
    private val nextSeq = AtomicLong(1L)

    fun pointerMoveRel(dx: Int, dy: Int): HidEvent = HidEvent(
        seq = nextSeq.getAndIncrement(),
        timestampUs = timeUsProvider(),
        kind = InputEventKind.POINTER_MOVE_REL,
        dx = dx,
        dy = dy,
    )

    fun pointerButton(code: Int, pressed: Boolean): HidEvent = HidEvent(
        seq = nextSeq.getAndIncrement(),
        timestampUs = timeUsProvider(),
        kind = InputEventKind.POINTER_BUTTON,
        code = code,
        pressed = pressed,
    )

    fun keyEvent(code: Int, pressed: Boolean): HidEvent = HidEvent(
        seq = nextSeq.getAndIncrement(),
        timestampUs = timeUsProvider(),
        kind = if (pressed) InputEventKind.KEY_DOWN else InputEventKind.KEY_UP,
        code = code,
        pressed = pressed,
    )

    fun gamepadState(
        buttonsMask: Int,
        leftX: Float,
        leftY: Float,
        rightX: Float,
        rightY: Float,
        leftTrigger: Float,
        rightTrigger: Float,
    ): HidEvent = HidEvent(
        seq = nextSeq.getAndIncrement(),
        timestampUs = timeUsProvider(),
        kind = InputEventKind.GAMEPAD_STATE,
        pressed = buttonsMask != 0,
        gamepadSlot = gamepadSlot.coerceIn(0, 3),
        gamepadButtons = buttonsMask,
        axes = listOf(
            scaleSignedAxis(leftX),
            scaleSignedAxis(leftY),
            scaleSignedAxis(rightX),
            scaleSignedAxis(rightY),
            scaleTriggerAxis(leftTrigger),
            scaleTriggerAxis(rightTrigger),
        ),
    )

    fun releaseAll(): HidEvent = HidEvent(
        seq = nextSeq.getAndIncrement(),
        timestampUs = timeUsProvider(),
        kind = InputEventKind.RELEASE_ALL,
    )

    private fun scaleSignedAxis(v: Float): Int =
        (v.coerceIn(-1f, 1f) * 32767f).roundToInt().coerceIn(-32767, 32767)

    private fun scaleTriggerAxis(v: Float): Int =
        (v.coerceIn(0f, 1f) * 32767f).roundToInt().coerceIn(0, 32767)
}
