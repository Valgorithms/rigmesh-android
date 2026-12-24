package org.valgorithms.rigmesh.peripherals

import org.json.JSONArray
import org.json.JSONObject
import java.nio.ByteBuffer
import java.nio.ByteOrder

enum class InputEventKind(val wireValue: String, val byteCode: Int?) {
    POINTER_MOVE_REL("pointer_move_rel", 1),
    POINTER_MOVE_ABS("pointer_move_abs", 2),
    POINTER_BUTTON("pointer_button", 3),
    POINTER_WHEEL("pointer_wheel", 4),
    KEY_DOWN("key_down", 5),
    KEY_UP("key_up", 6),
    GAMEPAD_STATE("gamepad_state", 7),
    RELEASE_ALL("release_all", 8),
    CLIPBOARD_SYNC("clipboard_sync", null);

    companion object {
        fun fromByte(code: Int): InputEventKind = entries.firstOrNull { it.byteCode == code }
            ?: throw IllegalArgumentException("Unknown RMHI event kind byte: $code")
    }
}

data class HidEvent(
    val seq: Long,
    val timestampUs: Long,
    val kind: InputEventKind,
    val code: Int = 0,
    val dx: Int = 0,
    val dy: Int = 0,
    val wheelX: Int = 0,
    val wheelY: Int = 0,
    val pressed: Boolean = false,
    val gamepadSlot: Int = 0,
    val gamepadButtons: Int = 0,
    val axes: List<Int> = listOf(0, 0, 0, 0, 0, 0),
    val clipboardText: String = "",
) {
    fun toJson(): JSONObject {
        val axisArr = JSONArray()
        val padded = axes.take(6) + List(maxOf(0, 6 - axes.size)) { 0 }
        padded.forEach { axisArr.put(it) }
        return JSONObject()
            .put("seq", seq)
            .put("timestamp_us", timestampUs)
            .put("kind", kind.wireValue)
            .put("code", code)
            .put("dx", dx)
            .put("dy", dy)
            .put("wheel_x", wheelX)
            .put("wheel_y", wheelY)
            .put("pressed", pressed)
            .put("gamepad_slot", gamepadSlot)
            .put("gamepad_buttons", gamepadButtons)
            .put("axes", axisArr)
            .put("clipboard_text", clipboardText)
    }
}

/**
 * Compact 54-byte binary codec for low-latency encrypted UDP peripheral datagrams (RMHI v1).
 * Byte-for-byte compatible with PHP Valgorithms\Rigmesh\Peripherals\Codec\InputPacketCodec.
 */
object InputPacketCodec {
    const val MAGIC = "RMHI"
    const val VERSION = 1
    const val PACKET_BYTES = 54

    fun encode(event: HidEvent): ByteArray {
        val kindByte = event.kind.byteCode
            ?: throw IllegalArgumentException("Event kind '${event.kind.wireValue}' cannot be sent as a raw UDP datagram.")
        val paddedAxes = event.axes.take(6) + List(maxOf(0, 6 - event.axes.size)) { 0 }

        val buf = ByteBuffer.allocate(PACKET_BYTES).order(ByteOrder.BIG_ENDIAN)
        buf.put('R'.code.toByte())
        buf.put('M'.code.toByte())
        buf.put('H'.code.toByte())
        buf.put('I'.code.toByte())
        buf.put(VERSION.toByte())
        buf.put(kindByte.toByte())
        buf.putLong(event.seq)
        buf.putLong(event.timestampUs)
        buf.putShort((event.code and 0xFFFF).toShort())
        buf.put(if (event.pressed) 1.toByte() else 0.toByte())
        buf.put((event.gamepadSlot and 0xFF).toByte())
        buf.putInt(event.dx)
        buf.putInt(event.dy)
        buf.putShort((event.wheelX and 0xFFFF).toShort())
        buf.putShort((event.wheelY and 0xFFFF).toShort())
        buf.putInt(event.gamepadButtons)
        for (axis in paddedAxes) {
            buf.putShort((axis and 0xFFFF).toShort())
        }
        return buf.array()
    }

    fun decode(packet: ByteArray): HidEvent {
        require(packet.size == PACKET_BYTES) {
            "Invalid RMHI datagram length: expected $PACKET_BYTES bytes, got ${packet.size}."
        }
        val magic = String(packet, 0, 4, Charsets.US_ASCII)
        require(magic == MAGIC) { "Invalid RMHI datagram magic." }

        val buf = ByteBuffer.wrap(packet).order(ByteOrder.BIG_ENDIAN)
        buf.position(4)
        val ver = buf.get().toInt() and 0xFF
        val kindByte = buf.get().toInt() and 0xFF
        require(ver == VERSION) { "Unsupported RMHI version: $ver" }
        val kind = InputEventKind.fromByte(kindByte)

        val seq = buf.long
        val timestampUs = buf.long
        val code = buf.short.toInt() and 0xFFFF
        val pressed = (buf.get().toInt() and 0xFF) != 0
        val slot = buf.get().toInt() and 0xFF
        val dx = buf.int
        val dy = buf.int
        val wheelX = buf.short.toInt()
        val wheelY = buf.short.toInt()
        val gamepadButtons = buf.int
        val axes = List(6) { buf.short.toInt() }

        return HidEvent(
            seq = seq,
            timestampUs = timestampUs,
            kind = kind,
            code = code,
            dx = dx,
            dy = dy,
            wheelX = wheelX,
            wheelY = wheelY,
            pressed = pressed,
            gamepadSlot = slot,
            gamepadButtons = gamepadButtons,
            axes = axes,
        )
    }
}
