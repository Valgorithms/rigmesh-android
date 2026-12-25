package org.valgorithms.rigmesh

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.valgorithms.rigmesh.protocol.Frame
import org.valgorithms.rigmesh.protocol.FrameCodec
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.util.Base64

class Rm01ConformanceTest {

    private fun loadFixture(): JSONObject {
        val stream = javaClass.classLoader?.getResourceAsStream("rm01-conformance.json")
        assertNotNull("Missing rm01-conformance.json test resource", stream)
        val raw = stream!!.use { it.readBytes().toString(StandardCharsets.UTF_8) }
        return JSONObject(raw)
    }

    private fun hexToBytes(hex: String): ByteArray {
        require(hex.length % 2 == 0) { "Hex string must have even length." }
        return ByteArray(hex.length / 2) { i ->
            hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }

    private fun assertJsonEquals(path: String, expected: Any?, actual: Any?) {
        when {
            expected == null || expected === JSONObject.NULL -> {
                assertTrue("$path expected null, got $actual", actual == null || actual === JSONObject.NULL)
            }
            expected is JSONObject -> {
                assertTrue("$path expected JSONObject, got $actual", actual is JSONObject)
                val actObj = actual as JSONObject
                assertEquals("$path key count mismatch", expected.length(), actObj.length())
                val keys = expected.keys()
                while (keys.hasNext()) {
                    val key = keys.next()
                    assertTrue("$path missing key '$key'", actObj.has(key))
                    assertJsonEquals("$path.$key", expected.get(key), actObj.get(key))
                }
            }
            expected is JSONArray -> {
                assertTrue("$path expected JSONArray, got $actual", actual is JSONArray)
                val actArr = actual as JSONArray
                assertEquals("$path array length mismatch", expected.length(), actArr.length())
                for (i in 0 until expected.length()) {
                    assertJsonEquals("$path[$i]", expected.get(i), actArr.get(i))
                }
            }
            expected is Boolean -> {
                assertTrue("$path expected Boolean, got $actual", actual is Boolean)
                assertEquals("$path boolean mismatch", expected, actual)
            }
            expected is Number -> {
                assertTrue("$path expected Number, got $actual", actual is Number)
                val actNum = actual as Number
                assertEquals("$path numeric mismatch", expected.toDouble(), actNum.toDouble(), 0.0)
                val expIntegral = expected is Int || expected is Long || expected is Short || expected is Byte
                val actIntegral = actNum is Int || actNum is Long || actNum is Short || actNum is Byte
                assertEquals("$path numeric kind mismatch ($expected vs $actNum)", expIntegral, actIntegral)
            }
            else -> assertEquals("$path value mismatch", expected, actual)
        }
    }

    private fun normalizeAsciiJson(json: String): String {
        val obj = JSONObject(json)
        return canonicalJson(obj)
    }

    private fun canonicalJson(value: Any?): String = when (value) {
        null, JSONObject.NULL -> "null"
        is JSONObject -> {
            val sortedKeys = value.keys().asSequence().toList().sorted()
            sortedKeys.joinToString(",", "{", "}") { k ->
                JSONObject.quote(k) + ":" + canonicalJson(value.get(k))
            }
        }
        is JSONArray -> {
            (0 until value.length()).joinToString(",", "[", "]") { i ->
                canonicalJson(value.get(i))
            }
        }
        is String -> JSONObject.quote(value)
        else -> value.toString()
    }

    @Test
    fun decodesAndReencodesAllValidRm01ConformanceFrames() {
        val fixture = loadFixture()
        assertEquals("rigmesh.conformance.rm01.v1", fixture.getString("schema"))

        val validFrames = fixture.getJSONArray("valid_frames")
        assertTrue("Expected at least one valid frame", validFrames.length() > 0)

        val codec = FrameCodec()
        val b64 = Base64.getDecoder()

        for (i in 0 until validFrames.length()) {
            val vector = validFrames.getJSONObject(i)
            val name = vector.getString("name")
            val expectedHeader = vector.getJSONObject("header")
            val expectedPayload = b64.decode(vector.getString("payload_base64"))
            val wireBytes = hexToBytes(vector.getString("wire_hex"))

            // 1. Decode reference PHP wire bytes directly
            val decoded = codec.decodeSingle(wireBytes)
            assertJsonEquals("$name.decoded.header", expectedHeader, decoded.header)
            assertArrayEquals("$name.decoded.payload", expectedPayload, decoded.payload)

            // 2. Verify re-encoded RM01 wire framing matches spec layout byte-for-byte in prefix/payload
            val reencoded = codec.encode(Frame(expectedHeader, expectedPayload))
            val prefix = ByteBuffer.wrap(reencoded, 0, FrameCodec.PREFIX_BYTES).order(ByteOrder.BIG_ENDIAN)
            val magicBytes = ByteArray(4)
            prefix.get(magicBytes)
            assertArrayEquals("$name.magic", FrameCodec.MAGIC, magicBytes)
            val encodedHeaderLen = prefix.int
            val encodedPayloadLen = prefix.int
            assertEquals("$name.reencoded.total_len", FrameCodec.PREFIX_BYTES + encodedHeaderLen + encodedPayloadLen, reencoded.size)
            assertEquals("$name.reencoded.payload_len", expectedPayload.size, encodedPayloadLen)

            val reencodedHeaderStr = String(reencoded, FrameCodec.PREFIX_BYTES, encodedHeaderLen, StandardCharsets.UTF_8)
            val reencodedPayload = reencoded.copyOfRange(FrameCodec.PREFIX_BYTES + encodedHeaderLen, reencoded.size)
            assertArrayEquals("$name.reencoded.payload", expectedPayload, reencodedPayload)

            // Compare canonical JSON because org.json uses unordered HashMap keys and emits raw UTF-8
            // whereas PHP json_encode preserves insertion order and omits JSON_UNESCAPED_UNICODE.
            assertEquals("$name.reencoded.canonical_header", normalizeAsciiJson(expectedHeader.toString()), normalizeAsciiJson(reencodedHeaderStr))

            // Pure-ASCII vectors must also match wire header & payload byte lengths against PHP output
            val wirePrefix = ByteBuffer.wrap(wireBytes, 0, FrameCodec.PREFIX_BYTES).order(ByteOrder.BIG_ENDIAN)
            wirePrefix.position(4)
            val phpHeaderLen = wirePrefix.int
            val phpPayloadLen = wirePrefix.int
            val phpHeaderStr = String(wireBytes, FrameCodec.PREFIX_BYTES, phpHeaderLen, StandardCharsets.UTF_8)
            val isAsciiHeader = phpHeaderStr.none { it.code > 0x7F } && !phpHeaderStr.contains("\\u")
            assertEquals("$name.php.payload_len", expectedPayload.size, phpPayloadLen)
            if (isAsciiHeader) {
                assertEquals("$name.ascii.header_len", phpHeaderLen, encodedHeaderLen)
                assertEquals("$name.ascii.total_len", wireBytes.size, reencoded.size)
            } else {
                // Confirm PHP escaped non-ASCII header decodes to identical UTF-8 semantics
                assertJsonEquals("$name.utf8.roundtrip", expectedHeader, codec.decodeSingle(reencoded).header)
            }

            // 3. Round-trip decode of Kotlin-encoded frame matches original semantics & payload
            val roundTripped = codec.decodeSingle(reencoded)
            assertJsonEquals("$name.roundtrip.header", expectedHeader, roundTripped.header)
            assertArrayEquals("$name.roundtrip.payload", expectedPayload, roundTripped.payload)
        }
    }

    @Test
    fun rejectsAllInvalidRm01ConformanceFrames() {
        val fixture = loadFixture()
        val invalidFrames = fixture.getJSONArray("invalid_frames")
        assertTrue("Expected at least one invalid frame", invalidFrames.length() > 0)

        val codec = FrameCodec()
        for (i in 0 until invalidFrames.length()) {
            val vector = invalidFrames.getJSONObject(i)
            val name = vector.getString("name")
            val wireBytes = hexToBytes(vector.getString("wire_hex"))

            try {
                codec.decodeSingle(wireBytes)
                fail("Invalid RM01 frame '$name' must be rejected")
            } catch (expected: Exception) {
                assertTrue(
                    "Invalid RM01 frame '$name' threw unexpected type: ${expected.javaClass.name}",
                    expected is IllegalArgumentException || expected is org.json.JSONException,
                )
            }
        }
    }
}
