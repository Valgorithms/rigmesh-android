package org.valgorithms.rigmesh

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.valgorithms.rigmesh.hardware.AndroidTelemetryProvider
import org.valgorithms.rigmesh.hardware.BatteryReading
import org.valgorithms.rigmesh.hardware.MemoryReading
import org.valgorithms.rigmesh.hardware.TelemetrySource
import org.valgorithms.rigmesh.security.DeviceIdentity
import org.valgorithms.rigmesh.security.TrustStore
import org.valgorithms.rigmesh.security.TrustedPeer
import org.valgorithms.rigmesh.vgpu.AndroidPoolClient
import org.valgorithms.rigmesh.vgpu.AndroidWorkerServer

class AndroidTelemetryProviderTest {

    private class FakeTelemetrySource(
        var battery: () -> BatteryReading? = { null },
        var thermal: () -> Int? = { null },
        var memory: () -> MemoryReading? = { null },
    ) : TelemetrySource {
        override fun readBattery(): BatteryReading? = battery()
        override fun readThermalStatus(): Int? = thermal()
        override fun readMemoryInfo(): MemoryReading? = memory()
    }

    @Test
    fun reportsMeasuredBatteryThermalAndMemoryWithExpectedSchema() {
        val provider = AndroidTelemetryProvider(
            FakeTelemetrySource(
                battery = { BatteryReading(batteryPct = 78, isCharging = true) },
                thermal = { AndroidTelemetryProvider.THERMAL_STATUS_LIGHT },
                memory = {
                    MemoryReading(
                        availMemBytes = 2560L * 1024L * 1024L,
                        totalMemBytes = 8192L * 1024L * 1024L,
                        lowMemory = false,
                    )
                },
            )
        )

        val snap = provider.snapshot()
        assertEquals(78, snap.batteryPct)
        assertEquals(true, snap.isCharging)
        assertEquals(AndroidTelemetryProvider.THERMAL_STATUS_LIGHT, snap.thermalStatus)
        assertEquals("light", snap.thermalLabel)
        assertFalse(snap.shouldThrottleForThermal)
        assertFalse(provider.shouldThrottleForThermal())
        assertEquals(2560.0, snap.availMemMb!!, 0.01)
        assertEquals(8192.0, snap.totalMemMb!!, 0.01)
        assertEquals(false, snap.lowMemory)
        assertEquals("measured", snap.provenance)

        val json = snap.toJson()
        assertEquals("rigmesh.android.telemetry.v1", json.getString("schema"))
        assertEquals(78, json.getInt("battery_pct"))
        assertTrue(json.getBoolean("is_charging"))
        assertEquals(1, json.getInt("thermal_status"))
        assertEquals("light", json.getString("thermal_label"))
        assertFalse(json.getBoolean("should_throttle_for_thermal"))
        assertEquals(2560.0, json.getDouble("avail_mem_mb"), 0.01)
        assertEquals(8192.0, json.getDouble("total_mem_mb"), 0.01)
        assertFalse(json.getBoolean("low_memory"))
        assertEquals("measured", json.getString("provenance"))

        val serialized = json.toString()
        assertFalse(serialized.contains("/data/"))
        assertFalse(serialized.contains("/storage/"))
        assertFalse(serialized.contains("/home/"))
        assertFalse(serialized.contains("192.168."))
        assertFalse(serialized.contains("ssid"))
        assertFalse(serialized.contains("bssid"))
    }

    @Test
    fun thermalThrottleThresholdTriggersAtSevereAndAboveOnly() {
        val cases = listOf(
            null to Triple("unknown", false, null),
            -1 to Triple("unknown", false, null),
            AndroidTelemetryProvider.THERMAL_STATUS_NONE to Triple("none", false, 0),
            AndroidTelemetryProvider.THERMAL_STATUS_LIGHT to Triple("light", false, 1),
            AndroidTelemetryProvider.THERMAL_STATUS_MODERATE to Triple("moderate", false, 2),
            AndroidTelemetryProvider.THERMAL_STATUS_SEVERE to Triple("severe", true, 3),
            AndroidTelemetryProvider.THERMAL_STATUS_CRITICAL to Triple("critical", true, 4),
            AndroidTelemetryProvider.THERMAL_STATUS_EMERGENCY to Triple("emergency", true, 5),
            AndroidTelemetryProvider.THERMAL_STATUS_SHUTDOWN to Triple("shutdown", true, 6),
        )

        for ((input, expected) in cases) {
            val (label, throttle, normalizedStatus) = expected
            val provider = AndroidTelemetryProvider(FakeTelemetrySource(thermal = { input }))
            val snap = provider.snapshot()
            assertEquals("thermalStatus for $input", normalizedStatus, snap.thermalStatus)
            assertEquals("thermalLabel for $input", label, snap.thermalLabel)
            assertEquals("shouldThrottleForThermal for $input", throttle, snap.shouldThrottleForThermal)
            assertEquals("helper shouldThrottleForThermal for $input", throttle, AndroidTelemetryProvider.shouldThrottleForThermal(normalizedStatus))
            assertEquals("provenance for $input", if (normalizedStatus != null) "measured" else "untested", snap.provenance)
        }
    }

    @Test
    fun clampsBatteryPercentAndMemoryValuesAndConvertsBytesToMiB() {
        val over = AndroidTelemetryProvider(
            FakeTelemetrySource(
                battery = { BatteryReading(batteryPct = 142, isCharging = true) },
                memory = {
                    MemoryReading(
                        availMemBytes = 10L * 1024L * 1024L * 1024L,
                        totalMemBytes = 8L * 1024L * 1024L * 1024L,
                        lowMemory = false,
                    )
                },
            )
        ).snapshot()
        assertEquals(100, over.batteryPct)
        assertEquals(8192.0, over.totalMemMb!!, 0.01)
        assertEquals(8192.0, over.availMemMb!!, 0.01)

        val under = AndroidTelemetryProvider(
            FakeTelemetrySource(
                battery = { BatteryReading(batteryPct = -12, isCharging = false) },
                memory = {
                    MemoryReading(
                        availMemBytes = -500L,
                        totalMemBytes = -100L,
                        lowMemory = true,
                    )
                },
            )
        ).snapshot()
        assertEquals(0, under.batteryPct)
        assertEquals(false, under.isCharging)
        assertNull(under.availMemMb)
        assertNull(under.totalMemMb)
        assertEquals(true, under.lowMemory)

        val fractional = AndroidTelemetryProvider(
            FakeTelemetrySource(
                memory = {
                    MemoryReading(
                        availMemBytes = 1536L * 1024L * 1024L + 512L * 1024L,
                        totalMemBytes = 4096L * 1024L * 1024L,
                        lowMemory = false,
                    )
                },
            )
        ).snapshot()
        assertEquals(1536.5, fractional.availMemMb!!, 0.01)
        assertEquals(4096.0, fractional.totalMemMb!!, 0.01)
        assertEquals("measured", fractional.provenance)
    }

    @Test
    fun absentAndThrowingApisProduceHonestNullsAndUntestedProvenance() {
        val absentSnap = AndroidTelemetryProvider(FakeTelemetrySource()).snapshot()
        assertNull(absentSnap.batteryPct)
        assertNull(absentSnap.isCharging)
        assertNull(absentSnap.thermalStatus)
        assertEquals("unknown", absentSnap.thermalLabel)
        assertFalse(absentSnap.shouldThrottleForThermal)
        assertNull(absentSnap.availMemMb)
        assertNull(absentSnap.totalMemMb)
        assertNull(absentSnap.lowMemory)
        assertEquals("untested", absentSnap.provenance)

        val absentJson = absentSnap.toJson()
        assertTrue(absentJson.isNull("battery_pct"))
        assertTrue(absentJson.isNull("is_charging"))
        assertTrue(absentJson.isNull("thermal_status"))
        assertTrue(absentJson.isNull("avail_mem_mb"))
        assertTrue(absentJson.isNull("total_mem_mb"))
        assertTrue(absentJson.isNull("low_memory"))
        assertEquals("untested", absentJson.getString("provenance"))

        val errorSnap = AndroidTelemetryProvider(
            FakeTelemetrySource(
                battery = { throw IllegalStateException("battery unavailable") },
                thermal = { throw UnsupportedOperationException("thermal unavailable") },
                memory = { throw SecurityException("meminfo denied") },
            )
        ).snapshot()
        assertNull(errorSnap.batteryPct)
        assertNull(errorSnap.thermalStatus)
        assertNull(errorSnap.totalMemMb)
        assertEquals("unknown", errorSnap.thermalLabel)
        assertFalse(errorSnap.shouldThrottleForThermal)
        assertEquals("untested", errorSnap.provenance)
    }

    @Test
    fun partialRealReadingReportsMeasuredProvenance() {
        val snap = AndroidTelemetryProvider(
            FakeTelemetrySource(
                battery = { throw RuntimeException("no intent") },
                thermal = { null },
                memory = { MemoryReading(availMemBytes = 1024L * 1024L * 1024L, totalMemBytes = null, lowMemory = null) },
            )
        ).snapshot()
        assertNull(snap.batteryPct)
        assertNull(snap.thermalStatus)
        assertEquals(1024.0, snap.availMemMb!!, 0.01)
        assertNull(snap.totalMemMb)
        assertEquals("measured", snap.provenance)
    }

    @Test
    fun workerServerStatusAndMetricsIncludeSanitizedAndroidTelemetryAndStayBackwardCompatible() {
        val serverId = DeviceIdentity.generate()
        val clientId = DeviceIdentity.generate()
        val serverTrust = TrustStore().apply {
            trust(TrustedPeer(clientId.peerId, clientId.publicKey, "desktop-client", setOf("observe", "compute")))
        }
        val clientTrust = TrustStore().apply {
            trust(TrustedPeer(serverId.peerId, serverId.publicKey, "android-worker", setOf("observe", "compute")))
        }

        val telemetryProvider = AndroidTelemetryProvider(
            FakeTelemetrySource(
                battery = { BatteryReading(batteryPct = 64, isCharging = false) },
                thermal = { AndroidTelemetryProvider.THERMAL_STATUS_SEVERE },
                memory = {
                    MemoryReading(
                        availMemBytes = 1200L * 1024L * 1024L,
                        totalMemBytes = 6144L * 1024L * 1024L,
                        lowMemory = true,
                    )
                },
            )
        )

        val serverWithTelemetry = AndroidWorkerServer(
            identity = serverId,
            trustStore = serverTrust,
            inventoryProvider = { JSONObject().put("os_env", "android") },
            poolStatusProvider = {
                JSONObject()
                    .put("pool_id", "android-local")
                    .put("host", "private-phone")
                    .put("note", "path /data/user/0/org.valgorithms.rigmesh/files ip 203.0.113.42")
            },
            telemetryProvider = telemetryProvider,
        )
        val port1 = serverWithTelemetry.start("127.0.0.1", 0)
        try {
            val client = AndroidPoolClient(clientId, clientTrust)

            val metricsReply = client.request("127.0.0.1", port1, "metrics")
            assertTrue(metricsReply.header.getBoolean("ok"))
            assertEquals("measured", metricsReply.header.getString("provenance"))
            val metricsTelemetry = metricsReply.header.getJSONObject("android_telemetry")
            assertEquals("rigmesh.android.telemetry.v1", metricsTelemetry.getString("schema"))
            assertEquals(64, metricsTelemetry.getInt("battery_pct"))
            assertFalse(metricsTelemetry.getBoolean("is_charging"))
            assertEquals(3, metricsTelemetry.getInt("thermal_status"))
            assertEquals("severe", metricsTelemetry.getString("thermal_label"))
            assertTrue(metricsTelemetry.getBoolean("should_throttle_for_thermal"))
            assertEquals(1200.0, metricsTelemetry.getDouble("avail_mem_mb"), 0.01)
            assertEquals(6144.0, metricsTelemetry.getDouble("total_mem_mb"), 0.01)
            assertTrue(metricsTelemetry.getBoolean("low_memory"))
            assertEquals("measured", metricsTelemetry.getString("provenance"))

            val statusReply = client.request("127.0.0.1", port1, "status")
            assertTrue(statusReply.header.getBoolean("ok"))
            assertTrue(statusReply.header.getBoolean("running"))
            assertEquals("measured", statusReply.header.getString("provenance"))
            val statusTelemetry = statusReply.header.getJSONObject("android_telemetry")
            assertEquals("rigmesh.android.telemetry.v1", statusTelemetry.getString("schema"))
            val serializedStatus = statusReply.header.toString()
            assertFalse(serializedStatus.contains("private-phone"))
            assertFalse(serializedStatus.contains("203.0.113.42"))
            assertFalse(serializedStatus.contains("org.valgorithms.rigmesh"))
            assertTrue(serializedStatus.contains("[REDACTED_USER]"))
        } finally {
            serverWithTelemetry.stop()
        }

        // Backward compatibility: omitting telemetryProvider keeps server working with honest untested provenance
        val serverWithoutTelemetry = AndroidWorkerServer(
            identity = serverId,
            trustStore = serverTrust,
            inventoryProvider = { JSONObject().put("os_env", "android") },
        )
        val port2 = serverWithoutTelemetry.start("127.0.0.1", 0)
        try {
            val client = AndroidPoolClient(clientId, clientTrust)
            val metricsReply = client.request("127.0.0.1", port2, "metrics")
            assertTrue(metricsReply.header.getBoolean("ok"))
            assertEquals("untested", metricsReply.header.getString("provenance"))
            assertFalse(metricsReply.header.has("android_telemetry"))
        } finally {
            serverWithoutTelemetry.stop()
        }
    }
}
