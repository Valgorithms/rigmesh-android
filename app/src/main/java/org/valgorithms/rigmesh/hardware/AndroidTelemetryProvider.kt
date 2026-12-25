package org.valgorithms.rigmesh.hardware

import android.app.ActivityManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.BatteryManager
import android.os.Build
import android.os.PowerManager
import org.json.JSONObject
import org.valgorithms.rigmesh.protocol.PrivacySanitizer
import kotlin.math.round

data class BatteryReading(
    val batteryPct: Int?,
    val isCharging: Boolean?,
)

data class MemoryReading(
    val availMemBytes: Long?,
    val totalMemBytes: Long?,
    val lowMemory: Boolean?,
)

interface TelemetrySource {
    fun readBattery(): BatteryReading?
    fun readThermalStatus(): Int?
    fun readMemoryInfo(): MemoryReading?
}

data class AndroidTelemetrySnapshot(
    val batteryPct: Int?,
    val isCharging: Boolean?,
    val thermalStatus: Int?,
    val thermalLabel: String,
    val shouldThrottleForThermal: Boolean,
    val availMemMb: Double?,
    val totalMemMb: Double?,
    val lowMemory: Boolean?,
    val provenance: String,
) {
    fun toJson(): JSONObject {
        val obj = JSONObject()
            .put("schema", AndroidTelemetryProvider.SCHEMA)
            .put("battery_pct", batteryPct ?: JSONObject.NULL)
            .put("is_charging", isCharging ?: JSONObject.NULL)
            .put("thermal_status", thermalStatus ?: JSONObject.NULL)
            .put("thermal_label", thermalLabel)
            .put("should_throttle_for_thermal", shouldThrottleForThermal)
            .put("avail_mem_mb", availMemMb ?: JSONObject.NULL)
            .put("total_mem_mb", totalMemMb ?: JSONObject.NULL)
            .put("low_memory", lowMemory ?: JSONObject.NULL)
            .put("provenance", provenance)
        return PrivacySanitizer.sanitizeJson(obj)
    }
}

class SystemTelemetrySource(context: Context) : TelemetrySource {
    private val appContext: Context = context.applicationContext ?: context

    override fun readBattery(): BatteryReading? {
        val intent = try {
            appContext.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        } catch (_: Throwable) {
            null
        } ?: return null

        val level = intent.getIntExtra(BatteryManager.EXTRA_LEVEL, -1)
        val scale = intent.getIntExtra(BatteryManager.EXTRA_SCALE, -1)
        val pct = if (level >= 0 && scale > 0) {
            ((level.toLong() * 100L) / scale.toLong()).toInt().coerceIn(0, 100)
        } else {
            null
        }

        val status = intent.getIntExtra(BatteryManager.EXTRA_STATUS, -1)
        val charging = when (status) {
            BatteryManager.BATTERY_STATUS_CHARGING,
            BatteryManager.BATTERY_STATUS_FULL,
            -> true
            BatteryManager.BATTERY_STATUS_DISCHARGING,
            BatteryManager.BATTERY_STATUS_NOT_CHARGING,
            -> false
            else -> null
        }

        if (pct == null && charging == null) {
            return null
        }
        return BatteryReading(batteryPct = pct, isCharging = charging)
    }

    override fun readThermalStatus(): Int? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            return null
        }
        return try {
            val pm = appContext.getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return null
            val status = pm.currentThermalStatus
            if (status >= 0) status else null
        } catch (_: Throwable) {
            null
        }
    }

    override fun readMemoryInfo(): MemoryReading? {
        return try {
            val am = appContext.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager ?: return null
            val info = ActivityManager.MemoryInfo()
            am.getMemoryInfo(info)
            if (info.totalMem <= 0L && info.availMem <= 0L) {
                return null
            }
            MemoryReading(
                availMemBytes = if (info.availMem >= 0L) info.availMem else null,
                totalMemBytes = if (info.totalMem > 0L) info.totalMem else null,
                lowMemory = info.lowMemory,
            )
        } catch (_: Throwable) {
            null
        }
    }
}

class AndroidTelemetryProvider(
    private val source: TelemetrySource,
) {
    fun snapshot(): AndroidTelemetrySnapshot {
        val battery = try {
            source.readBattery()
        } catch (_: Throwable) {
            null
        }
        val rawThermal = try {
            source.readThermalStatus()
        } catch (_: Throwable) {
            null
        }
        val memory = try {
            source.readMemoryInfo()
        } catch (_: Throwable) {
            null
        }

        val batteryPct = battery?.batteryPct?.coerceIn(0, 100)
        val isCharging = battery?.isCharging

        val thermalStatus = rawThermal?.takeIf { it >= 0 }
        val thermalLabel = thermalLabelFor(thermalStatus)
        val throttle = shouldThrottleForThermal(thermalStatus)

        val totalMemMb = bytesToMb(memory?.totalMemBytes)
        val rawAvailMemMb = bytesToMb(memory?.availMemBytes)
        val availMemMb = if (rawAvailMemMb != null && totalMemMb != null) {
            rawAvailMemMb.coerceIn(0.0, totalMemMb)
        } else {
            rawAvailMemMb
        }
        val lowMemory = memory?.lowMemory

        val hasMeasurement = batteryPct != null ||
            isCharging != null ||
            thermalStatus != null ||
            availMemMb != null ||
            totalMemMb != null ||
            lowMemory != null

        return AndroidTelemetrySnapshot(
            batteryPct = batteryPct,
            isCharging = isCharging,
            thermalStatus = thermalStatus,
            thermalLabel = thermalLabel,
            shouldThrottleForThermal = throttle,
            availMemMb = availMemMb,
            totalMemMb = totalMemMb,
            lowMemory = lowMemory,
            provenance = if (hasMeasurement) "measured" else "untested",
        )
    }

    fun shouldThrottleForThermal(): Boolean = snapshot().shouldThrottleForThermal

    companion object {
        const val SCHEMA = "rigmesh.android.telemetry.v1"

        // Matches android.os.PowerManager.THERMAL_STATUS_* constants (API 29+).
        const val THERMAL_STATUS_NONE = 0
        const val THERMAL_STATUS_LIGHT = 1
        const val THERMAL_STATUS_MODERATE = 2
        const val THERMAL_STATUS_SEVERE = 3
        const val THERMAL_STATUS_CRITICAL = 4
        const val THERMAL_STATUS_EMERGENCY = 5
        const val THERMAL_STATUS_SHUTDOWN = 6

        private const val BYTES_PER_MIB = 1024.0 * 1024.0

        fun fromContext(context: Context): AndroidTelemetryProvider =
            AndroidTelemetryProvider(SystemTelemetrySource(context))

        fun thermalLabelFor(thermalStatus: Int?): String = when (thermalStatus) {
            THERMAL_STATUS_NONE -> "none"
            THERMAL_STATUS_LIGHT -> "light"
            THERMAL_STATUS_MODERATE -> "moderate"
            THERMAL_STATUS_SEVERE -> "severe"
            THERMAL_STATUS_CRITICAL -> "critical"
            THERMAL_STATUS_EMERGENCY -> "emergency"
            THERMAL_STATUS_SHUTDOWN -> "shutdown"
            else -> "unknown"
        }

        fun shouldThrottleForThermal(thermalStatus: Int?): Boolean =
            thermalStatus != null && thermalStatus >= THERMAL_STATUS_SEVERE

        private fun bytesToMb(bytes: Long?): Double? {
            if (bytes == null || bytes < 0L) return null
            val mb = bytes.toDouble() / BYTES_PER_MIB
            if (!mb.isFinite()) return null
            return round(mb * 100.0) / 100.0
        }
    }
}
