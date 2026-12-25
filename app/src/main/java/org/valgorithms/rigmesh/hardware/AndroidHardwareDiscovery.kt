package org.valgorithms.rigmesh.hardware

import android.app.ActivityManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.BatteryManager
import android.os.Build
import android.os.PowerManager
import org.json.JSONArray
import org.json.JSONObject
import org.valgorithms.rigmesh.policy.MobileSharePolicy
import org.valgorithms.rigmesh.protocol.PrivacySanitizer

data class HardwareSnapshot(
    val cpuCores: Int,
    val abi: String,
    val apiLevel: Int,
    val hasVulkan: Boolean,
    val vulkanVersion: Int?,
    val glesVersion: String?,
    val hasNnapi: Boolean,
    val totalRamBytes: Long?,
    val batteryPercent: Int,
    val isCharging: Boolean,
    val thermalStatus: Int,
    val provenance: String = "measured",
    val onWifi: Boolean = true,
)

object AndroidHardwareDiscovery {
    fun discoverFromSnapshot(snapshot: HardwareSnapshot): JSONObject {
        val devices = JSONArray()
        devices.put(
            JSONObject()
                .put("id", "CPU.0")
                .put("kind", "cpu")
                .put("name", "Android CPU (${snapshot.abi}, ${snapshot.cpuCores} cores)")
                .put("backend", "android-cpu")
                .put("vendor", "android")
                .put("memory_bytes", snapshot.totalRamBytes)
                .put("provenance", snapshot.provenance)
                .put("os_env", "android")
                .put("metadata", JSONObject().put("logical_cores", snapshot.cpuCores).put("abi", snapshot.abi))
        )

        if (snapshot.hasVulkan || snapshot.glesVersion != null) {
            devices.put(
                JSONObject()
                    .put("id", "GPU.0")
                    .put("kind", "igpu")
                    .put("name", if (snapshot.hasVulkan) "Android Vulkan GPU" else "Android OpenGL ES GPU")
                    .put("backend", if (snapshot.hasVulkan) "android-vulkan" else "android-gles")
                    .put("vendor", "android")
                    .put("driver_version", snapshot.vulkanVersion?.toString() ?: snapshot.glesVersion)
                    .put("memory_bytes", snapshot.totalRamBytes)
                    .put("provenance", snapshot.provenance)
                    .put("os_env", "android")
                    .put("metadata", JSONObject().put("vulkan", snapshot.hasVulkan).put("gles", snapshot.glesVersion))
            )
        }

        if (snapshot.hasNnapi) {
            devices.put(
                JSONObject()
                    .put("id", "NPU.0")
                    .put("kind", "npu")
                    .put("name", "Android NNAPI Runtime")
                    .put("backend", "android-nnapi")
                    .put("vendor", "android")
                    .put("driver_version", "api-${snapshot.apiLevel}")
                    .put("memory_bytes", JSONObject.NULL)
                    .put("provenance", snapshot.provenance)
                    .put("os_env", "android")
                    .put("metadata", JSONObject().put("nnapi", true))
            )
        }

        val report = JSONObject()
            .put("schema", "rigmesh.hardware.inventory.v1")
            .put("os_env", "android")
            .put("provenance", snapshot.provenance)
            .put("device_count", devices.length())
            .put("battery_percent", snapshot.batteryPercent)
            .put("is_charging", snapshot.isCharging)
            .put("thermal_status", snapshot.thermalStatus)
            .put("devices", devices)

        return PrivacySanitizer.sanitizeJson(report)
    }

    fun snapshotFromContext(context: Context): HardwareSnapshot {
        val pm = context.packageManager
        val hasVulkan = pm.hasSystemFeature(PackageManager.FEATURE_VULKAN_HARDWARE_LEVEL)
        val vulkanFeature = pm.systemAvailableFeatures.firstOrNull {
            it.name == PackageManager.FEATURE_VULKAN_HARDWARE_VERSION
        }
        val am = context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
        val memInfo = ActivityManager.MemoryInfo()
        val totalRam = if (am != null) {
            am.getMemoryInfo(memInfo)
            memInfo.totalMem
        } else {
            null
        }
        val glesVersion = am?.deviceConfigurationInfo?.glEsVersion

        val batteryIntent = context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        val level = batteryIntent?.getIntExtra(BatteryManager.EXTRA_LEVEL, -1) ?: -1
        val scale = batteryIntent?.getIntExtra(BatteryManager.EXTRA_SCALE, 100) ?: 100
        val batteryPct = if (level >= 0 && scale > 0) (level * 100) / scale else 100
        val status = batteryIntent?.getIntExtra(BatteryManager.EXTRA_STATUS, -1) ?: -1
        val charging = status == BatteryManager.BATTERY_STATUS_CHARGING || status == BatteryManager.BATTERY_STATUS_FULL

        val thermalStatus = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val power = context.getSystemService(Context.POWER_SERVICE) as? PowerManager
            power?.currentThermalStatus ?: 0
        } else {
            0
        }

        return HardwareSnapshot(
            cpuCores = Runtime.getRuntime().availableProcessors(),
            abi = Build.SUPPORTED_ABIS.firstOrNull() ?: "unknown",
            apiLevel = Build.VERSION.SDK_INT,
            hasVulkan = hasVulkan,
            vulkanVersion = vulkanFeature?.version,
            glesVersion = glesVersion,
            hasNnapi = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O_MR1,
            totalRamBytes = totalRam,
            batteryPercent = batteryPct,
            isCharging = charging,
            thermalStatus = thermalStatus,
            provenance = "measured",
            onWifi = isUnmeteredWifi(context),
        )
    }

    fun isUnmeteredWifi(context: Context): Boolean {
        return try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                ?: return false
            val activeNetwork = cm.activeNetwork ?: return false
            val caps = cm.getNetworkCapabilities(activeNetwork) ?: return false
            val hasWifi = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
            val isNotMetered = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
            MobileSharePolicy.isUnmeteredWifiState(hasWifi, isNotMetered)
        } catch (_: Exception) {
            false
        }
    }

    fun discover(context: Context): JSONObject = discoverFromSnapshot(snapshotFromContext(context))
}
