package org.valgorithms.rigmesh.policy

data class PolicyVerdict(
    val allowed: Boolean,
    val reason: String,
)

data class MobileSharePolicy(
    val minBatteryPercent: Int = 30,
    val allowOnBattery: Boolean = false,
    val pauseOnThermalModerate: Boolean = true,
    val wifiOnly: Boolean = true,
    val listenerEnabled: Boolean = false,
    val enabledScopes: Set<String> = setOf("observe"),
) {
    /**
     * Evaluate whether sharing local Android hardware with the rigmesh pool is safe right now.
     * thermalStatus maps to Android PowerManager.THERMAL_STATUS_* (0=NONE, 1=LIGHT, 2=MODERATE, 3+=SEVERE+).
     */
    fun evaluateSharing(
        batteryPercent: Int,
        isCharging: Boolean,
        thermalStatus: Int,
        onWifi: Boolean,
    ): PolicyVerdict {
        if (!listenerEnabled) {
            return PolicyVerdict(false, "Worker sharing is turned off by default.")
        }
        if (wifiOnly && !onWifi) {
            return PolicyVerdict(false, "Paused: waiting for Wi-Fi connection (mobile data blocked).")
        }
        if (pauseOnThermalModerate && thermalStatus >= THERMAL_STATUS_MODERATE) {
            return PolicyVerdict(false, "Paused: device temperature is moderate/high ($thermalStatus).")
        }
        if (!isCharging && !allowOnBattery) {
            return PolicyVerdict(false, "Paused: device is on battery power (plug in charger or allow battery sharing).")
        }
        if (!isCharging && batteryPercent < minBatteryPercent) {
            return PolicyVerdict(false, "Paused: battery $batteryPercent% is below floor ($minBatteryPercent%).")
        }
        return PolicyVerdict(true, "Eligible to share hardware with paired rigmesh pool.")
    }

    fun hasScope(scope: String): Boolean = enabledScopes.contains(scope)

    companion object {
        const val THERMAL_STATUS_MODERATE = 2
    }
}
