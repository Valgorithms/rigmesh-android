package org.valgorithms.rigmesh.protocol

import org.json.JSONArray
import org.json.JSONObject

object PrivacySanitizer {
    const val REDACTED = "[REDACTED]"

    private val sensitiveKeyFragments = listOf(
        "token", "secret", "password", "passwd", "api_key", "apikey",
        "private_key", "webhook", "authorization", "ssid", "bssid",
        "wifi_name", "network_name", "mac_address", "mac",
        "bdaddr", "bt_addr", "bluetooth_addr", "ip_address",
        "ipv4", "ipv6", "hostname", "host_name", "computer_name",
        "username", "user_name",
    )

    private val exactSensitiveKeys = setOf("ip", "mac", "address", "host")
    private val macRegex = Regex("\\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\\b")
    private val ipv4Regex = Regex("\\b(?:(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\b")
    private val ipv6Regex = Regex(
        "(?<![0-9A-Za-z:])(?:" +
            "(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}|" +
            "(?:[0-9A-Fa-f]{1,4}:){1,7}:|" +
            "(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}|" +
            "(?:[0-9A-Fa-f]{1,4}:){1,5}(?::[0-9A-Fa-f]{1,4}){1,2}|" +
            "(?:[0-9A-Fa-f]{1,4}:){1,4}(?::[0-9A-Fa-f]{1,4}){1,3}|" +
            "(?:[0-9A-Fa-f]{1,4}:){1,3}(?::[0-9A-Fa-f]{1,4}){1,4}|" +
            "(?:[0-9A-Fa-f]{1,4}:){1,2}(?::[0-9A-Fa-f]{1,4}){1,5}|" +
            "[0-9A-Fa-f]{1,4}:(?::[0-9A-Fa-f]{1,4}){1,6}|" +
            "::(?:ffff(?::0{1,4})?:)?(?:(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)|" +
            ":(?:(?::[0-9A-Fa-f]{1,4}){1,7}|:)" +
            ")(?:%[A-Za-z0-9_.-]+)?(?![0-9A-Za-z:])"
    )
    private val winUserBsRegex = Regex("(?i)([A-Z]:\\\\Users\\\\)[^\\\\/\\s\"']+")
    private val winUserFsRegex = Regex("(?i)([A-Z]:/Users/)[^/\\s\"']+")
    private val posixUserRegex = Regex("(/(?:home|Users)/)[^/\\s\"']+")
    private val androidUserRegex = Regex("(/data/user/\\d+/)[^/\\s\"']+")
    private val androidStorageRegex = Regex("(/storage/emulated/)\\d+")

    fun isSensitiveKey(key: String): Boolean {
        val lower = key.trim().lowercase()
        if (lower in exactSensitiveKeys) return true
        return sensitiveKeyFragments.any { lower.contains(it) }
    }

    fun sanitizeString(input: String): String {
        var text = input
        text = macRegex.replace(text, "[REDACTED_MAC]")
        text = ipv6Regex.replace(text, "[REDACTED_IP]")
        text = ipv4Regex.replace(text, "[REDACTED_IP]")
        text = winUserBsRegex.replace(text, "$1[REDACTED_USER]")
        text = winUserFsRegex.replace(text, "$1[REDACTED_USER]")
        text = posixUserRegex.replace(text, "$1[REDACTED_USER]")
        text = androidUserRegex.replace(text, "$1[REDACTED_USER]")
        text = androidStorageRegex.replace(text, "$1[REDACTED_USER]")
        return text
    }

    fun sanitizeJson(obj: JSONObject): JSONObject {
        val out = JSONObject()
        val keys = obj.keys()
        while (keys.hasNext()) {
            val k = keys.next()
            if (isSensitiveKey(k)) {
                out.put(k, REDACTED)
            } else {
                out.put(k, sanitizeValue(obj.get(k)))
            }
        }
        return out
    }

    private fun sanitizeValue(value: Any?): Any? {
        return when (value) {
            is JSONObject -> sanitizeJson(value)
            is JSONArray -> {
                val arr = JSONArray()
                for (i in 0 until value.length()) {
                    arr.put(sanitizeValue(value.get(i)))
                }
                arr
            }
            is String -> sanitizeString(value)
            else -> value
        }
    }
}
