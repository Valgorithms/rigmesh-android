package org.valgorithms.rigmesh.wan

import org.valgorithms.rigmesh.security.AndroidAppPrefs
import org.valgorithms.rigmesh.security.TrustStore

/**
 * Exponential backoff helper for automatic viewer reconnection.
 */
class AutoReconnectBackoff(
    private val delaysMs: List<Long> = listOf(2_000L, 4_000L, 8_000L, 15_000L, 30_000L),
) {
    private var attempt: Int = 0

    init {
        require(delaysMs.isNotEmpty()) { "delaysMs must not be empty" }
    }

    fun nextDelayMs(): Long {
        val idx = attempt.coerceAtMost(delaysMs.lastIndex)
        attempt += 1
        return delaysMs[idx]
    }

    fun attemptCount(): Int = attempt

    fun reset() {
        attempt = 0
    }

    companion object {
        fun resolveTargetPeerId(
            prefs: AndroidAppPrefs,
            trustStore: TrustStore,
            endpoints: Map<String, String>,
        ): String? {
            val candidates = listOf(
                prefs.autoReconnectPeerId.trim(),
                prefs.lastConnectedPeerId.trim(),
            )
            for (candidate in candidates) {
                if (candidate.isEmpty()) continue
                val peer = trustStore.get(candidate) ?: continue
                if (peer.revoked) continue
                val ep = endpoints[candidate]?.trim().orEmpty()
                if (ep.isNotEmpty()) {
                    return candidate
                }
            }
            return null
        }
    }
}
