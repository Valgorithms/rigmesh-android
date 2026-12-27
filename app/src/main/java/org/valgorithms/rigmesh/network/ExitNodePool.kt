package org.valgorithms.rigmesh.network

import org.valgorithms.rigmesh.protocol.PrivacySanitizer

/**
 * Candidate path to a Rigmesh peer or exit node.
 */
data class ExitCandidate(
    val peerId: String,
    val pathKind: NetworkPathKind,
    val endpointLabel: String = "",
    val priority: Int = 0,
    val onBattery: Boolean = false,
    val onMeteredNetwork: Boolean = false,
    val supportedCiphers: List<CipherSuite> = listOf(CipherSuite.XChaCha20Poly1305),
) {
    val key: String = "$peerId|${pathKind.wireName}"
}

/**
 * Immutable audit record of an active exit/path selection or failover transition.
 */
data class FailoverEvent(
    val fromKey: String?,
    val toKey: String?,
    val reason: String,
    val timestampMs: Long,
)

/**
 * Multi-path and multi-exit failover state machine with EWMA RTT tracking,
 * consecutive-failure circuit breaker, cooldown hysteresis, battery/metered preferences,
 * and deterministic failover history.
 */
class ExitNodePool(
    private val failureThreshold: Int = 3,
    private val circuitCooldownMs: Long = 30_000L,
    private val switchCooldownMs: Long = 10_000L,
    private val ewmaAlpha: Double = 0.25,
    private val rttHysteresisMarginMs: Double = 20.0,
    private val maxHistory: Int = 100,
) {
    private data class CandidateState(
        var candidate: ExitCandidate,
        var ewmaRttMs: Double? = null,
        var consecutiveFailures: Int = 0,
        var circuitOpenUntilMs: Long? = null,
        var successCount: Long = 0L,
        var failureCount: Long = 0L,
    ) {
        fun isCircuitOpen(nowMs: Long): Boolean =
            circuitOpenUntilMs != null && nowMs < circuitOpenUntilMs!!

        fun isHalfOpen(nowMs: Long): Boolean =
            circuitOpenUntilMs != null && nowMs >= circuitOpenUntilMs!!
    }

    private val states = linkedMapOf<String, CandidateState>()
    private val events = ArrayDeque<FailoverEvent>()
    private var activeKey: String? = null
    private var lastSwitchMs: Long? = null
    private var totalFailovers: Int = 0

    init {
        require(failureThreshold > 0) { "failureThreshold must be positive." }
        require(circuitCooldownMs >= 0L) { "circuitCooldownMs must be non-negative." }
        require(switchCooldownMs >= 0L) { "switchCooldownMs must be non-negative." }
        require(ewmaAlpha > 0.0 && ewmaAlpha <= 1.0 && ewmaAlpha.isFinite()) { "ewmaAlpha must be in (0, 1]." }
        require(rttHysteresisMarginMs >= 0.0 && rttHysteresisMarginMs.isFinite()) { "rttHysteresisMarginMs must be non-negative." }
        require(maxHistory > 0) { "maxHistory must be positive." }
    }

    fun register(candidate: ExitCandidate) {
        val existing = states[candidate.key]
        if (existing != null) {
            existing.candidate = candidate
        } else {
            states[candidate.key] = CandidateState(candidate)
        }
    }

    fun remove(peerId: String, pathKind: NetworkPathKind) {
        val key = "$peerId|${pathKind.wireName}"
        states.remove(key)
        if (activeKey == key) {
            activeKey = null
        }
    }

    fun candidates(): List<ExitCandidate> = states.values.map { it.candidate }

    fun activeCandidate(): ExitCandidate? = activeKey?.let { states[it]?.candidate }

    fun ewmaRttMs(peerId: String, pathKind: NetworkPathKind): Double? =
        states["$peerId|${pathKind.wireName}"]?.ewmaRttMs

    fun consecutiveFailures(peerId: String, pathKind: NetworkPathKind): Int =
        states["$peerId|${pathKind.wireName}"]?.consecutiveFailures ?: 0

    fun isCircuitOpen(peerId: String, pathKind: NetworkPathKind, nowMs: Long): Boolean =
        states["$peerId|${pathKind.wireName}"]?.isCircuitOpen(nowMs) ?: false

    fun failoverCount(): Int = totalFailovers

    fun history(): List<FailoverEvent> = events.toList()

    /**
     * Select (or retain) the active exit/path candidate at [nowMs], honoring circuit breakers,
     * battery/metered preferences, EWMA RTT, and switch cooldown hysteresis.
     */
    fun selectActive(
        nowMs: Long,
        preferUnmetered: Boolean = true,
        avoidBatteryExits: Boolean = true,
    ): ExitCandidate? {
        val eligible = states.values.filter { !it.isCircuitOpen(nowMs) }
        if (eligible.isEmpty()) {
            if (activeKey != null) {
                val prev = activeKey
                activeKey = null
                lastSwitchMs = nowMs
                totalFailovers++
                recordEvent(prev, null, "all_candidates_unavailable", nowMs)
            }
            return null
        }

        val comparator = candidateComparator(nowMs, preferUnmetered, avoidBatteryExits)
        val best = eligible.minWith(comparator)

        val currentState = activeKey?.let { states[it] }
        if (currentState == null || currentState.isCircuitOpen(nowMs)) {
            val prev = activeKey
            activeKey = best.candidate.key
            lastSwitchMs = nowMs
            val reason = if (prev == null) "initial_selection" else "active_circuit_open"
            if (prev != null && prev != activeKey) {
                totalFailovers++
            }
            recordEvent(prev, activeKey, reason, nowMs)
            return best.candidate
        }

        if (best.candidate.key == currentState.candidate.key) {
            return currentState.candidate
        }

        // Apply cooldown hysteresis when current active candidate is healthy
        val elapsed = lastSwitchMs?.let { nowMs - it } ?: Long.MAX_VALUE
        if (elapsed < switchCooldownMs) {
            return currentState.candidate
        }

        val tierDiff = tierRank(best, nowMs, preferUnmetered, avoidBatteryExits) -
            tierRank(currentState, nowMs, preferUnmetered, avoidBatteryExits)
        val shouldSwitch = when {
            tierDiff < 0 -> true
            tierDiff > 0 -> false
            else -> {
                val bestRtt = best.ewmaRttMs
                val curRtt = currentState.ewmaRttMs
                bestRtt != null && curRtt != null && (curRtt - bestRtt) >= rttHysteresisMarginMs
            }
        }

        if (shouldSwitch) {
            val prev = activeKey
            activeKey = best.candidate.key
            lastSwitchMs = nowMs
            totalFailovers++
            recordEvent(prev, activeKey, "preferred_candidate_recovery", nowMs)
            return best.candidate
        }

        return currentState.candidate
    }

    /**
     * Record a successful probe or packet exchange with RTT in milliseconds.
     * Closes any half-open circuit breaker and updates the candidate's EWMA RTT.
     */
    fun recordSuccess(
        peerId: String,
        pathKind: NetworkPathKind,
        rttMs: Double,
        nowMs: Long,
    ) {
        require(rttMs >= 0.0 && rttMs.isFinite()) { "RTT must be finite and non-negative: $rttMs." }
        val st = states["$peerId|${pathKind.wireName}"] ?: return
        st.successCount++
        st.consecutiveFailures = 0
        st.circuitOpenUntilMs = null
        st.ewmaRttMs = if (st.ewmaRttMs == null) {
            rttMs
        } else {
            (ewmaAlpha * rttMs) + ((1.0 - ewmaAlpha) * st.ewmaRttMs!!)
        }
        if (activeKey == null) {
            selectActive(nowMs)
        }
    }

    /**
     * Record a transport or exit failure. Trips the circuit breaker once [failureThreshold]
     * consecutive failures occur and immediately fails over if the active candidate tripped.
     */
    fun recordFailure(
        peerId: String,
        pathKind: NetworkPathKind,
        reason: String = "transport_failure",
        nowMs: Long,
        preferUnmetered: Boolean = true,
        avoidBatteryExits: Boolean = true,
    ): ExitCandidate? {
        val key = "$peerId|${pathKind.wireName}"
        val st = states[key] ?: return activeCandidate()
        st.failureCount++
        st.consecutiveFailures++

        if (st.consecutiveFailures >= failureThreshold) {
            st.circuitOpenUntilMs = nowMs + circuitCooldownMs
            if (activeKey == key) {
                val eligible = states.values.filter { !it.isCircuitOpen(nowMs) }
                if (eligible.isEmpty()) {
                    activeKey = null
                    lastSwitchMs = nowMs
                    totalFailovers++
                    recordEvent(key, null, "circuit_open:$reason", nowMs)
                    return null
                }
                val next = eligible.minWith(candidateComparator(nowMs, preferUnmetered, avoidBatteryExits))
                activeKey = next.candidate.key
                lastSwitchMs = nowMs
                totalFailovers++
                recordEvent(key, activeKey, "circuit_open:$reason", nowMs)
                return next.candidate
            }
        }
        return activeCandidate()
    }

    private fun candidateComparator(
        nowMs: Long,
        preferUnmetered: Boolean,
        avoidBatteryExits: Boolean,
    ): Comparator<CandidateState> = Comparator { a, b ->
        val tierCmp = tierRank(a, nowMs, preferUnmetered, avoidBatteryExits)
            .compareTo(tierRank(b, nowMs, preferUnmetered, avoidBatteryExits))
        if (tierCmp != 0) return@Comparator tierCmp

        val rttA = a.ewmaRttMs ?: DEFAULT_UNKNOWN_RTT_MS
        val rttB = b.ewmaRttMs ?: DEFAULT_UNKNOWN_RTT_MS
        val rttCmp = rttA.compareTo(rttB)
        if (rttCmp != 0) return@Comparator rttCmp

        a.candidate.key.compareTo(b.candidate.key)
    }

    private fun tierRank(
        st: CandidateState,
        nowMs: Long,
        preferUnmetered: Boolean,
        avoidBatteryExits: Boolean,
    ): Int {
        var rank = 0
        if (st.isHalfOpen(nowMs)) rank += 10_000
        if (avoidBatteryExits && st.candidate.onBattery) rank += 2_000
        if (preferUnmetered && st.candidate.onMeteredNetwork) rank += 1_000
        rank += st.candidate.priority.coerceIn(0, 99) * 10
        rank += pathPreferenceOrder(st.candidate.pathKind)
        return rank
    }

    private fun pathPreferenceOrder(kind: NetworkPathKind): Int = when (kind) {
        NetworkPathKind.DirectLanTcp -> 0
        NetworkPathKind.DirectWanUdp -> 1
        NetworkPathKind.DirectWanTcp -> 2
        NetworkPathKind.TlsTcp -> 3
        NetworkPathKind.BlindRelayTcp -> 4
        NetworkPathKind.BlindRelayTls -> 5
        NetworkPathKind.BluetoothPan -> 6
        NetworkPathKind.BluetoothRfcomm -> 7
    }

    private fun recordEvent(fromKey: String?, toKey: String?, reason: String, nowMs: Long) {
        if (events.size >= maxHistory) {
            events.removeFirst()
        }
        events.addLast(FailoverEvent(fromKey, toKey, PrivacySanitizer.sanitizeString(reason), nowMs))
    }

    companion object {
        private const val DEFAULT_UNKNOWN_RTT_MS = 100.0
    }
}
