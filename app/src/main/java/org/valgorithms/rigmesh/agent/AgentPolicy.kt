package org.valgorithms.rigmesh.agent

import org.json.JSONObject
import org.valgorithms.rigmesh.security.AiAutonomyTier
import org.valgorithms.rigmesh.security.TrustedPeer

data class AgentPolicyDecision(
    val allowed: Boolean,
    val reason: String,
    val requiredTier: AiAutonomyTier,
    val requiredScope: String?,
)

/**
 * Policy gate enforcing per-device AI autonomy tiers, Emergency Stop,
 * UI-tree/clipboard opt-ins, and peer capability scopes (with legacy owner-device compatibility).
 */
object AgentPolicy {
    fun requiredTierForOp(op: String, args: JSONObject = JSONObject()): AiAutonomyTier = when (op) {
        "agent_estop" -> if (args.has("stopped") && !args.optBoolean("stopped", true)) {
            AiAutonomyTier.OPERATOR
        } else {
            AiAutonomyTier.OFF
        }
        "agent_info",
        "agent_screenshot",
        "agent_ui_tree",
        "agent_clipboard_get",
        "agent_windows_list",
        "agent_apps_list",
        "agent_file_list",
        "agent_file_read",
        "agent_audio_state",
        "agent_audit_tail",
        "agent_audit_verify",
        -> AiAutonomyTier.OBSERVE

        "agent_ui_action",
        "agent_click",
        "agent_move",
        "agent_drag",
        "agent_scroll",
        "agent_type_text",
        "agent_hotkey",
        "agent_android_nav",
        "agent_clipboard_set",
        "agent_window_focus",
        "agent_launch_app",
        "agent_open_url",
        "agent_keep_awake",
        "agent_file_write",
        "agent_file_delete",
        "agent_audio_control",
        -> AiAutonomyTier.OPERATOR

        "agent_exec" -> if (args.optBoolean("shell", false)) AiAutonomyTier.FULL else AiAutonomyTier.OPERATOR
        else -> AiAutonomyTier.FULL
    }

    fun requiredScopeForOp(op: String, args: JSONObject = JSONObject()): String? = when (op) {
        "agent_estop" -> if (args.has("stopped") && !args.optBoolean("stopped", true)) "control" else null
        "agent_info",
        "agent_windows_list",
        "agent_apps_list",
        "agent_audit_tail",
        "agent_audit_verify",
        -> "observe"
        "agent_screenshot",
        "agent_ui_tree",
        -> "stream_view"
        "agent_click",
        "agent_move",
        "agent_drag",
        "agent_scroll",
        "agent_ui_action",
        "agent_android_nav",
        -> "input_pointer"
        "agent_type_text",
        "agent_hotkey",
        -> "input_keyboard"
        "agent_clipboard_get",
        "agent_clipboard_set",
        -> "input_clipboard"
        "agent_window_focus",
        "agent_launch_app",
        "agent_open_url",
        "agent_keep_awake",
        "agent_exec",
        -> "control"
        "agent_file_list",
        "agent_file_read",
        -> "storage_read"
        "agent_file_write" -> "storage_write"
        "agent_file_delete" -> "storage_delete"
        "agent_audio_state" -> "audio_observe"
        "agent_audio_control" -> "audio_control"
        else -> "control"
    }

    /**
     * Checks exact scope membership first, then applies legacy owner-device compatibility
     * for peers paired under standard LAN scopes (`observe`, `compute`, `stream_view`,
     * `input_pointer`, `input_keyboard`).
     */
    fun peerSatisfiesScope(peer: TrustedPeer, required: String): Boolean {
        val scopes = peer.scopes
        if (scopes.contains(required)) {
            return true
        }
        return when (required) {
            "storage_read",
            "audio_observe",
            -> scopes.contains("observe") && scopes.contains("compute")
            "input_clipboard" -> scopes.contains("observe") && (
                scopes.contains("input_pointer") ||
                    scopes.contains("input_keyboard") ||
                    scopes.contains("compute")
                )
            "control",
            "storage_write",
            "storage_delete",
            "audio_control",
            -> scopes.contains("compute") && (
                scopes.contains("input_pointer") || scopes.contains("input_keyboard")
                )
            else -> false
        }
    }

    fun authorize(
        peer: TrustedPeer?,
        op: String,
        activeTier: AiAutonomyTier,
        emergencyStopped: Boolean,
        uiTreeEnabled: Boolean = false,
        allowClipboard: Boolean = false,
        args: JSONObject = JSONObject(),
    ): AgentPolicyDecision {
        val requiredTier = requiredTierForOp(op, args)
        val requiredScope = requiredScopeForOp(op, args)

        if (peer == null || peer.revoked) {
            return AgentPolicyDecision(false, "Untrusted or revoked peer.", requiredTier, requiredScope)
        }

        // Triggering Emergency Stop (stopped=true or omitted) is always allowed for trusted peers.
        if (op == "agent_estop" && (!args.has("stopped") || args.optBoolean("stopped", true))) {
            return AgentPolicyDecision(true, "Emergency Stop trigger permitted.", AiAutonomyTier.OFF, null)
        }

        if (emergencyStopped) {
            return AgentPolicyDecision(
                false,
                "Emergency stop is active on this device.",
                requiredTier,
                requiredScope,
            )
        }

        if (activeTier.rank < requiredTier.rank) {
            return AgentPolicyDecision(
                false,
                "Denied: $op requires AI autonomy tier '${requiredTier.wireValue}', but device tier is '${activeTier.wireValue}'.",
                requiredTier,
                requiredScope,
            )
        }

        if ((op == "agent_ui_tree" || op == "agent_ui_action") && !uiTreeEnabled) {
            return AgentPolicyDecision(
                false,
                "Denied: Accessibility UI tree access is disabled by device preferences.",
                requiredTier,
                requiredScope,
            )
        }

        if ((op == "agent_clipboard_get" || op == "agent_clipboard_set") && !allowClipboard) {
            return AgentPolicyDecision(
                false,
                "Denied: clipboard access is disabled by device preferences.",
                requiredTier,
                requiredScope,
            )
        }

        if (requiredScope != null && !peerSatisfiesScope(peer, requiredScope)) {
            return AgentPolicyDecision(
                false,
                "Denied: peer is missing required scope '$requiredScope'.",
                requiredTier,
                requiredScope,
            )
        }

        return AgentPolicyDecision(true, "ok", requiredTier, requiredScope)
    }
}
