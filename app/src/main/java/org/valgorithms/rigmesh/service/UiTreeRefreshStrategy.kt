package org.valgorithms.rigmesh.service

import java.util.ArrayDeque

/**
 * Pure JVM helper coordinating Accessibility cache invalidation, node refresh,
 * and atomic snapshot replacement so on-demand UI tree reads reflect live screen
 * state without passive AccessibilityEvent scraping.
 */
object UiTreeRefreshStrategy {

    fun <T : Any> collectFreshNodes(
        maxNodes: Int,
        includeInvisible: Boolean,
        clearCache: () -> Boolean,
        readRoot: () -> T?,
        refreshNode: (T) -> Boolean,
        isVisible: (T) -> Boolean,
        childrenOf: (T) -> List<T>,
        onNodeAccepted: (nodeId: String, node: T, depth: Int) -> Unit,
    ): Pair<T, Map<String, T>>? {
        val cacheCleared = clearCache()

        var root = readRoot() ?: return null
        if (!refreshNode(root)) {
            root = readRoot() ?: return null
            if (!refreshNode(root)) {
                return null
            }
        }

        val clampedMax = maxNodes.coerceIn(10, 500)
        val freshNodes = LinkedHashMap<String, T>()
        val queue = ArrayDeque<Pair<T, Int>>()
        queue.add(root to 0)
        var nextIdx = 0

        while (queue.isNotEmpty() && freshNodes.size < clampedMax) {
            val (node, depth) = queue.removeFirst()
            if (node !== root && !cacheCleared && !refreshNode(node)) {
                continue
            }
            if (!includeInvisible && !isVisible(node)) {
                continue
            }
            val nodeId = "n$nextIdx"
            nextIdx++
            freshNodes[nodeId] = node
            onNodeAccepted(nodeId, node, depth)

            for (child in childrenOf(node)) {
                queue.add(child to (depth + 1))
            }
        }

        return root to freshNodes
    }

    fun <T : Any> performFreshNodeAction(
        nodes: Map<String, T>,
        nodeId: String,
        refreshNode: (T) -> Boolean,
        executeAction: (T) -> Boolean,
        clearCache: () -> Boolean,
    ): Boolean {
        val node = nodes[nodeId] ?: return false
        if (!refreshNode(node)) {
            return false
        }
        val ok = executeAction(node)
        if (ok) {
            clearCache()
        }
        return ok
    }
}
