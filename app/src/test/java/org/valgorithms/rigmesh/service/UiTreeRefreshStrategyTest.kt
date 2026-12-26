package org.valgorithms.rigmesh.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class UiTreeRefreshStrategyTest {

    private data class FakeNode(
        val name: String,
        var visible: Boolean = true,
        var alive: Boolean = true,
        val children: List<FakeNode> = emptyList(),
        var refreshCount: Int = 0,
    )

    @Test
    fun collectFreshNodesWhenCacheClearedRefreshesRootAndSkipsRedundantChildRefresh() {
        val childA = FakeNode("childA")
        val childB = FakeNode("childB", visible = false)
        val root = FakeNode("root", children = listOf(childA, childB))
        var clearCalls = 0
        val accepted = mutableListOf<String>()

        val result = UiTreeRefreshStrategy.collectFreshNodes(
            maxNodes = 50,
            includeInvisible = false,
            clearCache = {
                clearCalls++
                true
            },
            readRoot = { root },
            refreshNode = { node ->
                node.refreshCount++
                node.alive
            },
            isVisible = { it.visible },
            childrenOf = { it.children },
            onNodeAccepted = { id, node, depth -> accepted.add("$id:${node.name}@$depth") },
        )

        assertNotNull(result)
        assertEquals(1, clearCalls)
        assertEquals(1, root.refreshCount)
        assertEquals(0, childA.refreshCount)
        assertEquals(listOf("n0:root@0", "n1:childA@1"), accepted)
        assertEquals(setOf("n0", "n1"), result!!.second.keys)
    }

    @Test
    fun collectFreshNodesFallbackRefreshesEachNodeAndDropsDetached() {
        val detached = FakeNode("detached", alive = false)
        val live = FakeNode("live", alive = true)
        val root = FakeNode("root", children = listOf(detached, live))
        val accepted = mutableListOf<String>()

        val result = UiTreeRefreshStrategy.collectFreshNodes(
            maxNodes = 50,
            includeInvisible = false,
            clearCache = { false },
            readRoot = { root },
            refreshNode = { node ->
                node.refreshCount++
                node.alive
            },
            isVisible = { it.visible },
            childrenOf = { it.children },
            onNodeAccepted = { id, node, _ -> accepted.add("$id:${node.name}") },
        )

        assertNotNull(result)
        assertEquals(1, root.refreshCount)
        assertEquals(1, detached.refreshCount)
        assertEquals(1, live.refreshCount)
        assertEquals(listOf("n0:root", "n1:live"), accepted)
        assertEquals(live, result!!.second["n1"])
    }

    @Test
    fun collectFreshNodesRetriesRootOnceAndReturnsNullIfStillStale() {
        val staleRoot = FakeNode("stale", alive = false)
        val freshRoot = FakeNode("fresh", alive = true)
        var reads = 0

        val recovered = UiTreeRefreshStrategy.collectFreshNodes(
            maxNodes = 50,
            includeInvisible = false,
            clearCache = { false },
            readRoot = {
                reads++
                if (reads == 1) staleRoot else freshRoot
            },
            refreshNode = { it.alive },
            isVisible = { it.visible },
            childrenOf = { it.children },
            onNodeAccepted = { _, _, _ -> },
        )
        assertNotNull(recovered)
        assertEquals(freshRoot, recovered!!.first)
        assertEquals(2, reads)

        val stillStale = UiTreeRefreshStrategy.collectFreshNodes(
            maxNodes = 50,
            includeInvisible = false,
            clearCache = { false },
            readRoot = { staleRoot },
            refreshNode = { it.alive },
            isVisible = { it.visible },
            childrenOf = { it.children },
            onNodeAccepted = { _, _, _ -> },
        )
        assertNull(stillStale)
    }

    @Test
    fun performFreshNodeActionRejectsDetachedAndClearsCacheOnSuccess() {
        val detached = FakeNode("detached", alive = false)
        val live = FakeNode("live", alive = true)
        val map = mapOf("n0" to detached, "n1" to live)
        var executed = 0
        var cleared = 0

        val detachedOk = UiTreeRefreshStrategy.performFreshNodeAction(
            nodes = map,
            nodeId = "n0",
            refreshNode = { it.alive },
            executeAction = {
                executed++
                true
            },
            clearCache = {
                cleared++
                true
            },
        )
        assertFalse(detachedOk)
        assertEquals(0, executed)
        assertEquals(0, cleared)

        val liveFail = UiTreeRefreshStrategy.performFreshNodeAction(
            nodes = map,
            nodeId = "n1",
            refreshNode = { it.alive },
            executeAction = { false },
            clearCache = {
                cleared++
                true
            },
        )
        assertFalse(liveFail)
        assertEquals(0, cleared)

        val liveOk = UiTreeRefreshStrategy.performFreshNodeAction(
            nodes = map,
            nodeId = "n1",
            refreshNode = { it.alive },
            executeAction = {
                executed++
                true
            },
            clearCache = {
                cleared++
                true
            },
        )
        assertTrue(liveOk)
        assertEquals(1, executed)
        assertEquals(1, cleared)
    }
}
