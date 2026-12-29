package io.elftrace.app.ui

import io.elftrace.app.ui.screens.CfgBlock
import io.elftrace.app.ui.screens.CfgEdge
import io.elftrace.app.ui.screens.CfgEdgeKind
import io.elftrace.app.ui.screens.CfgGraph
import io.elftrace.app.ui.screens.CfgInsn
import io.elftrace.app.ui.screens.CfgMetrics
import io.elftrace.app.ui.screens.CfgOrientation
import io.elftrace.app.ui.screens.NodeLayout
import io.elftrace.app.ui.screens.cfgEdgeRoute
import io.elftrace.app.ui.screens.flowchartPanFor
import io.elftrace.app.ui.screens.layoutCfgGraph
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** The graph drawn in each of its four directions. */
class FlowchartDirectionTest {
    private val metrics = CfgMetrics(
        nodeWidthPx = 250f,
        hGapPx = 44f,
        vGapPx = 32f,
        minLayerGapPx = 32f,
        headerPx = 26f,
        insnRowPx = 14.5f,
        insnGapPx = 1.5f,
        insnPadPx = 4f,
        footerPx = 24f
    )

    private fun block(id: Int, rows: Int) = CfgBlock(id, "B$id", List(rows) { CfgInsn("0x$it", "nop", "") })

    // A condition with a tall and a short arm that join, and a loop back.
    private val graph = CfgGraph(
        "",
        listOf(block(0, 3), block(1, 12), block(2, 1), block(3, 2)),
        listOf(
            CfgEdge(0, 1, CfgEdgeKind.TRUE),
            CfgEdge(0, 2, CfgEdgeKind.FALSE),
            CfgEdge(1, 3, CfgEdgeKind.JUMP),
            CfgEdge(2, 3, CfgEdgeKind.FALLTHROUGH),
            CfgEdge(3, 0, CfgEdgeKind.JUMP)
        )
    )

    private fun layout(orientation: CfgOrientation) =
        layoutCfgGraph(graph, metrics, orientation) { 300f }

    private fun overlap(a: NodeLayout, b: NodeLayout) =
        a.x < b.x + b.width && b.x < a.x + a.width && a.y < b.y + b.height && b.y < a.y + a.height

    @Test
    fun `no blocks overlap in any direction`() {
        for (orientation in CfgOrientation.entries) {
            val nodes = layout(orientation).values.toList()
            for (i in nodes.indices) {
                for (j in i + 1 until nodes.size) {
                    assertTrue(
                        "$orientation: ${nodes[i].block.id} and ${nodes[j].block.id}",
                        !overlap(nodes[i], nodes[j])
                    )
                }
            }
        }
    }

    @Test
    fun `the flow runs from the entry block in the chosen direction`() {
        for (orientation in CfgOrientation.entries) {
            val nodes = layout(orientation)
            val position = { id: Int ->
                val node = nodes.getValue(id)
                val along = if (orientation.vertical) node.y else node.x
                if (orientation.reversed) -along else along
            }
            assertTrue("$orientation", position(0) < position(1))
            assertTrue("$orientation", position(1) < position(3))
            assertEquals("$orientation: one layer", position(1) < position(3), position(2) < position(3))
        }
    }

    @Test
    fun `only the loop is drawn as one, and each edge runs between facing sides`() {
        for (orientation in CfgOrientation.entries) {
            val nodes = layout(orientation)
            for (edge in graph.edges) {
                val from = nodes.getValue(edge.fromId)
                val to = nodes.getValue(edge.toId)
                val route = cfgEdgeRoute(from, to, edge.kind, orientation)
                assertEquals("$orientation ${edge.fromId}->${edge.toId}", edge.fromId == 3, route.back)
                val (exit, entry) = when (orientation) {
                    CfgOrientation.TopDown -> (route.start.y to from.y + from.height) to (route.end.y to to.y)
                    CfgOrientation.BottomUp -> (route.start.y to from.y) to (route.end.y to to.y + to.height)
                    CfgOrientation.LeftRight -> (route.start.x to from.x + from.width) to (route.end.x to to.x)
                    CfgOrientation.RightLeft -> (route.start.x to from.x) to (route.end.x to to.x + to.width)
                }
                assertEquals("$orientation leaves ${edge.fromId}", exit.second, exit.first, 0.01f)
                assertEquals("$orientation enters ${edge.toId}", entry.second, entry.first, 0.01f)
            }
        }
    }

    @Test
    fun `the view opens a third of the way in from where the flow starts`() {
        fun at(orientation: CfgOrientation) = flowchartPanFor(0f, 0f, 10f, 10f, 900f, 600f, 1f, orientation)
        assertEquals(445f to 195f, at(CfgOrientation.TopDown).let { it.x to it.y })
        assertEquals(445f to 395f, at(CfgOrientation.BottomUp).let { it.x to it.y })
        assertEquals(295f to 295f, at(CfgOrientation.LeftRight).let { it.x to it.y })
        assertEquals(595f to 295f, at(CfgOrientation.RightLeft).let { it.x to it.y })
    }

    @Test
    fun `a block taller than the view shows its top`() {
        val pan = flowchartPanFor(0f, 200f, 300f, 2000f, 900f, 600f, 1f)
        assertTrue("top at ${pan.y + 200f}", pan.y + 200f in 0f..60f)
    }
}
