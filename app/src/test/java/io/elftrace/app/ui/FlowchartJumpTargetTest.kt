package io.elftrace.app.ui

import io.elftrace.app.ui.screens.CfgBlock
import io.elftrace.app.ui.screens.CfgGraph
import io.elftrace.app.ui.screens.CfgInsn
import io.elftrace.app.ui.screens.CfgMetrics
import io.elftrace.app.ui.screens.flowchartCalleeTargets
import io.elftrace.app.ui.screens.flowchartJumpTarget
import io.elftrace.app.ui.screens.layoutCfgGraph
import io.elftrace.app.ui.screens.parseCfgText
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class FlowchartJumpTargetTest {

    @Test
    fun `a call with a literal target jumps to it`() {
        assertEquals(0x4010L, flowchartJumpTarget("bl", "#0x4010"))
        assertEquals(0x4010L, flowchartJumpTarget("bl", "0x4010"))
        assertEquals(0x1234L, flowchartJumpTarget("callq", "0x1234"))
    }

    @Test
    fun `a recovered sub name is an address`() {
        assertEquals(0x1a2b0L, flowchartJumpTarget("bl", "sub_1A2B0"))
        assertEquals(0x85b20L, flowchartJumpTarget("b", "sub_85b20"))
    }

    @Test
    fun `an indirect call has nowhere to go`() {
        assertNull(flowchartJumpTarget("blx", "x8"))
        assertNull(flowchartJumpTarget("blr", "x9"))
    }

    @Test
    fun `ordinary instructions are not jumps`() {
        assertNull(flowchartJumpTarget("mov", "w0, #0"))
        assertNull(flowchartJumpTarget("ret", ""))
        // A branch to a local block is a block edge, already chipped in the card.
        assertNull(flowchartJumpTarget("b", "0x4008"))
        assertNull(flowchartJumpTarget("cbz", "x0, 0x4020"))
    }

    private val cardMetrics = CfgMetrics(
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

    @Test
    fun `a tall block reserves the height its card draws`() {
        // Twelve rows is the case where the old 16dp-per-row guess came 150dp
        // short of the 26dp rows the card draws, so Block 0 overlapped Block 1.
        val graph = parseCfgText(tallBranchingFunction())
        val layout = layoutCfgGraph(graph, cardMetrics)

        val top = layout.getValue(0)
        val drawnHeader = 26f
        val drawnPadding = 4f * 2f
        val drawnRows = 12 * 14.5f
        val drawnSpacing = 11 * 1.5f
        val drawnFooter = 24f
        assertEquals(
            drawnHeader + drawnPadding + drawnRows + drawnSpacing + drawnFooter,
            top.height,
            0.01f
        )
    }

    @Test
    fun `each block is as wide as its own line and rows stay centered`() {
        // Per-block widths: a two-row block no longer inherits the width of the
        // graph's longest instruction, and the row is centered on their sum.
        val graph = parseCfgText(tallBranchingFunction())
        val layout = layoutCfgGraph(graph, cardMetrics) { b -> if (b.id == 1) 300f else 200f }

        val left = layout.getValue(1)
        val right = layout.getValue(2)
        assertEquals(300f, left.width, 0.01f)
        assertEquals(200f, right.width, 0.01f)
        assertTrue(
            "side-by-side blocks must not overlap",
            left.x + left.width <= right.x
        )
        assertEquals("the row must be centered on the graph origin", 0f, left.x + right.x + right.width, 0.01f)
    }

    @Test
    fun `consecutive layers keep at least 32dp between them`() {
        val graph = parseCfgText(tallBranchingFunction())
        val layout = layoutCfgGraph(graph, cardMetrics)

        val top = layout.getValue(0)
        val left = layout.getValue(1)
        val right = layout.getValue(2)

        assertTrue(
            "block 0 ends at ${top.y + top.height}, layer 1 starts at ${left.y}",
            top.y + top.height + 32f <= left.y
        )
        assertEquals(left.y, right.y, 0.01f)
        assertTrue(
            "side-by-side blocks must not overlap",
            left.x + left.width <= right.x
        )
    }

    private fun tallBranchingFunction(): String = buildString {
        appendLine("Block 0 (0x1000-0x102c)")
        repeat(11) { appendLine("  0x%04x: nop".format(0x1000 + it * 4)) }
        appendLine("  0x102c: b.eq #0x1040")
        appendLine("[TRUE] branch -> Block 1")
        appendLine("[FALSE] fallthrough to Block 2")
        appendLine()
        appendLine("Block 1 (0x1040-0x1048)")
        appendLine("  0x1040: mov w0, #1")
        appendLine("  0x1044: ret")
        appendLine("[EXIT / RETURN]")
        appendLine()
        appendLine("Block 2 (0x1048-0x1050)")
        appendLine("  0x1048: mov w0, #2")
        appendLine("  0x104c: ret")
        appendLine("[EXIT / RETURN]")
    }

    @Test
    fun `callee targets are the block's distinct call addresses`() {
        val block = CfgBlock(
            id = 0,
            rangeLabel = "0x1000-0x100c",
            instructions = listOf(
                CfgInsn("0x1000", "mov", "w0, #1"),
                CfgInsn("0x1004", "bl", "#0x458410"),
                CfgInsn("0x1008", "bl", "#0x458410"),
                CfgInsn("0x100c", "b", "sub_85b20"),
                CfgInsn("0x1010", "blr", "x8")
            )
        )
        assertEquals(listOf(0x458410L, 0x85b20L), flowchartCalleeTargets(block))
    }

    @Test
    fun `a block with no calls has no callee targets`() {
        val block = CfgBlock(
            id = 0,
            rangeLabel = "0x1000-0x1004",
            instructions = listOf(
                CfgInsn("0x1000", "mov", "w0, #0"),
                CfgInsn("0x1004", "ret", "")
            )
        )
        assertTrue(flowchartCalleeTargets(block).isEmpty())
    }

    @Test
    fun `a call-only block still reserves the footer its chips draw in`() {
        // The call block has no CFG edges, so without the callee chip the
        // layout would drop the footer the card draws when the chips exist.
        val graph = CfgGraph(
            summary = "",
            blocks = listOf(
                CfgBlock(
                    id = 0,
                    rangeLabel = "0x1000-0x1004",
                    instructions = listOf(CfgInsn("0x1000", "bl", "#0x458410"))
                )
            ),
            edges = emptyList()
        )
        val layout = layoutCfgGraph(graph, cardMetrics)

        val drawnHeader = 26f
        val drawnPadding = 4f * 2f
        val drawnRows = 14.5f
        val drawnFooter = 24f
        assertEquals(
            drawnHeader + drawnPadding + drawnRows + drawnFooter,
            layout.getValue(0).height,
            0.01f
        )
    }
}
