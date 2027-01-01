package io.elftrace.app.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.VectorConverter
import androidx.compose.animation.core.animate
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.gestures.detectTransformGestures
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.Undo
import androidx.compose.material.icons.automirrored.rounded.ArrowForward
import androidx.compose.material.icons.automirrored.rounded.OpenInNew
import androidx.compose.material.icons.filled.AccountTree
import androidx.compose.material.icons.filled.ArrowDownward
import androidx.compose.material.icons.filled.ArrowUpward
import androidx.compose.material.icons.filled.Bolt
import androidx.compose.material.icons.filled.Build
import androidx.compose.material.icons.filled.CallSplit
import androidx.compose.material.icons.filled.CenterFocusStrong
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Code
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.SaveAlt
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import io.elftrace.app.core.Clipboard
import io.elftrace.app.core.Messages
import io.elftrace.app.core.models.XRefItem
import io.elftrace.app.ui.OnKeyCommand
import io.elftrace.app.ui.copyText
import io.elftrace.app.ui.theme.*
import io.elftrace.app.ui.theme.LocalCodeFontFamily
import io.elftrace.app.viewmodel.ELFTraceViewModel
import io.elftrace.app.viewmodel.KeyCommand
import io.elftrace.app.viewmodel.Screen
import kotlin.math.atan2
import kotlin.math.cos
import kotlin.math.max
import kotlin.math.roundToInt
import kotlin.math.sin
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

internal enum class CfgEdgeKind { TRUE, FALSE, JUMP, FALLTHROUGH }

internal data class CfgEdge(
    val fromId: Int,
    val toId: Int,
    val kind: CfgEdgeKind
)

internal data class CfgInsn(
    val addr: String,
    val mnemonic: String,
    val operands: String
) {
    // / Numeric address of [addr] (`0x00001000`), or 0 when the text had none.
    val address: Long get() = addr.removePrefix("0x").toLongOrNull(16) ?: 0L
}

internal data class CfgBlock(
    val id: Int,
    val rangeLabel: String,
    val instructions: List<CfgInsn>,
    val isExit: Boolean = false,
    // / What the exit hands back, read by the native side from the register that
    // / feeds w0/x0 (`; returns 0 (false / NULL)` in the text). Null when the
    // / value cannot be named.
    val returnHint: String? = null
)

internal data class CfgGraph(
    val summary: String,
    val blocks: List<CfgBlock>,
    val edges: List<CfgEdge>
)

// / Parsed CFG together with its laid-out nodes: one off-thread result, so the
// / tab never parses twice or shows nodes at a stale width. [forText] says which
// / text it was built from, so the tab can tell "still parsing" from "empty".
private data class CfgView(
    val forText: String,
    val orientation: CfgOrientation,
    val graph: CfgGraph,
    val layouts: Map<Int, NodeLayout>
)

// / Width a single block needs to fit its own longest instruction line. Sizing
// / every block by the widest line in the whole graph stretched short blocks (a
// / two-row entry block ran to 380dp with a wide empty void on the right), so the
// / width is per block. Monospace 11sp advance is ~6.7dp/char; the addr column is
// / a fixed 80dp and the mnemonic column is the block's widest mnemonic plus an
// / 8dp gap, so the operands sit right after the mnemonic instead of behind a
// / fixed void. The 24dp margin absorbs the card's horizontal padding and border.
private fun nodeWidthFor(block: CfgBlock, textScale: Float): Float {
    val maxOperandChars = block.instructions.maxOfOrNull { it.operands.length } ?: 0
    val maxMnemonicChars = block.instructions.maxOfOrNull { it.mnemonic.length } ?: 0
    // The return hint sits on the block's `ret` line, whose operand column is
    // usually empty, so the hint — not the operands — sets the width there.
    val maxHintChars = block.returnHint
        ?.let { it.length + RETURN_HINT_PREFIX.length } ?: 0
    // Text grows with the font scale; the gap and the card's padding do not.
    val textDp = (ADDRESS_WIDTH_DP + (maxMnemonicChars + maxOf(maxOperandChars, maxHintChars)) * 6.9f) * textScale
    val contentDp = textDp + MNEMONIC_GAP_DP + 16f + 24f
    return contentDp.coerceIn(MIN_NODE_WIDTH_DP, MAX_NODE_WIDTH_DP * textScale)
}

private const val MIN_NODE_WIDTH_DP = 200f
private const val MAX_NODE_WIDTH_DP = 380f
private const val ADDRESS_WIDTH_DP = 80f

// / Gap between the mnemonic column and its operands, in dp.
private const val MNEMONIC_GAP_DP = 8f

private const val RETURN_HINT_PREFIX = "; returns "

/**
 * Where a tap on an instruction should go, when it should go anywhere but the
 * patch dialog: the callee of a call, or a `sub_XXXXXXXX` name in the operands.
 * Null means the row is not a jump (a computed call target, an indirect branch).
 */
internal fun flowchartJumpTarget(mnemonic: String, operands: String): Long? {
    val m = mnemonic.trim().lowercase()
    val first = operands.substringBefore(',').trim()
    if (m in CALL_MNEMONICS) {
        parseFlowchartAddress(first)?.let { return it }
    }
    // A recovered name is an address in disguise; it shows up in a `bl` without
    // a numeric operand, and in a tail call (`b sub_1A2B0`).
    return SUB_NAME_REGEX.find(operands)?.groupValues?.get(1)?.toLongOrNull(16)?.takeIf { it != 0L }
}

private val CALL_MNEMONICS = setOf("bl", "blx", "call", "callq")
private val SUB_NAME_REGEX = Regex("""\bsub_([0-9a-fA-F]{4,})\b""")

/** `#0x4010` / `0x4010` / `#4196` as an address; null when the operand is a register. */
private fun parseFlowchartAddress(operand: String): Long? {
    val text = operand.trim().trimStart('#').trim()
    if (text.startsWith("0x", ignoreCase = true)) {
        return text.substring(2).toLongOrNull(16)?.takeIf { it != 0L }
    }
    return null
}

// / Call targets in [block], first-seen order, duplicates dropped: the footer
// / shows one chip per distinct callee.
internal fun flowchartCalleeTargets(block: CfgBlock): List<Long> =
    block.instructions
        .mapNotNull { flowchartJumpTarget(it.mnemonic, it.operands) }
        .distinct()

// / Pan that puts a block's center on the point the tab opens at (a third of
// / the way in from the side the flow starts, centered the other way) at [scale].
// / Used both when the canvas draws itself for the first time and when a block
// / is centered on demand, so an untouched view and a reset one land in the same
// / place.
internal fun flowchartPanFor(
    x: Float,
    y: Float,
    width: Float,
    height: Float,
    viewportWidth: Float,
    viewportHeight: Float,
    scale: Float,
    orientation: CfgOrientation = CfgOrientation.TopDown
): Offset {
    val along = if (orientation.reversed) 2f / 3f else 1f / 3f
    val across = 0.5f
    val pan = Offset(
        x = viewportWidth * (if (orientation.vertical) across else along) - (x + width / 2f) * scale,
        y = viewportHeight * (if (orientation.vertical) along else across) - (y + height / 2f) * scale
    )
    // A block too tall for that keeps its first instructions in view.
    return pan.copy(y = maxOf(pan.y, viewportHeight * TOP_MARGIN - y * scale))
}

private const val TOP_MARGIN = 0.03f

internal data class NodeLayout(
    val block: CfgBlock,
    val x: Float,
    val y: Float,
    val width: Float,
    val height: Float,
    /** How far the block is from the entry block, in layers. */
    val layer: Int = 0
)

// Sizes the block cards draw at, in dp. The graph layout predicts each block's
// height from these same numbers, so what it reserves is what the card occupies.
private val CfgHeaderHeight = 26.dp
private val CfgInsnRowHeight = 16.dp
private val CfgInsnSpacing = 1.5.dp
private val CfgInsnPaddingV = 4.dp
private val CfgFooterHeight = 24.dp
private val CfgMinLayerGap = 32.dp

// / Pixel sizes shared by the layout and the cards it places.
// /
// / The layout used to guess 16dp instruction rows while the card drew them at
// / 26dp, so a block with a dozen instructions was 150dp taller than reserved and
// / ran over the layer below, covering its footer labels and the arrows into it.
internal data class CfgMetrics(
    val nodeWidthPx: Float,
    val hGapPx: Float,
    val vGapPx: Float,
    val minLayerGapPx: Float,
    val headerPx: Float,
    val insnRowPx: Float,
    val insnGapPx: Float,
    val insnPadPx: Float,
    val footerPx: Float
) {
    // / Height of a block drawn with [insnCount] instructions and, when
    // / [hasFooter], a footer row.
    fun blockHeight(insnCount: Int, hasFooter: Boolean): Float {
        val rows = max(0, insnCount)
        val body = insnPadPx * 2f +
            rows * insnRowPx +
            if (rows > 1) (rows - 1) * insnGapPx else 0f
        return headerPx + body + if (hasFooter) footerPx else 0f
    }
}

// / Card heights in dp, grown with the system font scale so a large-text setting
// / makes the rows taller instead of clipping them. The layout is given the same
// / figures, so a scaled block still reserves exactly what it draws.
private data class CfgCardDims(
    val header: Dp,
    val insnRow: Dp,
    val footer: Dp
)

private fun cardDimsFor(fontScale: Float): CfgCardDims = CfgCardDims(
    header = maxOf(CfgHeaderHeight, (15.4f * fontScale).dp + 10.dp),
    // 14.5dp at the default scale: a 10sp monospace line is ~12.8dp, so the row
    // is the tight line-height rather than a stretched box.
    insnRow = maxOf(CfgInsnRowHeight, (12f * fontScale).dp + 2.5.dp),
    footer = maxOf(CfgFooterHeight, (13.3f * fontScale).dp + 8.dp)
)

internal fun parseCfgText(text: String): CfgGraph {
    if (text.isBlank()) return CfgGraph("", emptyList(), emptyList())

    val lines = text.lines()
    val summaryLines = mutableListOf<String>()
    val blocks = mutableListOf<CfgBlock>()
    val edges = mutableListOf<CfgEdge>()

    var curId: Int? = null
    var curRange = ""
    var curInsns = mutableListOf<CfgInsn>()
    var curExit = false
    var curHint: String? = null

    val blockHeaderRegex = Regex("""^Block\s+(\d+)\s*\(([^)]+)\)""")
    val insnRegex = Regex("""^\s*(0x[0-9a-fA-F]+):\s+(\S+)(?:\s+(.*))?$""")
    val trueRegex = Regex("""\[TRUE\]\s+branch\s*->\s*Block\s+(\d+)""")
    val falseRegex = Regex("""\[FALSE\]\s+fallthrough\s+to\s+Block\s+(\d+)""")
    val jumpRegex = Regex("""\(jump\s*->\s*Block\s+(\d+)\)""")
    val fallRegex = Regex("""\(fallthrough\s+to\s+Block\s+(\d+)\)""")
    val returnHintRegex = Regex("""^;\s*returns\s+(.+)$""")

    fun flushBlock() {
        val id = curId ?: return
        blocks.add(CfgBlock(id, curRange, curInsns.toList(), curExit, curHint))
        curId = null
        curRange = ""
        curInsns = mutableListOf()
        curExit = false
        curHint = null
    }

    for (line in lines) {
        val trimmed = line.trim()
        if (curId == null && (trimmed.startsWith("//") || trimmed.startsWith("/*"))) {
            summaryLines.add(
                trimmed
                    .removePrefix("//")
                    .removePrefix("/*")
                    .removeSuffix("*/")
                    .trim()
            )
            continue
        }

        val bh = blockHeaderRegex.find(trimmed)
        if (bh != null) {
            flushBlock()
            curId = bh.groupValues[1].toIntOrNull()
            curRange = bh.groupValues[2]
            continue
        }

        val id = curId ?: continue

        val insnMatch = insnRegex.find(line)
        if (insnMatch != null) {
            curInsns.add(
                CfgInsn(
                    addr = insnMatch.groupValues[1],
                    mnemonic = insnMatch.groupValues[2],
                    operands = insnMatch.groupValues[3].trim()
                )
            )
            continue
        }

        val trueMatch = trueRegex.find(trimmed)
        if (trueMatch != null) {
            trueMatch.groupValues[1].toIntOrNull()?.let { to ->
                edges.add(CfgEdge(id, to, CfgEdgeKind.TRUE))
            }
            continue
        }
        val falseMatch = falseRegex.find(trimmed)
        if (falseMatch != null) {
            falseMatch.groupValues[1].toIntOrNull()?.let { to ->
                edges.add(CfgEdge(id, to, CfgEdgeKind.FALSE))
            }
            continue
        }
        val jumpMatch = jumpRegex.find(trimmed)
        if (jumpMatch != null) {
            jumpMatch.groupValues[1].toIntOrNull()?.let { to ->
                edges.add(CfgEdge(id, to, CfgEdgeKind.JUMP))
            }
            continue
        }
        val fallMatch = fallRegex.find(trimmed)
        if (fallMatch != null) {
            fallMatch.groupValues[1].toIntOrNull()?.let { to ->
                edges.add(CfgEdge(id, to, CfgEdgeKind.FALLTHROUGH))
            }
            continue
        }
        if (trimmed.contains("[EXIT / RETURN]")) {
            curExit = true
            continue
        }
        val hintMatch = returnHintRegex.find(trimmed)
        if (hintMatch != null) {
            curHint = hintMatch.groupValues[1].trim()
        }
    }
    flushBlock()

    val cleanSummary = summaryLines
        .filterNot { it.startsWith("CONTROL FLOW GRAPH:", ignoreCase = true) }
        .joinToString(" • ")
    return CfgGraph(
        summary = cleanSummary,
        blocks = blocks,
        edges = edges
    )
}

// / How the graph is drawn: layers top-to-bottom or left-to-right, read forwards
// / or reversed. Only the layout changes; edges still connect the same blocks.
internal enum class CfgOrientation(val vertical: Boolean, val reversed: Boolean) {
    TopDown(true, false),
    BottomUp(true, true),
    LeftRight(false, false),
    RightLeft(false, true);

    val label: String
        get() = when (this) {
            TopDown -> "Top → Bottom"
            BottomUp -> "Bottom → Top"
            LeftRight -> "Left → Right"
            RightLeft -> "Right → Left"
        }
}

// / Places every block. Each block is as wide as its own longest instruction line
// / ([widthPx]), so short blocks stay narrow and long ones fit their operands; a
// / row is centered on the graph origin using those individual widths.
// /
// / [orientation] turns the same layered layout: vertical modes stack layers on
// / y and spread a layer on x (the historical shape), horizontal modes swap the
// / two axes, and reversed modes mirror the flow so the entry can sit at the
// / bottom or on the right.
internal fun layoutCfgGraph(
    graph: CfgGraph,
    metrics: CfgMetrics,
    orientation: CfgOrientation = CfgOrientation.TopDown,
    widthPx: (CfgBlock) -> Float = { metrics.nodeWidthPx }
): Map<Int, NodeLayout> {
    if (graph.blocks.isEmpty()) return emptyMap()

    val hGapPx = metrics.hGapPx

    val blockMap = graph.blocks.associateBy { it.id }
    val adj = mutableMapOf<Int, MutableList<Int>>()
    for (e in graph.edges) {
        adj.getOrPut(e.fromId) { mutableListOf() }.add(e.toId)
    }

    // BFS level assignment from Block 0 (or first block)
    val startId = if (blockMap.containsKey(0)) 0 else graph.blocks.first().id
    val level = mutableMapOf<Int, Int>()
    val queue = ArrayDeque<Int>()
    level[startId] = 0
    queue.add(startId)

    while (queue.isNotEmpty()) {
        val u = queue.removeFirst()
        val uLvl = level[u] ?: 0
        for (v in adj[u].orEmpty()) {
            if (blockMap.containsKey(v) && !level.containsKey(v)) {
                level[v] = uLvl + 1
                queue.add(v)
            }
        }
    }

    // Any disconnected blocks
    var maxLvl = level.values.maxOrNull() ?: 0
    for (b in graph.blocks) {
        if (!level.containsKey(b.id)) {
            maxLvl += 1
            level[b.id] = maxLvl
        }
    }

    val layers = graph.blocks.groupBy { level[it.id] ?: 0 }
        .toList()
        .sortedBy { it.first }
        .let { if (orientation.reversed) it.asReversed() else it }

    // Every block reserves a footer. An exit badge, branch chips or callee chips
    // fill it, and reserving it unconditionally means the card can never draw
    // taller than its measured height and overlap the layer below.
    fun blockHeight(b: CfgBlock): Float =
        metrics.blockHeight(b.instructions.size, hasFooter = true)

    // "Along" is the direction control flows in, "across" the one a layer
    // spreads in: y and x when the graph runs vertically, x and y when not.
    val result = mutableMapOf<Int, NodeLayout>()
    val vertical = orientation.vertical
    val minGap = maxOf(metrics.vGapPx, metrics.minLayerGapPx)
    // Sideways, the gap holds curves between cards' short sides.
    val layerGap = if (vertical) minGap else maxOf(minGap, hGapPx)
    var along = 40f

    for ((depthOfLayer, rowBlocks) in layers) {
        val row = rowBlocks.sortedBy { it.id }
        val widths = row.map(widthPx)
        val heights = row.map(::blockHeight)
        val spread = if (vertical) widths else heights
        var across = -(spread.sum() + (row.size - 1) * hGapPx) / 2f
        for ((index, b) in row.withIndex()) {
            result[b.id] = if (vertical) {
                NodeLayout(b, across, along, widths[index], heights[index], depthOfLayer)
            } else {
                NodeLayout(b, along, across, widths[index], heights[index], depthOfLayer)
            }
            across += spread[index] + hGapPx
        }
        along += (if (vertical) heights else widths).max() + layerGap
    }

    return result
}

/** One edge as a cubic curve; [back] marks a loop, routed around the side. */
internal data class CfgRoute(
    val start: Offset,
    val control1: Offset,
    val control2: Offset,
    val end: Offset,
    val back: Boolean
)

/** The curve from [from] to [to] in a graph that runs in [orientation]. */
internal fun cfgEdgeRoute(
    from: NodeLayout,
    to: NodeLayout,
    kind: CfgEdgeKind,
    orientation: CfgOrientation
): CfgRoute {
    // Worked out with the flow going toward larger values, then turned.
    val vertical = orientation.vertical
    val sign = if (orientation.reversed) -1f else 1f
    fun acrossStart(n: NodeLayout) = if (vertical) n.x else n.y
    fun acrossSize(n: NodeLayout) = if (vertical) n.width else n.height
    fun alongStart(n: NodeLayout) = if (vertical) n.y else n.x
    fun alongSize(n: NodeLayout) = if (vertical) n.height else n.width
    fun entrySide(n: NodeLayout) = if (sign > 0) alongStart(n) else -(alongStart(n) + alongSize(n))
    fun exitSide(n: NodeLayout) = if (sign > 0) alongStart(n) + alongSize(n) else -alongStart(n)
    fun point(across: Float, flow: Float) =
        if (vertical) Offset(across, flow * sign) else Offset(flow * sign, across)

    val fromCenter = acrossStart(from) + acrossSize(from) / 2f
    val toCenter = acrossStart(to) + acrossSize(to) / 2f
    // The two branches of a condition leave from different points.
    val branch = kind == CfgEdgeKind.TRUE || kind == CfgEdgeKind.FALSE
    val startAcross = when {
        branch && toCenter < fromCenter -> acrossStart(from) + acrossSize(from) * 0.3f
        branch && toCenter > fromCenter -> acrossStart(from) + acrossSize(from) * 0.7f
        else -> fromCenter
    }
    val startFlow = exitSide(from)
    val endFlow = entrySide(to)
    val start = point(startAcross, startFlow)
    val end = point(toCenter, endFlow)

    return if (to.layer <= from.layer) {
        val side = maxOf(acrossStart(from) + acrossSize(from), acrossStart(to) + acrossSize(to)) + 48f
        CfgRoute(start, point(side, startFlow + 40f), point(side, endFlow - 40f), end, back = true)
    } else {
        val middle = (startFlow + endFlow) / 2f
        CfgRoute(start, point(startAcross, middle), point(toCenter, middle), end, back = false)
    }
}

@Composable
fun FlowchartScreen(viewModel: ELFTraceViewModel) {
    val context = LocalContext.current
    val colors = LocalELFTraceColors.current
    val clipboardManager = LocalClipboardManager.current
    val flowchartText by viewModel.flowchartText.collectAsState()
    val symbolName by viewModel.selectedSymbolName.collectAsState()
    val currentAddr by viewModel.currentAddress.collectAsState()
    // Built on demand, like the C text: the CFG is only parsed when this tab is up.
    val codeRevision by viewModel.codeRevision.collectAsState()
    // Also keyed on "no text yet": a request whose address moved under it used to
    // leave the tab blank until it was closed and opened again.
    LaunchedEffect(currentAddr, codeRevision, flowchartText.isEmpty()) {
        viewModel.requestFlowchart()
    }

    val displayTitle = remember(symbolName, currentAddr) {
        symbolName.ifEmpty { "sub_%08X".format(currentAddr) }
    }
    // Symbol names for the callee chips' labels.
    val elfInfo by viewModel.elfInfo.collectAsState()

    val density = LocalDensity.current
    val cardDims = cardDimsFor(density.fontScale)
    val textScale = density.fontScale.coerceAtLeast(1f)
    val metrics = with(density) {
        CfgMetrics(
            nodeWidthPx = 0f,
            hGapPx = 44.dp.toPx(),
            vGapPx = CfgMinLayerGap.toPx(),
            minLayerGapPx = CfgMinLayerGap.toPx(),
            headerPx = cardDims.header.toPx(),
            insnRowPx = cardDims.insnRow.toPx(),
            insnGapPx = CfgInsnSpacing.toPx(),
            insnPadPx = CfgInsnPaddingV.toPx(),
            footerPx = cardDims.footer.toPx()
        )
    }

    // Parsing the CFG and laying out every block costs tens of milliseconds on a
    // sizeable function, and both used to run inside `remember`, i.e. on the UI
    // thread on the frame that switched to this tab (and again on every key change
    // here). They now run off it; the tab shows a short building hint until done.
    // null until the parse for the text shown has finished, so a stale or partial
    // result can never be mistaken for a ready graph (which used to flash the raw
    // block dump first).
    var orientation by remember(currentAddr) { mutableStateOf(CfgOrientation.TopDown) }
    val parsed by produceState<CfgView?>(
        null,
        flowchartText,
        metrics,
        orientation
    ) {
        value = withContext(Dispatchers.Default) {
            val g = parseCfgText(flowchartText)
            val widths = g.blocks.associate { it.id to with(density) { nodeWidthFor(it, textScale).dp.toPx() } }
            CfgView(
                forText = flowchartText,
                orientation = orientation,
                graph = g,
                layouts = layoutCfgGraph(
                    graph = g,
                    metrics = metrics,
                    orientation = orientation,
                    widthPx = { b -> widths[b.id] ?: metrics.nodeWidthPx }
                )
            )
        }
    }
    val ready = parsed?.takeIf { it.forText == flowchartText }
    val graph = ready?.graph ?: CfgGraph("", emptyList(), emptyList())
    val layouts = ready?.layouts ?: emptyMap()
    // The direction [layouts] was made for, which may lag the chosen one a frame.
    val drawnOrientation = ready?.orientation ?: orientation
    // The search: a block matches when its range or an instruction line holds
    // the text. The others are dimmed, so no edge points at a missing block.
    var searchQuery by remember(currentAddr) { mutableStateOf("") }
    var showSearch by remember(currentAddr) { mutableStateOf(false) }
    val matchingBlockIds: Set<Int>? = remember(layouts, searchQuery) {
        if (searchQuery.isBlank()) {
            null
        } else {
            val needle = searchQuery.trim()
            layouts.values.filter { node ->
                node.block.rangeLabel.contains(needle, ignoreCase = true) ||
                    node.block.instructions.any {
                        it.addr.contains(needle, ignoreCase = true) ||
                            it.mnemonic.contains(needle, ignoreCase = true) ||
                            it.operands.contains(needle, ignoreCase = true)
                    }
            }.map { it.block.id }.toSet()
        }
    }

    var viewportSize by remember { mutableStateOf(IntSize.Zero) }
    // Keyed on the function, not on its text: a patch rebuilds the text, and the
    // view must keep the zoom, the pan and the selected block the reader set.
    var scale by remember(currentAddr) { mutableFloatStateOf(0.85f) }
    // null until the view is moved by hand: the canvas then draws itself on the
    // entry block (see the graphics layer below), so its very first frame is
    // already centered. Seeding this to Offset.Zero painted the top-left corner
    // first — a slice of the block cards — and the centering effect moved it one
    // frame later, which read as a blink from text to graph.
    var pan by remember(currentAddr) { mutableStateOf<Offset?>(null) }
    var selectedBlockId by remember(currentAddr) { mutableStateOf<Int?>(null) }
    val navHistory by viewModel.flowchartNavHistory.collectAsState()
    val scope = rememberCoroutineScope()
    val entryId = remember(layouts) {
        if (layouts.containsKey(0)) 0 else layouts.keys.minOrNull()
    }
    val entryLayout = remember(layouts, entryId) { entryId?.let { layouts[it] } }

    // Instruction sheet: the same grid-tile action set Disasm offers, opened by
    // tapping a row in a block or long-pressing the block card.
    var sheetInsn by remember(currentAddr) { mutableStateOf<CfgInsn?>(null) }
    var showAssemble by remember(currentAddr) { mutableStateOf(false) }
    var assembleAddr by remember(currentAddr) { mutableStateOf(0L) }
    var assembleText by remember(currentAddr) { mutableStateOf("") }
    var showRename by remember(currentAddr) { mutableStateOf(false) }
    var renameText by remember(currentAddr) { mutableStateOf("") }
    var showPropagate by remember(currentAddr) { mutableStateOf(false) }
    var propagateAddr by remember(currentAddr) { mutableStateOf(0L) }
    var showFrida by remember(currentAddr) { mutableStateOf(false) }
    var fridaText by remember(currentAddr) { mutableStateOf("") }
    val undoDepth by viewModel.undoDepth.collectAsState()
    var xrefs by remember(currentAddr) { mutableStateOf<Pair<String, List<XRefItem>>?>(null) }

    fun patchBlock(insn: CfgInsn, type: Int, label: String) {
        viewModel.applyQuickPatch(insn.address, type) { result ->
            viewModel.sayPatch(result, "Patched $label")
        }
    }

    fun centerOnBlock(blockId: Int, smooth: Boolean = false) {
        val node = layouts[blockId] ?: return
        if (viewportSize.width == 0 || viewportSize.height == 0) return
        val target = flowchartPanFor(
            node.x,
            node.y,
            node.width,
            node.height,
            viewportSize.width.toFloat(),
            viewportSize.height.toFloat(),
            scale,
            drawnOrientation
        )
        selectedBlockId = blockId
        if (!smooth) {
            pan = target
            return
        }
        // Branch labels glide instead of cutting: the eye follows the edge to the
        // block it names, which is the point of the chip.
        scope.launch {
            animate(
                initialValue = pan ?: target,
                targetValue = target,
                animationSpec = tween(durationMillis = 280, easing = FastOutSlowInEasing),
                typeConverter = Offset.VectorConverter
            ) { value, _ -> pan = value }
        }
    }

    fun calleeLabel(target: Long): String =
        elfInfo?.syms?.firstOrNull { it.value == target }
            ?.let { it.demangled?.takeIf { d -> d.isNotBlank() } ?: it.sym }
            ?.takeIf { it.isNotBlank() }
            ?: "sub_%08X".format(target)

    LaunchedEffect(entryId) {
        if (selectedBlockId == null && entryId != null) selectedBlockId = entryId
    }
    // The block a reader looks at here is where the other tabs open.
    LaunchedEffect(selectedBlockId) {
        val block = selectedBlockId?.takeIf { it != entryId }?.let { layouts[it]?.block } ?: return@LaunchedEffect
        val addresses = block.instructions.map { it.address }
        val at = viewModel.readingAt.value
        val inside = addresses.isNotEmpty() && at in addresses.min()..addresses.max()
        if (!inside) addresses.firstOrNull()?.let { viewModel.readingAt.value = it }
    }

    // The tab opens at the block the reader was at in another tab,
    // and goes along when a view beside it is scrolled.
    val readingAt by viewModel.readingAt.collectAsState()
    var placedAt by remember(currentAddr) { mutableStateOf<Long?>(null) }
    LaunchedEffect(layouts, viewportSize, readingAt) {
        if (placedAt == readingAt || layouts.isEmpty() || viewportSize.width == 0 || viewportSize.height == 0) return@LaunchedEffect
        val entry = layouts[entryId]?.block?.instructions?.firstOrNull()?.address
        if (entry != currentAddr) return@LaunchedEffect
        val first = placedAt == null
        placedAt = readingAt
        val at = readingAt
        val block = layouts.entries.firstOrNull { (_, node) -> node.block.instructions.any { it.address == at } }
            ?: layouts.entries.firstOrNull { (_, node) ->
                val addresses = node.block.instructions.map { it.address }
                addresses.isNotEmpty() && at in addresses.min()..addresses.max()
            }
        if (block == null || block.key == selectedBlockId || (first && block.key == entryId)) return@LaunchedEffect
        centerOnBlock(block.key, smooth = !first)
    }
    // Back from a callee: center and select the block the jump left, instead of
    // leaving the reader at the top of the caller. Only once the caller's own
    // graph is on screen (block ids repeat across functions), then consumed.
    val targetBlock by viewModel.flowchartTargetBlock.collectAsState()
    LaunchedEffect(targetBlock, layouts, viewportSize) {
        val target = targetBlock ?: return@LaunchedEffect
        if (layouts.isEmpty() || viewportSize.width == 0 || viewportSize.height == 0) {
            return@LaunchedEffect
        }
        val entryAddress = layouts[0]?.block?.instructions?.firstOrNull()?.address
        if (entryAddress != target.address) return@LaunchedEffect
        if (layouts.containsKey(target.blockId)) centerOnBlock(target.blockId, smooth = true)
        viewModel.flowchartTargetBlock.value = null
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(colors.bg)
            .padding(horizontal = 8.dp, vertical = 4.dp)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .background(colors.surface, RoundedCornerShape(8.dp))
                .padding(horizontal = 12.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            // Standard Android navigation: the back arrow sits before the title.
            if (navHistory.isNotEmpty()) {
                IconButton(
                    onClick = { viewModel.flowchartBack() },
                    modifier = Modifier.touchIconSize()
                ) {
                    Icon(
                        Icons.AutoMirrored.Filled.ArrowBack,
                        contentDescription = "Back to caller ${navHistory.last().name}",
                        tint = colors.primary,
                        modifier = Modifier.size(18.dp)
                    )
                }
            }
            Column(modifier = Modifier.weight(1f).padding(start = 2.dp, end = 8.dp)) {
                Text(
                    text = displayTitle,
                    color = colors.primary,
                    fontFamily = LocalCodeFontFamily.current,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Bold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                if (graph.summary.isNotEmpty()) {
                    Text(
                        text = graph.summary,
                        color = colors.textSecondary,
                        fontSize = SmallText,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }

            Row(verticalAlignment = Alignment.CenterVertically) {
                IconButton(
                    onClick = {
                        showSearch = !showSearch
                        if (!showSearch) searchQuery = ""
                    },
                    modifier = Modifier.touchIconSize()
                ) {
                    Icon(
                        if (showSearch) Icons.Default.Close else Icons.Default.Search,
                        contentDescription = if (showSearch) "Close search" else "Search blocks",
                        tint = colors.primary,
                        modifier = Modifier.size(18.dp)
                    )
                }
                // Direction: the same layered graph drawn top-down, bottom-up,
                // left-right or right-left. The choice is per function, like the
                // zoom and pan.
                IconButton(
                    onClick = {
                        orientation = CfgOrientation.entries[
                            (CfgOrientation.entries.indexOf(orientation) + 1) %
                                CfgOrientation.entries.size
                        ]
                        // A new orientation invalidates the pan; re-center on the
                        // entry block once the new layout is in.
                        scale = 0.85f
                        pan = null
                    },
                    modifier = Modifier.touchIconSize()
                ) {
                    Icon(
                        when (orientation) {
                            CfgOrientation.TopDown -> Icons.Default.ArrowDownward
                            CfgOrientation.BottomUp -> Icons.Default.ArrowUpward
                            CfgOrientation.LeftRight -> Icons.AutoMirrored.Rounded.ArrowForward
                            CfgOrientation.RightLeft -> Icons.AutoMirrored.Filled.ArrowBack
                        },
                        contentDescription = "Direction: ${orientation.label}",
                        tint = colors.primary,
                        modifier = Modifier.size(18.dp)
                    )
                }
                IconButton(
                    onClick = {
                        scale = 0.85f
                        val firstId = if (layouts.containsKey(0)) 0 else layouts.keys.minOrNull() ?: 0
                        centerOnBlock(firstId)
                    },
                    modifier = Modifier.touchIconSize()
                ) {
                    Icon(
                        Icons.Default.CenterFocusStrong,
                        contentDescription = tr("Reset View"),
                        tint = colors.primary,
                        modifier = Modifier.size(18.dp)
                    )
                }
                val copyChart = { copyText(context, clipboardManager, flowchartText, "Copied the flowchart") }
                OnKeyCommand(viewModel.keyCommands, KeyCommand.Copy, enabled = flowchartText.isNotBlank(), action = copyChart)
                IconButton(
                    onClick = copyChart,
                    modifier = Modifier.touchIconSize()
                ) {
                    Icon(
                        Icons.Default.ContentCopy,
                        contentDescription = tr("Copy"),
                        tint = colors.textPrimary,
                        modifier = Modifier.size(18.dp)
                    )
                }
            }
        }

        AnimatedVisibility(visible = showSearch) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 4.dp)
                    .background(colors.surface, RoundedCornerShape(8.dp))
                    .padding(horizontal = 10.dp, vertical = 2.dp)
            ) {
                BasicTextField(
                    value = searchQuery,
                    onValueChange = { searchQuery = it },
                    singleLine = true,
                    textStyle = TextStyle(
                        color = colors.textPrimary,
                        fontFamily = LocalCodeFontFamily.current,
                        fontSize = 12.sp
                    ),
                    cursorBrush = SolidColor(colors.primary),
                    modifier = Modifier.weight(1f).padding(vertical = 8.dp),
                    decorationBox = { inner ->
                        if (searchQuery.isEmpty()) {
                            Text(
                                "Filter blocks, addresses or mnemonics",
                                color = colors.textSecondary,
                                fontFamily = LocalCodeFontFamily.current,
                                fontSize = 11.sp
                            )
                        }
                        inner()
                    }
                )
                matchingBlockIds?.let {
                    Text(
                        "${it.size} block(s)",
                        color = colors.primary,
                        fontSize = SmallText,
                        fontWeight = FontWeight.SemiBold
                    )
                }
            }
        }

        Spacer(Modifier.height(4.dp))

        Spacer(Modifier.height(4.dp))

        if (graph.blocks.isEmpty()) {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .background(colors.card, RoundedCornerShape(8.dp)),
                contentAlignment = Alignment.Center
            ) {
                // The parse is quick enough here that a spinner would flash; the
                // card simply stays empty until the graph for this text is ready,
                // and the raw block dump is only shown when that is the whole result.
                if (currentAddr != 0L && ready != null) {
                    Text(
                        text = flowchartText,
                        color = colors.textSecondary,
                        fontFamily = LocalCodeFontFamily.current,
                        fontSize = 12.sp
                    )
                }
            }
        } else {
            // Pannable, zoomable graph canvas.
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .background(colors.card, RoundedCornerShape(8.dp))
                    .clipToBounds()
                    .onSizeChanged { viewportSize = it }
                    // Restarted with the layout, so a first drag starts from where
                    // the graph is now drawn.
                    .pointerInput(drawnOrientation, entryLayout) {
                        detectTransformGestures { centroid, panChange, zoomChange, _ ->
                            val oldScale = scale
                            val newScale = (oldScale * zoomChange).coerceIn(0.25f, 2.2f)
                            val factor = newScale / oldScale
                            val base = pan ?: entryLayout?.let {
                                flowchartPanFor(
                                    it.x, it.y, it.width, it.height,
                                    size.width.toFloat(), size.height.toFloat(), scale,
                                    drawnOrientation
                                )
                            } ?: Offset.Zero
                            pan = (base - centroid) * factor + centroid + panChange
                            scale = newScale
                        }
                    }
            ) {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .graphicsLayer {
                            // Draw on the entry block until the view is moved,
                            // so the frame the graph first appears in is the one
                            // the user keeps looking at.
                            val drawn = pan ?: entryLayout?.let {
                                flowchartPanFor(
                                    it.x, it.y, it.width, it.height,
                                    size.width, size.height, scale,
                                    drawnOrientation
                                )
                            } ?: Offset.Zero
                            translationX = drawn.x
                            translationY = drawn.y
                            scaleX = scale
                            scaleY = scale
                            transformOrigin = androidx.compose.ui.graphics.TransformOrigin(0f, 0f)
                        }
                ) {
                    // Edges, drawn under the nodes.
                    Canvas(modifier = Modifier.fillMaxSize()) {
                        for (edge in graph.edges) {
                            val from = layouts[edge.fromId] ?: continue
                            val to = layouts[edge.toId] ?: continue

                            val route = cfgEdgeRoute(from, to, edge.kind, drawnOrientation)
                            val isBackEdge = route.back
                            val isHighlighted = selectedBlockId == edge.fromId || selectedBlockId == edge.toId

                            val baseColor = when {
                                isBackEdge -> colors.annotation
                                edge.kind == CfgEdgeKind.TRUE -> GreenAccent
                                edge.kind == CfgEdgeKind.FALSE -> RedAccent
                                else -> colors.primary
                            }
                            val edgeColor = if (selectedBlockId == null || isHighlighted) {
                                baseColor
                            } else {
                                baseColor.copy(alpha = 0.28f)
                            }
                            val strokeWidth = if (isHighlighted) 4f else 2.5f

                            val path = Path().apply {
                                moveTo(route.start.x, route.start.y)
                                cubicTo(
                                    route.control1.x, route.control1.y,
                                    route.control2.x, route.control2.y,
                                    route.end.x, route.end.y
                                )
                            }

                            drawPath(
                                path = path,
                                color = edgeColor,
                                style = Stroke(
                                    width = strokeWidth,
                                    cap = StrokeCap.Round,
                                    pathEffect = if (isBackEdge) PathEffect.dashPathEffect(floatArrayOf(12f, 8f)) else null
                                )
                            )

                            // The head points the way the curve arrives.
                            val endX = route.end.x
                            val endY = route.end.y
                            val angle = atan2(endY - route.control2.y, endX - route.control2.x)
                            val arrowLen = 12f
                            val a1 = angle - 0.45f
                            val a2 = angle + 0.45f
                            val arrowPath = Path().apply {
                                moveTo(endX, endY)
                                lineTo(endX - arrowLen * cos(a1), endY - arrowLen * sin(a1))
                                moveTo(endX, endY)
                                lineTo(endX - arrowLen * cos(a2), endY - arrowLen * sin(a2))
                            }
                            drawPath(
                                path = arrowPath,
                                color = edgeColor,
                                style = Stroke(width = strokeWidth, cap = StrokeCap.Round)
                            )
                        }
                    }

                    for ((id, node) in layouts) {
                        val isSelected = selectedBlockId == id
                        val outEdges = graph.edges.filter { it.fromId == id }
                        // Mnemonic column: the widest mnemonic this block holds
                        // plus an 8dp gap, so operands follow the text closely
                        // instead of starting behind a fixed, mostly empty box.
                        val mnemonicCol = with(density) {
                            val chars = node.block.instructions.maxOfOrNull { it.mnemonic.length } ?: 0
                            // Convert the text's own 10sp and multiply: Android scales a
                            // large sp value less than the small text it would hold.
                            SmallText.toDp() * (chars * 0.61f) + MNEMONIC_GAP_DP.dp
                        }

                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = colors.surface,
                            border = BorderStroke(
                                width = if (isSelected) 2.dp else 1.dp,
                                color = if (isSelected) colors.primary else colors.border
                            ),
                            shadowElevation = if (isSelected) 6.dp else 2.dp,
                            modifier = Modifier
                                .offset { IntOffset(node.x.roundToInt(), node.y.roundToInt()) }
                                // Each card is as wide as the layout measured
                                // that block's own longest line, not the graph's.
                                .width(with(density) { node.width.toDp() })
                                .alpha(
                                    if (matchingBlockIds == null || id in matchingBlockIds) {
                                        1f
                                    } else {
                                        0.22f
                                    }
                                )
                                .clip(RoundedCornerShape(10.dp))
                                .combinedClickable(
                                    onClickLabel = "Select block",
                                    onLongClickLabel = "Patch block",
                                    onClick = { selectedBlockId = id },
                                    onLongClick = {
                                        selectedBlockId = id
                                        sheetInsn = node.block.instructions.firstOrNull()
                                    }
                                )
                        ) {
                            Column {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .height(cardDims.header)
                                        .background(colors.primary.copy(alpha = 0.14f))
                                        .padding(horizontal = 10.dp),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Text(
                                        text = tr("Block %s", node.block.id),
                                        color = colors.primary,
                                        fontFamily = LocalCodeFontFamily.current,
                                        fontWeight = FontWeight.Bold,
                                        fontSize = 11.sp
                                    )
                                    Text(
                                        text = node.block.rangeLabel,
                                        color = colors.textSecondary,
                                        fontFamily = LocalCodeFontFamily.current,
                                        fontSize = SmallText,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }

                                Column(
                                    modifier = Modifier.padding(
                                        horizontal = 8.dp,
                                        vertical = CfgInsnPaddingV
                                    ),
                                    verticalArrangement = Arrangement.spacedBy(CfgInsnSpacing)
                                ) {
                                    for ((index, insn) in node.block.instructions.withIndex()) {
                                        val isLast = index == node.block.instructions.lastIndex
                                        // The native side only hints blocks that end in `ret`.
                                        val hint = if (isLast) node.block.returnHint else null
                                        Row(
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .height(cardDims.insnRow)
                                                .clickable { sheetInsn = insn },
                                            verticalAlignment = Alignment.CenterVertically
                                        ) {
                                            Text(
                                                text = insn.addr,
                                                color = colors.textSecondary,
                                                fontFamily = LocalCodeFontFamily.current,
                                                fontSize = SmallText,
                                                maxLines = 1,
                                                softWrap = false,
                                                modifier = Modifier.width(ADDRESS_WIDTH_DP.dp * textScale)
                                            )
                                            Text(
                                                text = insn.mnemonic,
                                                color = colors.mnemonic,
                                                fontFamily = LocalCodeFontFamily.current,
                                                fontWeight = FontWeight.Normal,
                                                fontSize = SmallText,
                                                modifier = Modifier.width(mnemonicCol),
                                                maxLines = 1
                                            )
                                            Text(
                                                text = insn.operands,
                                                color = colors.operands,
                                                fontFamily = LocalCodeFontFamily.current,
                                                fontSize = SmallText,
                                                maxLines = 1,
                                                softWrap = false,
                                                overflow = TextOverflow.Ellipsis,
                                                modifier = Modifier.weight(1f, fill = false)
                                            )
                                            if (hint != null) {
                                                Text(
                                                    text = RETURN_HINT_PREFIX + hint,
                                                    color = colors.annotation,
                                                    fontFamily = LocalCodeFontFamily.current,
                                                    fontSize = SmallText,
                                                    maxLines = 1,
                                                    softWrap = false
                                                )
                                            }
                                        }
                                    }
                                }

                                // Footer: Exit badge, branch chips and callee jump
                                // chips (one per distinct call target).
                                val callees = remember(node.block) { flowchartCalleeTargets(node.block) }
                                if (node.block.isExit ||
                                    outEdges.isNotEmpty() ||
                                    callees.isNotEmpty()
                                ) {
                                    Row(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .height(cardDims.footer)
                                            .background(colors.bg.copy(alpha = 0.5f))
                                            .padding(horizontal = 8.dp, vertical = 2.dp),
                                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        if (node.block.isExit) {
                                            Text(
                                                text = tr("RETURN"),
                                                color = RedAccent,
                                                fontFamily = LocalCodeFontFamily.current,
                                                fontWeight = FontWeight.Bold,
                                                fontSize = SmallText
                                            )
                                        }
                                        for (e in outEdges) {
                                            // Unconditional jumps keep the arrow, but
                                            // as a vector: the monospace font renders
                                            // "→" as a box, not an arrow.
                                            val (label, chipColor, arrow) = when (e.kind) {
                                                CfgEdgeKind.TRUE -> Triple("T: B${e.toId}", GreenAccent, false)
                                                CfgEdgeKind.FALSE -> Triple("F: B${e.toId}", RedAccent, false)
                                                CfgEdgeKind.JUMP -> Triple("B${e.toId}", colors.primary, true)
                                                CfgEdgeKind.FALLTHROUGH -> Triple("B${e.toId}", colors.textSecondary, true)
                                            }
                                            // A bordered chip, so the label reads as a
                                            // control: tap to center the block it names.
                                            Surface(
                                                shape = RoundedCornerShape(4.dp),
                                                color = colors.card,
                                                border = BorderStroke(1.dp, chipColor.copy(alpha = 0.45f)),
                                                onClick = { centerOnBlock(e.toId, smooth = true) }
                                            ) {
                                                Row(
                                                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                                                    verticalAlignment = Alignment.CenterVertically
                                                ) {
                                                    if (arrow) {
                                                        Icon(
                                                            Icons.AutoMirrored.Rounded.ArrowForward,
                                                            contentDescription = null,
                                                            tint = chipColor,
                                                            modifier = Modifier.size(10.dp)
                                                        )
                                                        Spacer(modifier = Modifier.width(3.dp))
                                                    }
                                                    Text(
                                                        text = label,
                                                        color = chipColor,
                                                        fontFamily = LocalCodeFontFamily.current,
                                                        fontWeight = FontWeight.Bold,
                                                        fontSize = SmallText,
                                                        maxLines = 1
                                                    )
                                                }
                                            }
                                        }
                                        for (callee in callees) {
                                            val label = calleeLabel(callee)
                                            Surface(
                                                shape = RoundedCornerShape(4.dp),
                                                color = colors.card,
                                                border = BorderStroke(1.dp, colors.primary.copy(alpha = 0.45f)),
                                                onClick = {
                                                    viewModel.flowchartJumpToCallee(
                                                        callee,
                                                        label,
                                                        callerBlockId = node.block.id
                                                    )
                                                }
                                            ) {
                                                Row(
                                                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                                                    verticalAlignment = Alignment.CenterVertically
                                                ) {
                                                    Icon(
                                                        Icons.AutoMirrored.Rounded.OpenInNew,
                                                        contentDescription = "Jump to $label",
                                                        tint = colors.primary,
                                                        modifier = Modifier.size(10.dp)
                                                    )
                                                    Spacer(modifier = Modifier.width(4.dp))
                                                    Text(
                                                        text = label,
                                                        color = colors.primary,
                                                        fontFamily = LocalCodeFontFamily.current,
                                                        fontWeight = FontWeight.Bold,
                                                        fontSize = SmallText,
                                                        maxLines = 1
                                                    )
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Instruction sheet: the Disasm action set, as grid tiles on one block instruction.
    sheetInsn?.let { insn ->
        val patchLabel = "${insn.mnemonic} ${insn.operands}".trim()
        Dialog(
            onDismissRequest = { sheetInsn = null },
            properties = DialogProperties(usePlatformDefaultWidth = false)
        ) {
            Surface(
                shape = RoundedCornerShape(20.dp),
                color = colors.surface,
                border = BorderStroke(1.dp, colors.border),
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp, vertical = 16.dp)
                    .heightIn(max = dialogMaxHeight(0.74f, 460.dp))
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .verticalScroll(rememberScrollState(), flingBehavior = rememberMomentumFlingBehavior())
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(start = 16.dp, end = 6.dp, top = 8.dp),
                        verticalAlignment = Alignment.Top
                    ) {
                        Column(Modifier.weight(1f).padding(top = 2.dp)) {
                            Text(
                                text = insn.addr,
                                fontFamily = LocalCodeFontFamily.current,
                                fontSize = 11.sp,
                                color = colors.address,
                                fontWeight = FontWeight.Medium
                            )
                            Spacer(Modifier.height(1.dp))
                            Text(
                                text = patchLabel,
                                fontFamily = LocalCodeFontFamily.current,
                                fontSize = 13.5.sp,
                                color = colors.textPrimary,
                                fontWeight = FontWeight.SemiBold,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        IconButton(
                            onClick = {
                                Clipboard.copy(context, "${insn.addr}  $patchLabel")
                                Messages.show("Instruction copied")
                            },
                            modifier = Modifier.touchIconSize()
                        ) {
                            Icon(
                                Icons.Default.ContentCopy,
                                contentDescription = tr("Copy instruction"),
                                tint = colors.textSecondary,
                                modifier = Modifier.size(17.dp)
                            )
                        }
                    }

                    Spacer(Modifier.height(6.dp))
                    Text(
                        tr("PATCH"),
                        color = colors.textSecondary,
                        fontSize = SmallText,
                        fontWeight = FontWeight.SemiBold,
                        letterSpacing = 0.8.sp,
                        modifier = Modifier.padding(horizontal = 16.dp)
                    )
                    Spacer(Modifier.height(6.dp))
                    FlowchartPatchBar(
                        modifier = Modifier.padding(horizontal = 16.dp),
                        onPatch = { type, label ->
                            patchBlock(insn, type, label)
                            sheetInsn = null
                        }
                    )

                    Spacer(Modifier.height(8.dp))
                    Column(
                        modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        FlowchartActionGrid(
                            actions = listOf(
                                FlowchartAction("Go to Disasm", Icons.Default.Code) {
                                    viewModel.selectFunction(insn.address, symbolName)
                                    viewModel.codeSubTab.value = 0
                                    viewModel.navigateTo(Screen.Code)
                                    sheetInsn = null
                                },
                                FlowchartAction("Find XREFs", Icons.Default.AccountTree) {
                                    viewModel.loadXrefsFor(insn.address) { list ->
                                        xrefs = "Cross-references to ${insn.addr}" to list
                                    }
                                    sheetInsn = null
                                },
                                FlowchartAction("Assemble", Icons.Default.Build) {
                                    assembleAddr = insn.address
                                    assembleText = patchLabel
                                    showAssemble = true
                                    sheetInsn = null
                                },
                                FlowchartAction("Rename", Icons.Default.Edit) {
                                    renameText = displayTitle
                                    showRename = true
                                    sheetInsn = null
                                },
                                FlowchartAction("Propagate", Icons.Default.CallSplit) {
                                    propagateAddr = insn.address
                                    showPropagate = true
                                    sheetInsn = null
                                },
                                FlowchartAction("Frida", Icons.Default.Bolt) {
                                    fridaText = generateFridaHook(
                                        viewModel.currentFileName.value.ifEmpty { "libtarget.so" },
                                        symbolName,
                                        insn.address,
                                        isThumbCode(viewModel.elfInfo.value, insn.address)
                                    )
                                    showFrida = true
                                    sheetInsn = null
                                }
                            ),
                            columns = 3
                        )
                        FlowchartActionGrid(
                            actions = listOf(
                                FlowchartAction(
                                    if (undoDepth > 0) tr("Undo (%s)", undoDepth) else "Undo",
                                    Icons.AutoMirrored.Filled.Undo
                                ) {
                                    viewModel.undoLastPatch { addr ->
                                        Messages.show(if (addr >= 0) "Undid patch at 0x${addr.toString(16)}" else "Nothing to undo")
                                    }
                                    sheetInsn = null
                                },
                                FlowchartAction("Export", Icons.Default.SaveAlt) {
                                    viewModel.savePatchedBinary(context) { outcome ->
                                        Messages.show(
                                            when (outcome) {
                                                is ELFTraceViewModel.SaveOutcome.Public -> "Saved to ${outcome.path}"
                                                ELFTraceViewModel.SaveOutcome.Failed -> "Failed to export binary"
                                            }
                                        )
                                    }
                                    sheetInsn = null
                                }
                            ),
                            columns = 2
                        )
                    }
                    Spacer(Modifier.height(18.dp))
                }
            }
        }
    }

    xrefs?.let { (title, refs) ->
        XrefListDialog(
            title = title,
            refs = refs,
            onPick = { ref ->
                xrefs = null
                viewModel.selectFunction(ref.from_address, ref.caller_func.orEmpty())
                viewModel.codeSubTab.value = 0
            },
            onDismiss = { xrefs = null }
        )
    }

    if (showAssemble) {
        FlowchartTextDialog(
            title = "Assemble / Edit Instruction",
            subtitle = "Assembly or 4-byte hex, e.g. b #0x37d58, nop, or C4 26 00 14",
            value = assembleText,
            onValueChange = { assembleText = it },
            confirmLabel = "Patch",
            onConfirm = {
                viewModel.assemblePatch(assembleAddr, assembleText) { res ->
                    viewModel.sayPatch(res, "Patched: ${res.patch_type}")
                }
                showAssemble = false
            },
            onDismiss = { showAssemble = false }
        )
    }

    if (showRename) {
        FlowchartTextDialog(
            title = "Rename function",
            subtitle = "The name is saved with this binary's workspace.",
            value = renameText,
            onValueChange = { renameText = it },
            confirmLabel = "Rename",
            onConfirm = {
                val start = elfInfo?.functionStart(currentAddr) ?: currentAddr
                viewModel.renameFunction(start, renameText) { ok ->
                    Messages.show(if (ok) "Renamed" else "Rename failed")
                }
                showRename = false
            },
            onDismiss = { showRename = false }
        )
    }

    if (showPropagate) {
        AlertDialog(
            onDismissRequest = { showPropagate = false },
            confirmButton = {
                TextButton(onClick = {
                    viewModel.propagatePatch(propagateAddr, 1, "quick", "nop", dryRun = true) { report ->
                        Messages.show("${report.total_candidates} candidate(s)")
                    }
                    showPropagate = false
                }) { Text(tr("Scan")) }
            },
            dismissButton = { TextButton(onClick = { showPropagate = false }) { Text(tr("Cancel")) } },
            title = { Text(tr("Propagate patch")) },
            text = { Text("Scan for identical clones of this instruction?") }
        )
    }

    if (showFrida) {
        FlowchartTextDialog(
            title = "Frida hook",
            subtitle = "Copied as-is; adjust the module name if needed.",
            value = fridaText,
            onValueChange = { fridaText = it },
            confirmLabel = "Copy",
            onConfirm = {
                Clipboard.copy(context, fridaText)
                Messages.show("Copied Frida script")
                showFrida = false
            },
            onDismiss = { showFrida = false }
        )
    }
}

/** One tile in the block instruction sheet's action grid. */
private class FlowchartAction(
    val label: String,
    val icon: ImageVector,
    val onClick: () -> Unit
)

/** Four equal quick-patch cells, matching Disasm's patch bar. */
@Composable
private fun FlowchartPatchBar(modifier: Modifier = Modifier, onPatch: (Int, String) -> Unit) {
    val colors = LocalELFTraceColors.current
    Row(modifier = modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        for ((type, label) in listOf(1 to "NOP", 3 to "False", 2 to "True", 4 to "Void")) {
            Box(
                modifier = Modifier
                    .weight(1f)
                    .clip(RoundedCornerShape(9.dp))
                    .background(colors.card)
                    .border(1.dp, colors.border, RoundedCornerShape(9.dp))
                    .clickable { onPatch(type, label) }
                    .padding(vertical = 10.dp),
                contentAlignment = Alignment.Center
            ) {
                Text(label, color = colors.textPrimary, fontSize = 12.sp, fontWeight = FontWeight.Medium)
            }
        }
    }
}

/** Equal-width action tiles with an icon over a label. */
@Composable
private fun FlowchartActionGrid(
    actions: List<FlowchartAction>,
    columns: Int,
    modifier: Modifier = Modifier
) {
    val colors = LocalELFTraceColors.current
    Column(modifier = modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        actions.chunked(columns).forEach { row ->
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                row.forEach { action ->
                    Column(
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.Center,
                        modifier = Modifier
                            .weight(1f)
                            .height(58.dp)
                            .clip(RoundedCornerShape(10.dp))
                            .background(colors.card)
                            .border(1.dp, colors.border, RoundedCornerShape(10.dp))
                            .clickable(onClick = action.onClick)
                    ) {
                        Icon(action.icon, contentDescription = null, tint = colors.primary, modifier = Modifier.size(17.dp))
                        Spacer(Modifier.height(4.dp))
                        Text(tr(action.label), color = colors.textPrimary, fontSize = SmallText, maxLines = 1)
                    }
                }
                repeat(columns - row.size) { Spacer(Modifier.weight(1f)) }
            }
        }
    }
}

/** A small input dialog shared by Assemble, Rename and Frida. */
@Composable
private fun FlowchartTextDialog(
    title: String,
    subtitle: String,
    value: String,
    onValueChange: (String) -> Unit,
    confirmLabel: String,
    onConfirm: () -> Unit,
    onDismiss: () -> Unit
) {
    val colors = LocalELFTraceColors.current
    AlertDialog(onDismissRequest = onDismiss) {
        Surface(
            shape = RoundedCornerShape(16.dp),
            color = colors.surface,
            border = BorderStroke(1.dp, colors.border),
            modifier = Modifier.fillMaxWidth().padding(horizontal = 8.dp).heightIn(max = dialogMaxHeight())
        ) {
            Column(Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 8.dp)) {
                Text(tr(title), color = colors.primary, fontSize = 15.sp, fontWeight = FontWeight.Bold)
                Spacer(Modifier.height(4.dp))
                Text(subtitle, color = colors.textSecondary, fontSize = 11.sp, lineHeight = 15.sp)
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = value,
                    onValueChange = onValueChange,
                    singleLine = false,
                    textStyle = androidx.compose.material3.LocalTextStyle.current.copy(
                        fontFamily = LocalCodeFontFamily.current, fontSize = 12.sp
                    ),
                    modifier = Modifier.fillMaxWidth().heightIn(min = 46.dp, max = 180.dp),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = colors.primary,
                        unfocusedBorderColor = colors.border,
                        focusedTextColor = colors.textPrimary,
                        unfocusedTextColor = colors.textPrimary,
                        cursorColor = colors.primary
                    )
                )
                DialogFooter {
                    DialogSecondaryButton(label = "Cancel", onClick = onDismiss)
                    Spacer(Modifier.width(8.dp))
                    DialogPrimaryButton(label = confirmLabel, onClick = onConfirm)
                }
            }
        }
    }
}
