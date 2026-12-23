package io.elftrace.app.ui.screens

import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.VectorConverter
import androidx.compose.animation.core.animate
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectTransformGestures
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.rounded.ArrowForward
import androidx.compose.material.icons.automirrored.rounded.OpenInNew
import androidx.compose.material.icons.filled.CenterFocusStrong
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.elftrace.app.ui.OnKeyCommand
import io.elftrace.app.ui.copyText
import io.elftrace.app.ui.theme.*
import io.elftrace.app.viewmodel.ELFTraceViewModel
import io.elftrace.app.viewmodel.KeyCommand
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
    val graph: CfgGraph,
    val layouts: Map<Int, NodeLayout>
)

// / Width a single block needs to fit its own longest instruction line. Sizing
// / every block by the widest line in the whole graph stretched short blocks (a
// / two-row entry block ran to 380dp with a wide empty void on the right), so the
// / width is per block. Monospace 10sp advance is ~6.2dp/char; the addr column is
// / a fixed 72dp and the mnemonic column is the block's widest mnemonic plus an
// / 8dp gap, so the operands sit right after the mnemonic instead of behind a
// / fixed void. The 24dp margin absorbs the card's horizontal padding and border.
private fun nodeWidthFor(block: CfgBlock): Float {
    val maxOperandChars = block.instructions.maxOfOrNull { it.operands.length } ?: 0
    val maxMnemonicChars = block.instructions.maxOfOrNull { it.mnemonic.length } ?: 0
    // The return hint sits on the block's `ret` line, whose operand column is
    // usually empty, so the hint — not the operands — sets the width there.
    val maxHintChars = block.returnHint
        ?.let { it.length + RETURN_HINT_PREFIX.length } ?: 0
    val mnemonicColDp = maxMnemonicChars * 6.3f + MNEMONIC_GAP_DP
    val contentDp = 72f + mnemonicColDp + 16f + (maxOf(maxOperandChars, maxHintChars) * 6.3f) + 24f
    return contentDp.coerceIn(MIN_NODE_WIDTH_DP, MAX_NODE_WIDTH_DP)
}

private const val MIN_NODE_WIDTH_DP = 200f
private const val MAX_NODE_WIDTH_DP = 350f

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

// / Pan that puts a block's centre on the point the tab opens at (horizontal
// / centre, upper third) at [scale]. Used both when the canvas draws itself for
// / the first time and when a block is centred on demand, so an untouched view
// / and a reset one land in the same place.
internal fun flowchartPanFor(
    x: Float,
    y: Float,
    width: Float,
    height: Float,
    viewportWidth: Float,
    viewportHeight: Float,
    scale: Float
): Offset = Offset(
    x = viewportWidth / 2f - (x + width / 2f) * scale,
    y = viewportHeight / 3f - (y + height / 2f) * scale
)

internal data class NodeLayout(
    val block: CfgBlock,
    val x: Float,
    val y: Float,
    val width: Float,
    val height: Float
)

// Sizes the block cards draw at, in dp. The graph layout predicts each block's
// height from these same numbers, so what it reserves is what the card occupies.
private val CfgHeaderHeight = 26.dp
private val CfgInsnRowHeight = 14.5.dp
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

// / Places every block. Each block is as wide as its own longest instruction line
// / ([widthPx]), so short blocks stay narrow and long ones fit their operands; a
// / row is centred on the graph origin using those individual widths.
internal fun layoutCfgGraph(
    graph: CfgGraph,
    metrics: CfgMetrics,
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

    val byLevel = graph.blocks.groupBy { level[it.id] ?: 0 }.toSortedMap()

    // Every block reserves a footer. An exit badge, branch chips or callee chips
    // fill it, and reserving it unconditionally means the card can never draw
    // taller than its measured height and overlap the layer below.
    fun blockHeight(b: CfgBlock): Float =
        metrics.blockHeight(b.instructions.size, hasFooter = true)

    val result = mutableMapOf<Int, NodeLayout>()
    var curY = 40f
    val layerGap = maxOf(metrics.vGapPx, metrics.minLayerGapPx)

    for ((_, rowBlocks) in byLevel) {
        val sortedRow = rowBlocks.sortedBy { it.id }
        val widths = sortedRow.map { widthPx(it) }
        val totalRowWidth = widths.sum() + (sortedRow.size - 1) * hGapPx
        var curX = -totalRowWidth / 2f
        var rowMaxH = 0f

        for ((index, b) in sortedRow.withIndex()) {
            val w = widths[index]
            val h = blockHeight(b)
            result[b.id] = NodeLayout(b, curX, curY, w, h)
            curX += w + hGapPx
            if (h > rowMaxH) rowMaxH = h
        }
        curY += rowMaxH + layerGap
    }

    return result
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
    val parsed by produceState<CfgView?>(
        null,
        flowchartText,
        metrics
    ) {
        value = withContext(Dispatchers.Default) {
            val g = parseCfgText(flowchartText)
            val widths = g.blocks.associate { it.id to with(density) { nodeWidthFor(it).dp.toPx() } }
            CfgView(
                forText = flowchartText,
                graph = g,
                layouts = layoutCfgGraph(
                    graph = g,
                    metrics = metrics,
                    widthPx = { b -> widths[b.id] ?: metrics.nodeWidthPx }
                )
            )
        }
    }
    val ready = parsed?.takeIf { it.forText == flowchartText }
    val graph = ready?.graph ?: CfgGraph("", emptyList(), emptyList())
    val layouts = ready?.layouts ?: emptyMap()

    var viewportSize by remember { mutableStateOf(IntSize.Zero) }
    // Keyed on the function, not on its text: a patch rebuilds the text, and the
    // view must keep the zoom, the pan and the selected block the reader set.
    var scale by remember(currentAddr) { mutableFloatStateOf(0.85f) }
    // null until the view is moved by hand: the canvas then draws itself on the
    // entry block (see the graphics layer below), so its very first frame is
    // already centred. Seeding this to Offset.Zero painted the top-left corner
    // first — a slice of the block cards — and the centring effect moved it one
    // frame later, which read as a blink from text to graph.
    var pan by remember(currentAddr) { mutableStateOf<Offset?>(null) }
    var selectedBlockId by remember(currentAddr) { mutableStateOf<Int?>(null) }
    val navHistory by viewModel.flowchartNavHistory.collectAsState()
    val scope = rememberCoroutineScope()
    val entryId = remember(layouts) {
        if (layouts.containsKey(0)) 0 else layouts.keys.minOrNull()
    }
    val entryLayout = remember(layouts, entryId) { entryId?.let { layouts[it] } }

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
            scale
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

    // Back from a callee: centre and select the block the jump left, instead of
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
                    modifier = Modifier.size(32.dp)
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
                    fontFamily = FontFamily.Monospace,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Bold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                if (graph.summary.isNotEmpty()) {
                    Text(
                        text = graph.summary,
                        color = colors.textSecondary,
                        fontSize = 10.5.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }

            Row(verticalAlignment = Alignment.CenterVertically) {
                IconButton(
                    onClick = {
                        scale = 0.85f
                        val firstId = if (layouts.containsKey(0)) 0 else layouts.keys.minOrNull() ?: 0
                        centerOnBlock(firstId)
                    },
                    modifier = Modifier.size(32.dp)
                ) {
                    Icon(
                        Icons.Default.CenterFocusStrong,
                        contentDescription = "Reset View",
                        tint = colors.primary,
                        modifier = Modifier.size(18.dp)
                    )
                }
                val copyChart = { copyText(context, clipboardManager, flowchartText, "Copied the flowchart") }
                OnKeyCommand(viewModel.keyCommands, KeyCommand.Copy, enabled = flowchartText.isNotBlank(), action = copyChart)
                IconButton(
                    onClick = copyChart,
                    modifier = Modifier.size(32.dp)
                ) {
                    Icon(
                        Icons.Default.ContentCopy,
                        contentDescription = "Copy",
                        tint = colors.textPrimary,
                        modifier = Modifier.size(18.dp)
                    )
                }
            }
        }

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
                        fontFamily = FontFamily.Monospace,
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
                    .pointerInput(Unit) {
                        detectTransformGestures { centroid, panChange, zoomChange, _ ->
                            val oldScale = scale
                            val newScale = (oldScale * zoomChange).coerceIn(0.25f, 2.2f)
                            val factor = newScale / oldScale
                            val base = pan ?: entryLayout?.let {
                                flowchartPanFor(
                                    it.x, it.y, it.width, it.height,
                                    size.width.toFloat(), size.height.toFloat(), scale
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
                                    size.width, size.height, scale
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

                            val isBackEdge = to.y <= from.y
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

                            val startX = when (edge.kind) {
                                CfgEdgeKind.TRUE, CfgEdgeKind.FALSE -> {
                                    val fromCenter = from.x + from.width * 0.5f
                                    val toCenter = to.x + to.width * 0.5f
                                    if (toCenter < fromCenter) {
                                        from.x + from.width * 0.3f
                                    } else if (toCenter > fromCenter) {
                                        from.x + from.width * 0.7f
                                    } else {
                                        fromCenter
                                    }
                                }
                                else -> from.x + from.width * 0.5f
                            }
                            val startY = from.y + from.height
                            val endX = to.x + to.width * 0.5f
                            val endY = to.y

                            val path = Path()
                            if (isBackEdge) {
                                // Route loop back-edge around the right side
                                val sideX = max(from.x + from.width, to.x + to.width) + 48f
                                path.moveTo(startX, startY)
                                path.cubicTo(
                                    sideX, startY + 40f,
                                    sideX, endY - 40f,
                                    endX, endY
                                )
                            } else {
                                val midY = (startY + endY) / 2f
                                path.moveTo(startX, startY)
                                path.cubicTo(
                                    startX, midY,
                                    endX, midY,
                                    endX, endY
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

                            val angle = if (isBackEdge) {
                                atan2(endY - (endY - 40f), endX - (max(from.x + from.width, to.x + to.width) + 48f))
                            } else {
                                Math.PI.toFloat() / 2f
                            }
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
                            (chars * 6.1f).sp.toDp() + MNEMONIC_GAP_DP.dp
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
                                .clip(RoundedCornerShape(10.dp))
                                .clickable(
                                    onClickLabel = "Select block",
                                    onClick = { selectedBlockId = id }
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
                                        text = "Block ${node.block.id}",
                                        color = colors.primary,
                                        fontFamily = FontFamily.Monospace,
                                        fontWeight = FontWeight.Bold,
                                        fontSize = 11.sp
                                    )
                                    Text(
                                        text = node.block.rangeLabel,
                                        color = colors.textSecondary,
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = 9.5.sp,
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
                                                .height(cardDims.insnRow),
                                            verticalAlignment = Alignment.CenterVertically
                                        ) {
                                            Text(
                                                text = insn.addr,
                                                color = colors.textSecondary,
                                                fontFamily = FontFamily.Monospace,
                                                fontSize = 10.sp,
                                                maxLines = 1,
                                                softWrap = false,
                                                modifier = Modifier.width(72.dp)
                                            )
                                            Text(
                                                text = insn.mnemonic,
                                                color = colors.mnemonic,
                                                fontFamily = FontFamily.Monospace,
                                                fontWeight = FontWeight.Normal,
                                                fontSize = 10.sp,
                                                modifier = Modifier.width(mnemonicCol),
                                                maxLines = 1
                                            )
                                            Text(
                                                text = insn.operands,
                                                color = colors.operands,
                                                fontFamily = FontFamily.Monospace,
                                                fontSize = 10.sp,
                                                maxLines = 1,
                                                softWrap = false,
                                                overflow = TextOverflow.Ellipsis,
                                                modifier = Modifier.weight(1f, fill = false)
                                            )
                                            if (hint != null) {
                                                Text(
                                                    text = RETURN_HINT_PREFIX + hint,
                                                    color = colors.annotation,
                                                    fontFamily = FontFamily.Monospace,
                                                    fontSize = 10.sp,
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
                                                text = "RETURN",
                                                color = RedAccent,
                                                fontFamily = FontFamily.Monospace,
                                                fontWeight = FontWeight.Bold,
                                                fontSize = 9.5.sp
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
                                            // control: tap to centre the block it names.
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
                                                        fontFamily = FontFamily.Monospace,
                                                        fontWeight = FontWeight.Bold,
                                                        fontSize = 9.5.sp,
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
                                                        fontFamily = FontFamily.Monospace,
                                                        fontWeight = FontWeight.Bold,
                                                        fontSize = 9.5.sp,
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
}
