package io.elftrace.app.ui.screens

import android.widget.Toast
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.gestures.detectDragGestures
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Undo
import androidx.compose.material.icons.filled.AccountTree
import androidx.compose.material.icons.filled.Bolt
import androidx.compose.material.icons.filled.Build
import androidx.compose.material.icons.filled.CallSplit
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Code
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.SaveAlt
import androidx.compose.material.icons.filled.Star
import androidx.compose.material.icons.filled.Timeline
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.core.content.edit
import io.elftrace.app.core.Clipboard
import io.elftrace.app.core.models.FullListing
import io.elftrace.app.core.models.Instruction
import io.elftrace.app.core.models.ListingData
import io.elftrace.app.core.models.ListingHeader
import io.elftrace.app.core.models.TraceValueReport
import io.elftrace.app.core.models.XRefItem
import io.elftrace.app.ui.theme.*
import io.elftrace.app.viewmodel.ELFTraceViewModel
import io.elftrace.app.viewmodel.Load
import io.elftrace.app.viewmodel.Screen
import kotlinx.coroutines.launch

/**
 * IDA-style whole-image listing: a chip in the Files screen, not a Code tab.
 * Function banners, section names, inline CODE XREF, symbolic operands,
 * full-width operand lines, minimap, address jump and a sheet-style patch grid.
 */
@OptIn(androidx.compose.foundation.ExperimentalFoundationApi::class)
@Composable
internal fun IdaViewPane(viewModel: ELFTraceViewModel, searchQuery: String) {
    val context = LocalContext.current
    val colors = LocalELFTraceColors.current
    val insights = viewModel.insights
    val listingState by insights.listing.state.collectAsState()
    val graphState by insights.callGraph.state.collectAsState()
    val from by insights.listingFrom.collectAsState()
    val pageHistory by insights.listingHistory.collectAsState()
    val currentFile by viewModel.currentFileName.collectAsState()
    val elfInfo by viewModel.elfInfo.collectAsState()
    val fullListing = (listingState as? Load.Done)?.value
    LaunchedEffect(graphState) { if (graphState == Load.Idle) insights.loadCallGraph() }
    Column(Modifier.fillMaxSize()) {
        val currentAddr by viewModel.currentAddress.collectAsState()
        val listState = androidx.compose.foundation.lazy.rememberLazyListState()
        val bookmarked by viewModel.bookmarks.collectAsState()

        val headers = remember(fullListing) {
            fullListing?.headers?.associateBy { it.address } ?: emptyMap()
        }
        // One merged, address-ordered page: code lines plus the data lines
        // (strings, pointer slots) between them.
        val allRows: List<IdaRow> = remember(fullListing) {
            val insRows = (fullListing?.instructions ?: emptyList()).map { IdaRow.Code(it) }
            val dataRows = (fullListing?.data ?: emptyList()).map { IdaRow.Data(it) }
            (insRows + dataRows).sortedBy { it.address }
        }
        // The listing's own filter: mnemonics, operands, addresses, comments
        // and the function a line belongs to.
        val shownRows = remember(allRows, searchQuery, headers) {
            val q = searchQuery.trim()
            if (q.isEmpty()) {
                allRows
            } else {
                allRows.filter { row ->
                    when (row) {
                        is IdaRow.Code -> {
                            val ins = row.ins
                            ins.mnemonic.contains(q, ignoreCase = true) ||
                                (ins.display_op_str ?: ins.op_str).contains(q, ignoreCase = true) ||
                                "0x%08X".format(ins.address).contains(q.removePrefix("0x"), ignoreCase = true) ||
                                (ins.comment?.contains(q, ignoreCase = true) == true) ||
                                headers[ins.address]?.name?.contains(q, ignoreCase = true) == true
                        }
                        is IdaRow.Data ->
                            row.data.value.contains(q, ignoreCase = true) ||
                                "0x%08X".format(row.data.address).contains(q.removePrefix("0x"), ignoreCase = true)
                    }
                }
            }
        }
        var compact by rememberSaveable { mutableStateOf(true) }
        var patchFor by remember { mutableStateOf<Instruction?>(null) }
        var jumpInput by rememberSaveable { mutableStateOf("") }
        var showFunctionIndex by remember { mutableStateOf(false) }
        // Collapsed functions keep their banner; their other lines are hidden.
        val collapsed = remember(currentFile) { mutableStateMapOf<Long, Unit>() }
        val shownWithCollapse by remember(shownRows, collapsed, headers) {
            derivedStateOf { collapseRows(shownRows, headers, collapsed.keys) }
        }
        var fontSize by rememberSaveable { mutableStateOf(10f) }
        var traceReport by remember { mutableStateOf<TraceValueReport?>(null) }
        var showAssemble by remember { mutableStateOf(false) }
        var assembleAddr by remember { mutableStateOf(0L) }
        var assembleText by remember { mutableStateOf("") }
        var showRename by remember { mutableStateOf(false) }
        var renameAddr by remember { mutableStateOf(0L) }
        var renameText by remember { mutableStateOf("") }
        var showPropagate by remember { mutableStateOf(false) }
        var propagateAddr by remember { mutableStateOf(0L) }
        var showFrida by remember { mutableStateOf(false) }
        var fridaText by remember { mutableStateOf("") }
        var xrefsList by remember { mutableStateOf<List<XRefItem>>(emptyList()) }
        var xrefDialogTitle by remember { mutableStateOf("") }
        var showXrefDialog by remember { mutableStateOf(false) }
        val undoDepth by viewModel.undoDepth.collectAsState()
        val functionList = fullListing?.headers.orEmpty()
        // The first caller of each function, for the CODE XREF notes.
        val callers = remember(graphState) {
            val rows = (graphState as? Load.Done)?.value?.rows.orEmpty()
            rows.asReversed().associateBy { it.to }
        }
        // Back and forward through the addresses jumped from.
        val jumpHistory = remember(currentFile) { mutableStateListOf<Long>() }
        val forwardHistory = remember(currentFile) { mutableStateListOf<Long>() }
        val scope = rememberCoroutineScope()
        val bookmarkedAddrs = remember(bookmarked) { bookmarked.map { it.address }.toSet() }
        var jumpAnchor by remember { mutableStateOf(0L) }
        // The line to scroll to once the page that has it is on screen.
        var pending by remember(currentFile) { mutableStateOf<Long?>(null) }

        fun here(): Long? = shownWithCollapse.getOrNull(listState.firstVisibleItemIndex)?.address
        fun show(address: Long) {
            if (fullListing == null || !onPage(fullListing, from, address)) insights.openListing(address)
            pending = address
        }
        fun jumpTo(address: Long) {
            here()?.let(jumpHistory::add)
            forwardHistory.clear()
            jumpAnchor = address
            show(address)
        }

        // Reopen where the reader was in this file.
        val positions = remember { context.getSharedPreferences("ida_view", android.content.Context.MODE_PRIVATE) }
        LaunchedEffect(currentFile) {
            val at = positions.getLong("at_$currentFile", -1)
            if (listingState == Load.Idle) {
                val page = positions.getLong("page_$currentFile", 0)
                if (page > 0) insights.openListing(page) else insights.loadListing()
            }
            if (at >= 0) pending = at
        }
        LaunchedEffect(listingState) { if (listingState == Load.Idle) insights.loadListing() }
        LaunchedEffect(pending, shownWithCollapse) {
            val target = pending ?: return@LaunchedEffect
            val page = fullListing ?: return@LaunchedEffect
            // Into a collapsed function: open it, and scroll once it is.
            val owner = headers.keys.filter { it <= target }.maxOrNull()
            if (owner != null && owner in collapsed) {
                collapsed.remove(owner)
                return@LaunchedEffect
            }
            if (onPage(page, from, target)) {
                val index = shownWithCollapse.indexOfFirst { it.address >= target }
                if (index >= 0) {
                    listState.scrollToItem(index)
                } else {
                    Toast.makeText(context, "Address not in the listing", Toast.LENGTH_SHORT).show()
                }
            }
            pending = null
        }
        LaunchedEffect(fullListing, searchQuery) {
            // Read in the flow, not in composition: a scroll recomposes nothing else.
            snapshotFlow { listState.firstVisibleItemIndex }.collect {
                val at = here()
                if (at != null && pending == null && searchQuery.isBlank()) {
                    positions.edit {
                        putLong("page_$currentFile", from)
                        putLong("at_$currentFile", at)
                    }
                }
            }
        }

        // A jump asked for by another screen (e.g. Disasm's "Go to IDA View").
        val idaJump by viewModel.idaJumpTarget.collectAsState()
        LaunchedEffect(idaJump, listingState) {
            val target = idaJump ?: return@LaunchedEffect
            if (fullListing == null) return@LaunchedEffect
            viewModel.idaJumpTarget.value = null
            jumpTo(target)
        }

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
                .padding(bottom = 2.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                "${shownWithCollapse.size} of ${allRows.size} lines",
                color = colors.textSecondary, fontSize = 10.sp,
                modifier = Modifier.padding(end = 6.dp)
            )
            if (jumpHistory.isNotEmpty()) {
                IdaAction("BACK") {
                    val address = jumpHistory.removeAt(jumpHistory.lastIndex)
                    here()?.let(forwardHistory::add)
                    show(address)
                }
            }
            if (forwardHistory.isNotEmpty()) {
                IdaAction("FWD") {
                    val address = forwardHistory.removeAt(forwardHistory.lastIndex)
                    here()?.let(jumpHistory::add)
                    show(address)
                }
            }
            IdaAction(if (compact) "COMFORT" else "COMPACT") { compact = !compact }
            IdaAction("COPY") {
                val text = shownWithCollapse.joinToString("\n", transform = ::plainLine)
                Clipboard.copy(context, text, "ELFTrace listing")
            }
            IdaAction("FUNCS") { showFunctionIndex = !showFunctionIndex }
            // In-listing text size, since the zoom gesture was removed.
            IdaAction("A-") { fontSize = (fontSize - 1f).coerceAtLeast(8f) }
            IdaAction("A+") { fontSize = (fontSize + 1f).coerceAtMost(16f) }
            IdaAction("RANGE") {
                // Between the current address and the last jump, so a block can
                // be lifted out without selecting line by line.
                val anchor = viewModel.currentAddress.value
                val range = minOf(anchor, jumpAnchor)..maxOf(anchor, jumpAnchor)
                val text = shownWithCollapse.filter { it.address in range }.joinToString("\n", transform = ::plainLine)
                if (text.isEmpty()) {
                    Toast.makeText(context, "No lines in that range", Toast.LENGTH_SHORT).show()
                } else {
                    Clipboard.copy(context, text, "ELFTrace range")
                }
            }
        }

        // Pages of the listing.
        if (from > 0 || pageHistory.isNotEmpty() || fullListing?.next != null) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    if (from > 0) "From 0x%08X".format(from) else tr("From the start"),
                    color = colors.textSecondary, fontSize = 10.sp,
                    modifier = Modifier.weight(1f)
                )
                if (pageHistory.isNotEmpty()) IdaAction("‹ PREV PAGE") { insights.previousListing() }
                if (from > 0) {
                    IdaAction("START") {
                        insights.openListing(0)
                        scope.launch { listState.scrollToItem(0) }
                    }
                }
                fullListing?.next?.let { next ->
                    IdaAction("NEXT PAGE ›") {
                        insights.openListing(next)
                        scope.launch { listState.scrollToItem(0) }
                    }
                }
            }
        }

        // Address jump: accepts 0x-prefixed or bare hex, on this page or any other.
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier
                .fillMaxWidth()
                .background(colors.card, RoundedCornerShape(8.dp))
                .padding(horizontal = 8.dp, vertical = 2.dp)
        ) {
            BasicTextField(
                value = jumpInput,
                onValueChange = { jumpInput = it },
                singleLine = true,
                textStyle = TextStyle(
                    color = colors.textPrimary,
                    fontFamily = LocalCodeFontFamily.current,
                    fontSize = 11.sp
                ),
                cursorBrush = SolidColor(colors.primary),
                modifier = Modifier.weight(1f),
                decorationBox = { inner ->
                    if (jumpInput.isEmpty()) {
                        Text(
                            tr("Jump to address"),
                            color = colors.textSecondary,
                            fontFamily = LocalCodeFontFamily.current,
                            fontSize = 11.sp
                        )
                    }
                    inner()
                }
            )
            IdaAction("GO") {
                val address = jumpInput.trim().removePrefix("0x").removePrefix("0X").toLongOrNull(16)
                if (address == null) {
                    Toast.makeText(context, "Enter a hex address", Toast.LENGTH_SHORT).show()
                } else {
                    jumpTo(address)
                }
            }
        }

        // Function index: the routines on this page, tap to jump.
        if (showFunctionIndex) {
            Text(
                "${functionList.size} of ${fullListing?.functions ?: 0} functions are on this page",
                color = colors.textSecondary, fontSize = 10.sp
            )
            LazyColumn(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 160.dp)
                    .background(colors.surface, RoundedCornerShape(8.dp))
            ) {
                items(functionList, key = { "${it.address}-${it.name}" }) { header ->
                    Text(
                        "%08X  %s".format(header.address, header.name),
                        color = colors.primary,
                        fontFamily = LocalCodeFontFamily.current,
                        fontSize = 10.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable {
                                jumpTo(header.address)
                                showFunctionIndex = false
                            }
                            .padding(horizontal = 8.dp, vertical = 4.dp)
                    )
                }
            }
        }

        if (fullListing == null) {
            LoadContent(listingState, "Reading the code…", insights::loadListing) {}
        } else if (allRows.isEmpty()) {
            Text("Nothing at or after 0x%08X.".format(from), color = colors.textSecondary, fontSize = 12.sp)
        }

        Box(Modifier.fillMaxWidth().weight(1f, fill = false)) {
            LazyColumn(
                state = listState,
                modifier = Modifier.fillMaxSize().padding(end = 8.dp),
                flingBehavior = rememberMomentumFlingBehavior(),
                verticalArrangement = Arrangement.spacedBy(1.dp)
            ) {
                itemsIndexed(
                    items = shownWithCollapse,
                    key = { index, row -> "ida-$index-${row.address}" },
                    contentType = { _, _ -> "ida_line" }
                ) { index, row ->
                    // Data lines render as one compact line; code lines keep
                    // the full instruction row below.
                    if (row is IdaRow.Data) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 4.dp, vertical = if (compact) 1.dp else 3.dp)
                        ) {
                            Text(
                                "${index + 1}",
                                color = colors.textSecondary.copy(alpha = 0.6f),
                                fontFamily = LocalCodeFontFamily.current,
                                fontSize = 9.sp,
                                maxLines = 1,
                                softWrap = false,
                                modifier = Modifier.width(38.dp)
                            )
                            Text(
                                "0x%08X".format(row.data.address),
                                color = colors.address,
                                fontFamily = LocalCodeFontFamily.current,
                                fontSize = fontSize.sp,
                                maxLines = 1,
                                modifier = Modifier.padding(end = 4.dp).widthIn(min = 82.dp)
                            )
                            Text(
                                when {
                                    row.data.kind == "string" -> "dc.b"
                                    elfInfo?.is_64 == false -> "dc.d"
                                    else -> "dc.q"
                                },
                                color = colors.hexBytes,
                                fontFamily = LocalCodeFontFamily.current,
                                fontSize = 9.5.sp,
                                maxLines = 1,
                                modifier = Modifier.width(40.dp)
                            )
                            Text(
                                row.data.value,
                                color = if (row.data.kind == "string") colors.textPrimary else colors.annotation,
                                fontFamily = LocalCodeFontFamily.current,
                                fontSize = (fontSize - 0.5f).coerceAtLeast(8f).sp,
                                maxLines = 3
                            )
                        }
                        return@itemsIndexed
                    }
                    val ins = (row as IdaRow.Code).ins
                    Column(Modifier.fillMaxWidth()) {
                        // IDA prints a banner before each routine.
                        val header = headers[ins.address]
                        val closed = header != null && collapsed.containsKey(header.address)
                        if (header != null) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .background(colors.primary.copy(alpha = 0.08f))
                                    .clickable(
                                        onClickLabel = if (closed) "Expand function" else "Collapse function"
                                    ) {
                                        if (closed) {
                                            collapsed.remove(header.address)
                                        } else {
                                            collapsed[header.address] = Unit
                                        }
                                    }
                                    .padding(horizontal = 4.dp, vertical = 3.dp)
                            ) {
                                Text(
                                    "; ===== SUBROUTINE =====",
                                    color = colors.textSecondary,
                                    fontFamily = LocalCodeFontFamily.current,
                                    fontSize = 8.5.sp
                                )
                                Spacer(Modifier.width(6.dp))
                                Text(
                                    header.name,
                                    color = colors.primary,
                                    fontFamily = LocalCodeFontFamily.current,
                                    fontSize = 10.sp,
                                    fontWeight = FontWeight.Bold,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f, fill = false)
                                )
                                if (header.thumb) {
                                    Spacer(Modifier.width(6.dp))
                                    MetaChip("THUMB")
                                }
                                Spacer(Modifier.weight(1f))
                                Text(if (closed) "▸" else "▾", color = colors.textSecondary, fontSize = 9.sp)
                            }
                        }
                        if (!closed) {
                            // A caller reference (IDA's `; CODE XREF:`) stands above
                            // its line; tapping it goes to the caller.
                            callers[ins.address]?.let { xref ->
                                Text(
                                    "; CODE XREF: ${xref.from_name}",
                                    color = colors.textSecondary.copy(alpha = 0.8f),
                                    fontFamily = LocalCodeFontFamily.current,
                                    fontSize = 8.5.sp,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier
                                        .padding(start = 42.dp)
                                        .clickable { jumpTo(xref.from) }
                                        .padding(vertical = 1.dp)
                                )
                            }
                            // The whole instruction is one target, both of its lines.
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .background(
                                        if (currentAddr == ins.address) {
                                            colors.primary.copy(alpha = 0.10f)
                                        } else {
                                            Color.Transparent
                                        }
                                    )
                                    .combinedClickable(
                                        onClick = {
                                            viewModel.selectFunction(ins.address, ins.mnemonic)
                                            viewModel.codeSubTab.value = 0
                                        },
                                        onLongClick = { patchFor = ins }
                                    )
                                    .padding(horizontal = 4.dp, vertical = if (compact) 1.dp else 3.dp)
                            ) {
                                Row(verticalAlignment = Alignment.Top) {
                                    Text(
                                        "${index + 1}",
                                        color = colors.textSecondary.copy(alpha = 0.6f),
                                        fontFamily = LocalCodeFontFamily.current,
                                        fontSize = 9.sp,
                                        maxLines = 1,
                                        softWrap = false,
                                        overflow = TextOverflow.Visible,
                                        modifier = Modifier.width(38.dp).padding(top = 1.dp)
                                    )
                                    Text(
                                        (if (ins.address in bookmarkedAddrs) "★ " else "") +
                                            "0x%08X".format(ins.address),
                                        color = if (ins.address in bookmarkedAddrs) colors.annotation else colors.address,
                                        fontFamily = LocalCodeFontFamily.current,
                                        fontSize = fontSize.sp,
                                        maxLines = 1,
                                        modifier = Modifier.padding(end = 4.dp).widthIn(min = 82.dp)
                                    )
                                    ins.section?.let { section ->
                                        Text(
                                            "${section.trimStart('.')}:",
                                            color = colors.textSecondary.copy(alpha = 0.7f),
                                            fontFamily = LocalCodeFontFamily.current,
                                            fontSize = (fontSize - 1f).coerceAtLeast(7f).sp,
                                            maxLines = 1,
                                            modifier = Modifier.width(52.dp)
                                        )
                                    }
                                    Text(
                                        ins.bytesHex,
                                        color = colors.hexBytes,
                                        fontFamily = LocalCodeFontFamily.current,
                                        fontSize = 9.5.sp,
                                        maxLines = 1,
                                        softWrap = false,
                                        modifier = Modifier.padding(end = 4.dp).widthIn(min = 80.dp)
                                    )
                                }
                                // Mnemonic, operands and the IDA annotations get the
                                // width below: the fixed columns leave no room for
                                // them, which truncated every long operand to "...".
                                Column(Modifier.padding(start = 38.dp)) {
                                    Row(verticalAlignment = Alignment.Top) {
                                        Text(
                                            ins.mnemonic,
                                            color = colors.mnemonic,
                                            fontFamily = LocalCodeFontFamily.current,
                                            fontSize = 10.sp,
                                            fontWeight = FontWeight.Bold,
                                            maxLines = 1,
                                            softWrap = false,
                                            modifier = Modifier.padding(end = 4.dp).widthIn(min = 52.dp)
                                        )
                                        Text(
                                            operandText(
                                                ins.display_op_str ?: ins.op_str,
                                                colors,
                                                symbolic = ins.display_op_str != null
                                            ),
                                            color = colors.textPrimary,
                                            fontFamily = LocalCodeFontFamily.current,
                                            fontSize = 10.sp,
                                            maxLines = 3,
                                            modifier = Modifier.weight(1f)
                                        )
                                    }
                                    // IDA prints the resolved target beside a branch;
                                    // tapping it goes there.
                                    val targetName = ins.target?.let { headers[it]?.name ?: "loc_%08X".format(it) }
                                    ins.target?.let { target: Long ->
                                        Text(
                                            "-> $targetName",
                                            color = colors.primary.copy(alpha = 0.85f),
                                            fontFamily = LocalCodeFontFamily.current,
                                            fontSize = 9.sp,
                                            maxLines = 1,
                                            modifier = Modifier
                                                .clickable { jumpTo(target) }
                                                .padding(vertical = 1.dp)
                                        )
                                    }
                                    val comment = idaComment(ins.comment, targetName)
                                    if (comment != null) {
                                        Text(
                                            "; $comment",
                                            color = colors.annotation,
                                            fontFamily = LocalCodeFontFamily.current,
                                            fontSize = 9.sp,
                                            maxLines = 2
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
            // Minimap: the page as one thin strip with the visible window
            // marked; drag it to scroll.
            val total = shownWithCollapse.size
            if (total > 0) {
                val visible by remember {
                    derivedStateOf {
                        listState.firstVisibleItemIndex to
                            (listState.firstVisibleItemIndex + listState.layoutInfo.visibleItemsInfo.size)
                    }
                }
                Spacer(
                    Modifier
                        .align(Alignment.CenterEnd)
                        .width(10.dp)
                        .fillMaxHeight()
                        .padding(vertical = 4.dp)
                        .pointerInput(total) {
                            detectDragGestures { change, _ ->
                                val fraction = (change.position.y / size.height).coerceIn(0f, 1f)
                                scope.launch {
                                    listState.scrollToItem((fraction * total).toInt().coerceIn(0, total - 1))
                                }
                            }
                        }
                        .drawWithCache {
                            val step = size.height / total
                            val inset = 2.dp.toPx()
                            val width = size.width - 2 * inset
                            // Data lines are marked, once per pixel row at most.
                            val marks = shownWithCollapse.withIndex()
                                .filter { it.value is IdaRow.Data }
                                .map { (it.index * step).toInt() }
                                .distinct()
                            onDrawBehind {
                                drawRect(Color.Gray.copy(alpha = 0.25f), Offset(inset, 0f), Size(width, size.height))
                                marks.forEach { y ->
                                    drawRect(
                                        Color(0xFF9E9E9E).copy(alpha = 0.5f),
                                        Offset(inset, y.toFloat()),
                                        Size(width, step.coerceAtLeast(1f))
                                    )
                                }
                                val (first, last) = visible
                                drawRoundRect(
                                    color = Color(0x33FFFFFF),
                                    topLeft = Offset(0f, first * step),
                                    size = Size(size.width, (last - first).coerceAtLeast(1) * step),
                                    cornerRadius = androidx.compose.ui.geometry.CornerRadius(inset)
                                )
                            }
                        }
                )
            }
        }

        // Long-press patch menu, the same presets as Disasm.
        // The same sheet shape as Disasm/Flowchart: address and decoded
        // text at the top, a PATCH grid, action tiles and a footer.
        patchFor?.let { ins ->
            val patchLabel = "${ins.mnemonic} ${ins.op_str}".trim()
            Dialog(
                onDismissRequest = { patchFor = null },
                properties = androidx.compose.ui.window.DialogProperties(usePlatformDefaultWidth = false)
            ) {
                Surface(
                    shape = RoundedCornerShape(20.dp),
                    color = colors.surface,
                    border = androidx.compose.foundation.BorderStroke(1.dp, colors.border),
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 20.dp, vertical = 16.dp)
                        .heightIn(max = dialogMaxHeight(0.74f, 460.dp))
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .verticalScroll(rememberScrollState())
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(start = 16.dp, end = 6.dp, top = 8.dp),
                            verticalAlignment = Alignment.Top
                        ) {
                            Column(Modifier.weight(1f).padding(top = 2.dp)) {
                                Text(
                                    "0x%08X".format(ins.address),
                                    fontFamily = LocalCodeFontFamily.current,
                                    fontSize = 11.sp,
                                    color = colors.address,
                                    fontWeight = FontWeight.Medium
                                )
                                Spacer(Modifier.height(1.dp))
                                Text(
                                    patchLabel,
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
                                    Clipboard.copy(
                                        context,
                                        "0x%08X  %s".format(ins.address, patchLabel),
                                        "ELFTrace line"
                                    )
                                },
                                modifier = Modifier.size(40.dp)
                            ) {
                                Icon(
                                    Icons.Default.ContentCopy,
                                    contentDescription = "Copy instruction",
                                    tint = colors.textSecondary,
                                    modifier = Modifier.size(17.dp)
                                )
                            }
                        }

                        Spacer(Modifier.height(6.dp))
                        Text(
                            tr("PATCH"),
                            color = colors.textSecondary,
                            fontSize = 10.sp,
                            fontWeight = FontWeight.SemiBold,
                            letterSpacing = 0.8.sp,
                            modifier = Modifier.padding(horizontal = 16.dp)
                        )
                        Spacer(Modifier.height(6.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp),
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            listOf(1 to "NOP", 3 to "False", 2 to "True", 4 to "Void").forEach { (type, label) ->
                                Box(
                                    modifier = Modifier
                                        .weight(1f)
                                        .clip(RoundedCornerShape(9.dp))
                                        .background(colors.card)
                                        .border(1.dp, colors.border, RoundedCornerShape(9.dp))
                                        .clickable {
                                            patchFor = null
                                            viewModel.applyQuickPatch(ins.address, type) { result ->
                                                Toast.makeText(
                                                    context,
                                                    if (result.success) "Patched $label" else (result.error ?: "Patch failed"),
                                                    Toast.LENGTH_SHORT
                                                ).show()
                                            }
                                        }
                                        .padding(vertical = 10.dp),
                                    contentAlignment = Alignment.Center
                                ) {
                                    Text(label, color = colors.textPrimary, fontSize = 12.sp, fontWeight = FontWeight.Medium)
                                }
                            }
                        }

                        Spacer(Modifier.height(10.dp))
                        Column(
                            modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                SheetTile("Open in Disasm", Icons.Default.Code, Modifier.weight(1f), 58.dp) {
                                    patchFor = null
                                    viewModel.selectFunction(ins.address, ins.mnemonic)
                                    viewModel.codeSubTab.value = 0
                                    viewModel.navigateTo(Screen.Code)
                                }
                                SheetTile("Find XREFs", Icons.Default.AccountTree, Modifier.weight(1f), 58.dp) {
                                    patchFor = null
                                    viewModel.loadXrefsFor(ins.address) { list ->
                                        xrefsList = list
                                        xrefDialogTitle = "XREFs to 0x%08X".format(ins.address)
                                        showXrefDialog = true
                                    }
                                }
                                SheetTile("Assemble", Icons.Default.Build, Modifier.weight(1f), 58.dp) {
                                    patchFor = null
                                    assembleAddr = ins.address
                                    assembleText = patchLabel
                                    showAssemble = true
                                }
                            }
                            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                SheetTile("Rename", Icons.Default.Edit, Modifier.weight(1f), 58.dp) {
                                    patchFor = null
                                    // The page may start inside the function, so its
                                    // banner is not on it.
                                    val header = headers.entries
                                        .filter { it.key <= ins.address }
                                        .maxByOrNull { it.key }?.value
                                    val start = header?.address
                                        ?: viewModel.elfInfo.value?.functionStart(ins.address)
                                        ?: ins.address
                                    renameAddr = start
                                    renameText = header?.name ?: viewModel.selectedSymbolName.value
                                    showRename = true
                                }
                                SheetTile("Propagate", Icons.Default.CallSplit, Modifier.weight(1f), 58.dp) {
                                    patchFor = null
                                    propagateAddr = ins.address
                                    showPropagate = true
                                }
                                SheetTile("Frida", Icons.Default.Bolt, Modifier.weight(1f), 58.dp) {
                                    patchFor = null
                                    fridaText = generateFridaHook(
                                        viewModel.currentFileName.value.ifEmpty { "libtarget.so" },
                                        headers[ins.address]?.name.orEmpty(),
                                        ins.address,
                                        isThumbCode(viewModel.elfInfo.value, ins.address)
                                    )
                                    showFrida = true
                                }
                            }
                            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                SheetTile(
                                    if (undoDepth > 0) tr("Undo (%s)", undoDepth) else "Undo",
                                    Icons.AutoMirrored.Filled.Undo,
                                    Modifier.weight(1f),
                                    46.dp
                                ) {
                                    patchFor = null
                                    viewModel.undoLastPatch { addr ->
                                        Toast.makeText(
                                            context,
                                            if (addr >= 0) "Undid patch at 0x${addr.toString(16)}" else "Nothing to undo",
                                            Toast.LENGTH_SHORT
                                        ).show()
                                    }
                                }
                                SheetTile("Export", Icons.Default.SaveAlt, Modifier.weight(1f), 46.dp) {
                                    patchFor = null
                                    viewModel.savePatchedBinary(context) { outcome ->
                                        val message = when (outcome) {
                                            is ELFTraceViewModel.SaveOutcome.Public -> "Saved to ${outcome.path}"
                                            ELFTraceViewModel.SaveOutcome.Failed -> "Failed to export binary"
                                        }
                                        Toast.makeText(context, message, Toast.LENGTH_LONG).show()
                                    }
                                }
                                SheetTile("Bookmark", Icons.Default.Star, Modifier.weight(1f), 46.dp) {
                                    patchFor = null
                                    viewModel.toggleBookmark(ins.address, ins.mnemonic)
                                    Toast.makeText(context, "Bookmark toggled", Toast.LENGTH_SHORT).show()
                                }
                            }
                            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                SheetTile("Trace", Icons.Default.Timeline, Modifier.weight(1f), 46.dp) {
                                    patchFor = null
                                    viewModel.loadTraceValue(
                                        ins.address,
                                        viewModel.traceDefaultRegister()
                                    ) { report -> traceReport = report }
                                }
                                SheetTile("Copy line", Icons.Default.ContentCopy, Modifier.weight(1f), 46.dp) {
                                    patchFor = null
                                    Clipboard.copy(
                                        context,
                                        "%08X  %-12s %-8s %s".format(
                                            ins.address, ins.bytesHex, ins.mnemonic, ins.op_str
                                        ),
                                        "ELFTrace line"
                                    )
                                }
                                SheetTile("Cancel", Icons.Default.Close, Modifier.weight(1f), 46.dp) {
                                    patchFor = null
                                }
                            }
                        }
                        Spacer(Modifier.height(14.dp))
                    }
                }
            }
        }
        if (showXrefDialog) {
            XrefListDialog(
                title = xrefDialogTitle,
                refs = xrefsList,
                onPick = { ref ->
                    showXrefDialog = false
                    jumpTo(ref.from_address)
                },
                onDismiss = { showXrefDialog = false }
            )
        }

        if (showAssemble) {
            IdaTextDialog(
                title = "Assemble / Edit Instruction",
                subtitle = "Assembly or 4-byte hex, e.g. b #0x37d58, nop, or C4 26 00 14",
                value = assembleText,
                onValueChange = { assembleText = it },
                confirmLabel = "Patch",
                onConfirm = {
                    viewModel.assemblePatch(assembleAddr, assembleText) { res ->
                        Toast.makeText(
                            context,
                            if (res.success) "Patched: ${res.patch_type}" else "Error: ${res.error}",
                            Toast.LENGTH_SHORT
                        ).show()
                    }
                    showAssemble = false
                },
                onDismiss = { showAssemble = false }
            )
        }

        if (showRename) {
            IdaTextDialog(
                title = "Rename function",
                subtitle = "The name is saved with this binary's workspace.",
                value = renameText,
                onValueChange = { renameText = it },
                confirmLabel = "Rename",
                onConfirm = {
                    viewModel.renameFunction(renameAddr, renameText) { ok ->
                        Toast.makeText(
                            context,
                            if (ok) "Renamed" else "Rename failed",
                            Toast.LENGTH_SHORT
                        ).show()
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
                            Toast.makeText(
                                context,
                                "${report.total_candidates} candidate(s)",
                                Toast.LENGTH_SHORT
                            ).show()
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
            IdaTextDialog(
                title = "Frida hook",
                subtitle = "Copied as-is; adjust the module name if needed.",
                value = fridaText,
                onValueChange = { fridaText = it },
                confirmLabel = "Copy",
                onConfirm = {
                    Clipboard.copy(context, fridaText)
                    Toast.makeText(context, "Copied Frida script", Toast.LENGTH_SHORT).show()
                    showFrida = false
                },
                onDismiss = { showFrida = false }
            )
        }

        traceReport?.let { report ->
            AlertDialog(
                onDismissRequest = { traceReport = null },
                title = { Text("Trace · ${report.target}", fontFamily = LocalCodeFontFamily.current, fontSize = 13.sp) },
                text = {
                    Column {
                        if (report.error != null) {
                            Text(report.error, color = colors.changedReg, fontSize = 12.sp)
                        } else {
                            Text("origin: ${report.origin}", color = colors.textSecondary, fontSize = 11.sp)
                            Spacer(Modifier.height(4.dp))
                            LazyColumn(modifier = Modifier.heightIn(max = 240.dp)) {
                                items(report.steps, key = { "${it.address}-${it.role}-${it.instruction}" }) { step ->
                                    Row(Modifier.fillMaxWidth().padding(vertical = 2.dp)) {
                                        Text(
                                            "%08X".format(step.address),
                                            color = colors.address,
                                            fontFamily = LocalCodeFontFamily.current,
                                            fontSize = 10.sp,
                                            modifier = Modifier.width(72.dp)
                                        )
                                        Column(Modifier.weight(1f)) {
                                            Text(
                                                step.instruction,
                                                color = colors.textPrimary,
                                                fontFamily = LocalCodeFontFamily.current,
                                                fontSize = 10.sp
                                            )
                                            if (step.note.isNotEmpty()) {
                                                Text(step.note, color = colors.textSecondary, fontSize = 9.sp)
                                            }
                                        }
                                        Text(
                                            step.role,
                                            color = colors.annotation,
                                            fontSize = 9.sp
                                        )
                                    }
                                }
                            }
                        }
                    }
                },
                confirmButton = {
                    TextButton(onClick = { traceReport = null }) { Text("CLOSE") }
                }
            )
        }
    }
}

/**
 * Operands with registers and immediates in their own colours, IDA-style:
 * registers take the theme's register tint, `#0x..` immediates the annotation
 * tint, everything else stays the plain operand colour.
 */
private fun operandText(
    operands: String,
    colors: io.elftrace.app.ui.theme.ELFTraceColors,
    symbolic: Boolean = false
): androidx.compose.ui.text.AnnotatedString = buildAnnotatedString {
    val register = Regex("""\b(x\d{1,2}|w\d{1,2}|sp|wsp|xzr|wzr|r\d{1,2}|lr|pc|sb|sl|ip|fp|rax|rbx|rcx|rdx|rdi|rsi|rbp|rsp|eax|ebx|ecx|edx|edi|esi|ebp|esp)\b""")
    val immediate = Regex("""#?(0x[0-9a-fA-F]+|#\d+)""")
    val marks = sortedMapOf<Int, Pair<Int, androidx.compose.ui.graphics.Color>>()
    register.findAll(operands).forEach { marks[it.range.first] = it.range.last + 1 to colors.register }
    immediate.findAll(operands).forEach { marks[it.range.first] = it.range.last + 1 to colors.annotation }
    if (symbolic) {
        // Resolved symbol names / @PAGE / @PAGEOFF stand out from registers.
        Regex("""\b[A-Za-z_.][A-Za-z0-9_.$@:]*\b""").findAll(operands).forEach { m ->
            if (marks.keys.none { it in m.range }) {
                marks[m.range.first] = m.range.last + 1 to colors.primary
            }
        }
    }
    var cursor = 0
    for ((start, mark) in marks) {
        if (start < cursor) continue
        if (start > cursor) {
            withStyle(androidx.compose.ui.text.SpanStyle(color = colors.operands)) {
                append(operands.substring(cursor, start))
            }
        }
        withStyle(androidx.compose.ui.text.SpanStyle(color = mark.second)) {
            append(operands.substring(start, mark.first))
        }
        cursor = mark.first
    }
    if (cursor < operands.length) {
        withStyle(androidx.compose.ui.text.SpanStyle(color = colors.operands)) {
            append(operands.substring(cursor))
        }
    }
}

/** The places that refer to an address; [onPick] opens one. */
@Composable
internal fun XrefListDialog(title: String, refs: List<XRefItem>, onPick: (XRefItem) -> Unit, onDismiss: () -> Unit) {
    val colors = LocalELFTraceColors.current
    Dialog(onDismissRequest = onDismiss) {
        Surface(
            shape = RoundedCornerShape(16.dp),
            color = colors.surface,
            border = androidx.compose.foundation.BorderStroke(1.dp, colors.border),
            modifier = Modifier.fillMaxWidth().heightIn(max = dialogMaxHeight())
        ) {
            Column(Modifier.fillMaxWidth().padding(16.dp)) {
                Text(title, color = colors.primary, fontSize = 15.sp, fontWeight = FontWeight.Bold)
                Spacer(Modifier.height(8.dp))
                if (refs.isEmpty()) {
                    Text(
                        "No callers or references found for this address in the binary.",
                        color = colors.textSecondary, fontSize = 12.sp
                    )
                } else {
                    LazyColumn(
                        modifier = Modifier.weight(1f, fill = false),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        items(refs) { ref ->
                            Column(
                                Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(8.dp))
                                    .background(colors.card)
                                    .clickable { onPick(ref) }
                                    .padding(horizontal = 10.dp, vertical = 6.dp)
                            ) {
                                Text(
                                    "[${ref.kind}] in ${ref.caller_func ?: "sub_%06X".format(ref.from_address)}",
                                    color = colors.annotation,
                                    fontFamily = LocalCodeFontFamily.current,
                                    fontSize = 11.sp
                                )
                                Text(
                                    "0x%08X: %s".format(ref.from_address, ref.instruction),
                                    color = colors.textSecondary,
                                    fontFamily = LocalCodeFontFamily.current,
                                    fontSize = 11.sp
                                )
                            }
                        }
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth().padding(top = 10.dp),
                    horizontalArrangement = Arrangement.End
                ) {
                    DialogCloseButton(onClick = onDismiss)
                }
            }
        }
    }
}

/** A call's comment is often just the name its "->" link already shows; null then. */
internal fun idaComment(comment: String?, targetName: String?): String? =
    comment?.removePrefix(";")?.trim()?.takeIf { it.isNotEmpty() && it != targetName }

/** Whether the page starting at [from] is the one that shows [address]. */
internal fun onPage(page: FullListing, from: Long, address: Long): Boolean =
    address >= from && page.next.let { it == null || address < it }

/** [rows] without the lines of collapsed functions, keeping each banner's row. */
internal fun collapseRows(rows: List<IdaRow>, headers: Map<Long, ListingHeader>, collapsed: Set<Long>): List<IdaRow> {
    if (collapsed.isEmpty()) return rows
    var closed = false
    return rows.filter { row ->
        when {
            // Data lines belong to no function.
            row is IdaRow.Data -> {
                closed = false
                true
            }
            row.address in headers -> {
                closed = row.address in collapsed
                true
            }
            else -> !closed
        }
    }
}

private fun plainLine(row: IdaRow): String = when (row) {
    is IdaRow.Code -> "%08X  %-12s %-8s %s".format(
        row.ins.address, row.ins.bytesHex, row.ins.mnemonic, row.ins.op_str
    )
    is IdaRow.Data -> "%08X  %-12s ; %s".format(row.data.address, "", row.data.value)
}

@Composable
private fun IdaAction(label: String, onClick: () -> Unit) {
    Text(
        tr(label),
        color = LocalELFTraceColors.current.primary,
        fontSize = 9.sp,
        fontWeight = FontWeight.Bold,
        maxLines = 1,
        modifier = Modifier.clickable(onClick = onClick).padding(6.dp)
    )
}

/** A listing row: a decoded instruction or a data line, both address-ordered. */
internal sealed class IdaRow(val address: Long) {
    class Code(val ins: Instruction) : IdaRow(ins.address)
    class Data(val data: ListingData) : IdaRow(data.address)
}

/** One icon-over-label tile in a sheet's action grid. */
@Composable
private fun SheetTile(
    label: String,
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    modifier: Modifier = Modifier,
    height: androidx.compose.ui.unit.Dp = 58.dp,
    tint: Color? = null,
    onClick: () -> Unit
) {
    val colors = LocalELFTraceColors.current
    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
        modifier = modifier
            .height(height)
            .clip(RoundedCornerShape(10.dp))
            .background(colors.card)
            .border(1.dp, colors.border, RoundedCornerShape(10.dp))
            .clickable(onClick = onClick)
    ) {
        Icon(icon, contentDescription = null, tint = tint ?: colors.primary, modifier = Modifier.size(16.dp))
        Spacer(Modifier.height(3.dp))
        Text(
            tr(label),
            color = tint ?: colors.textPrimary,
            fontSize = 10.sp,
            maxLines = 1
        )
    }
}

/** A small input dialog shared by Assemble, Rename and Frida in the IDA View sheet. */
@Composable
private fun IdaTextDialog(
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
            border = androidx.compose.foundation.BorderStroke(1.dp, colors.border),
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
                    textStyle = LocalTextStyle.current.copy(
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
