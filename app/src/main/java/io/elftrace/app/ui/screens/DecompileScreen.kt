package io.elftrace.app.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.scrollBy
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.foundation.text.input.clearText
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ChevronLeft
import androidx.compose.material.icons.filled.ChevronRight
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.FileDownload
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.snapshots.SnapshotStateMap
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.LinkAnnotation
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.text.TextLinkStyles
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.elftrace.app.ui.OnKeyCommand
import io.elftrace.app.ui.copyText
import io.elftrace.app.ui.theme.*
import io.elftrace.app.ui.theme.LocalCodeFontFamily
import io.elftrace.app.viewmodel.CodeName
import io.elftrace.app.viewmodel.CodeNames
import io.elftrace.app.viewmodel.CodeVariable
import io.elftrace.app.viewmodel.CodeVariables
import io.elftrace.app.viewmodel.ELFTraceViewModel
import io.elftrace.app.viewmodel.ExportPhase
import io.elftrace.app.viewmodel.KeyCommand
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

private fun cleanPseudoC(raw: String): String {
    if (raw.isBlank()) return raw
    val voidLineRegex = Regex("""^\s*\(void\)\w+;\s*$""")
    return raw.lines()
        .filterNot { voidLineRegex.matches(it) }
        .joinToString("\n")
        .replace("(uint64_t)(uint32_t)", "(uint32_t)")
        .replace("(int64_t)(uintptr_t)", "")
        .replace("(uint64_t)(uintptr_t)", "")
        .replace(Regex("""\n{3,}"""), "\n\n")
}

/**
 * Lines per lazily composed code block. Large enough that a 10 000-line dump is
 * a few hundred items, small enough that one block measures instantly, which is
 * what keeps a 50 KB Hermes function's decompilation off the main thread's
 * critical path.
 */
internal const val CODE_CHUNK_LINES = 120

private val codeTokenRegex = Regex(
    """(//[^\n]*|/\*[^\n]*?\*/)|("(?:\\.|[^"\\])*")|\b(if|else|goto|return|while|for|do|switch|case|break|continue|__asm__)\b|\b(loc_[0-9a-fA-F]+)\b|\b([A-Za-z_$][\w$]*)"""
)

/** The decompiled document, already split into blocks of [CODE_CHUNK_LINES]. */
private class DecompiledCode(val text: String, val chunks: List<String>)

/** Split [text] into blocks of at most [size] lines, keeping the line breaks. */
internal fun chunkCode(text: String, size: Int = CODE_CHUNK_LINES): List<String> {
    if (text.isEmpty()) return emptyList()
    val out = ArrayList<String>(text.length / 4096 + 1)
    var start = 0
    var line = 0
    var i = 0
    while (i < text.length) {
        if (text[i] == '\n') {
            line++
            if (line % size == 0) {
                out.add(text.substring(start, i + 1))
                start = i + 1
            }
        }
        i++
    }
    if (start < text.length) out.add(text.substring(start))
    // Each block is drawn as its own Text, so a trailing newline would show up
    // as an empty extra line between blocks.
    return out.map { if (it.length > 1 && it.endsWith('\n')) it.dropLast(1) else it }
}

/** Case-insensitive match offsets for [query], or nothing when it is blank. */
internal fun findMatches(text: String, query: String): List<Int> {
    val q = query.trim()
    if (q.isEmpty() || text.isEmpty()) return emptyList()
    val out = ArrayList<Int>()
    var idx = text.indexOf(q, ignoreCase = true)
    while (idx >= 0) {
        out.add(idx)
        idx = text.indexOf(q, idx + q.length, ignoreCase = true)
    }
    return out
}

/** Zero-based line number of [offset] in [text]. */
internal fun lineOf(text: String, offset: Int): Int {
    var line = 0
    var i = 0
    while (i < offset && i < text.length) {
        if (text[i] == '\n') line++
        i++
    }
    return line
}

/** Character offset in the whole document where each [chunkCode] block starts. */
internal fun chunkStartOffsets(chunks: List<String>): IntArray {
    var acc = 0
    return IntArray(chunks.size) { i ->
        val start = acc
        if (i < chunks.lastIndex) acc += chunks[i].length + 1
        start
    }
}

/**
 * Scrolls [listState] so the hit at [offset] sits in the middle of the viewport.
 *
 * Scrolling to the block alone is not enough: a block is [CODE_CHUNK_LINES] lines
 * tall and those lines may wrap, so a hit near its end stays below the fold (and
 * appears "stuck"). [chunkLayouts] holds the measured layout of each composed
 * block (filled from `onTextLayout`), which is what turns the hit's offset into
 * the pixel row it actually occupies.
 */
internal suspend fun revealSearchHit(
    listState: LazyListState,
    chunkLayouts: SnapshotStateMap<Int, TextLayoutResult>,
    chunkStarts: IntArray,
    text: String,
    offset: Int
) {
    val item = (lineOf(text, offset) / CODE_CHUNK_LINES)
        .coerceIn(0, chunkStarts.lastIndex.coerceAtLeast(0))
    listState.scrollToItem(item)
    val layout = withTimeoutOrNull(500) {
        snapshotFlow { chunkLayouts[item] }.filterNotNull().first()
    } ?: return
    val local = (offset - chunkStarts.getOrElse(item) { 0 })
        .coerceIn(0, layout.layoutInput.text.length)
    val lineTop = layout.getLineTop(layout.getLineForOffset(local))
    val viewport = listState.layoutInfo.viewportSize.height
    if (viewport > 0) listState.scrollBy(lineTop - viewport / 2f)
}

/**
 * Tokens for the current search hit: solid amber under dark type, 9.7:1, so it
 * pops against every code color on the card.
 */
internal val SearchHitActiveBg = Color(0xFFEAB308)
internal val SearchHitActiveText = Color(0xFF0F1419)

/**
 * Faint amber under the other hits. 22 % is what reads as "matched" over the
 * dark card; the white card has little contrast headroom left for the keyword
 * and register colors, so day mode gets a lighter wash that keeps them legible.
 */
internal fun searchHitTint(colors: ELFTraceColors): Color =
    SearchHitActiveBg.copy(alpha = if (colors.isDark) 0.22f else 0.14f)

/**
 * Pseudo-C with token colors and search hits. [activeStart] is the chunk-local
 * offset of the current hit (or -1): it gets the solid amber highlight the eye
 * lands on, while the other hits stay a faint tint. A function in [names] is a
 * link to [onName].
 */
internal fun highlightPseudoC(
    code: String,
    searchQuery: String,
    colors: ELFTraceColors,
    activeStart: Int = -1,
    names: CodeNames? = null,
    variables: CodeVariables? = null,
    onVariable: (CodeVariable) -> Unit = {},
    onName: (CodeName) -> Unit = {}
): AnnotatedString {
    val commentColor = colors.textSecondary
    val stringColor = GreenAccent.copy(alpha = 0.85f)
    val keywordColor = colors.mnemonic
    val labelColor = colors.primary

    return buildAnnotatedString {
        append(code)
        for (m in codeTokenRegex.findAll(code)) {
            val style = when {
                m.groups[1] != null -> SpanStyle(color = commentColor)
                m.groups[2] != null -> SpanStyle(color = stringColor)
                m.groups[3] != null -> SpanStyle(color = keywordColor, fontWeight = FontWeight.SemiBold)
                m.groups[4] != null -> SpanStyle(color = labelColor, fontWeight = FontWeight.Bold)
                else -> null
            }
            if (style != null) {
                addStyle(style, m.range.first, m.range.last + 1)
            }
            val word = m.groups[5]?.value
            val name = word?.let { names?.find(it) }
            if (name != null) {
                addLink(
                    LinkAnnotation.Clickable(
                        tag = name.name,
                        styles = TextLinkStyles(SpanStyle(color = colors.primary)),
                        linkInteractionListener = { onName(name) }
                    ),
                    m.range.first,
                    m.range.last + 1
                )
            } else {
                word?.let { variables?.find(it) }?.let { variable ->
                    // The color of the text stays: a variable is everywhere in
                    // the code, and a link color on each would drown the calls.
                    // A name the user gave is in italics.
                    addLink(
                        LinkAnnotation.Clickable(
                            tag = "var:" + variable.original,
                            styles = TextLinkStyles(
                                SpanStyle(fontStyle = if (variable.name != variable.original) FontStyle.Italic else null)
                            ),
                            linkInteractionListener = { onVariable(variable) }
                        ),
                        m.range.first,
                        m.range.last + 1
                    )
                }
            }
        }

        if (searchQuery.isNotBlank()) {
            val q = searchQuery.trim()
            var idx = code.indexOf(q, ignoreCase = true)
            while (idx >= 0) {
                val active = idx == activeStart
                addStyle(
                    SpanStyle(
                        // Solid amber on the current hit, a faint tint on the
                        // rest: the active one has to be findable at a glance.
                        // The inactive tint only lifts the ground and leaves the
                        // token color and weight alone, so the code reads as
                        // code underneath it instead of turning flat and muddy.
                        background = if (active) SearchHitActiveBg else searchHitTint(colors),
                        color = if (active) SearchHitActiveText else Color.Unspecified,
                        fontWeight = if (active) FontWeight.Bold else null
                    ),
                    idx,
                    (idx + q.length).coerceAtMost(code.length)
                )
                idx = code.indexOf(q, idx + q.length, ignoreCase = true)
            }
        }
    }
}

@Composable
fun DecompileScreen(viewModel: ELFTraceViewModel) {
    val context = LocalContext.current
    val colors = LocalELFTraceColors.current
    val clipboardManager = LocalClipboardManager.current
    val decompileCode by viewModel.decompileText.collectAsState()
    val hermesJs by viewModel.hermesJs.collectAsState()
    val symbolName by viewModel.selectedSymbolName.collectAsState()
    val currentAddr by viewModel.currentAddress.collectAsState()
    // Built on demand: selecting a function no longer decompiles it, because that
    // costs hundreds of milliseconds on a big library even when this tab is never
    // opened. A patch only bumps the revision; the rebuild happens here.
    val codeRevision by viewModel.codeRevision.collectAsState()
    LaunchedEffect(currentAddr, codeRevision) { viewModel.requestDecompile() }
    val decompilePending by viewModel.decompilePending.collectAsState()
    var decompileElapsed by remember { mutableIntStateOf(0) }
    LaunchedEffect(decompilePending, currentAddr, codeRevision) {
        if (decompilePending) {
            decompileElapsed = 0
            while (true) {
                delay(1000)
                decompileElapsed += 1
            }
        }
    }
    var showSearch by remember { mutableStateOf(false) }
    val search = remember { TextFieldState() }
    val searchQuery = search.text.toString()
    var currentMatchIdx by remember { mutableIntStateOf(0) }
    val listState = rememberLazyListState()
    val hermesBusy by viewModel.hermesBusy.collectAsState()
    val exportState by viewModel.codeExporter.state.collectAsState()
    val elfOpen = viewModel.bridge.collectAsState().value != null
    val bundleFunction by viewModel.hermesSelected.collectAsState()

    val displayTitle = remember(symbolName, currentAddr) {
        symbolName.ifEmpty { "sub_%08X".format(currentAddr) }
    }

    // The functions the code names, each a link to what can be done with it.
    val info by viewModel.elfInfo.collectAsState()
    val names by produceState<CodeNames?>(null, info) {
        value = info?.let { withContext(Dispatchers.Default) { CodeNames.of(it) } }
    }
    val bookmarks by viewModel.bookmarks.collectAsState()
    val functionAddr = remember(info, currentAddr) { info?.functionStart(currentAddr) ?: currentAddr }
    val note = (
        bookmarks.firstOrNull { it.address == currentAddr }
            ?: bookmarks.firstOrNull { it.address == functionAddr }
        )?.note.orEmpty()
    var asked by remember(info == null) { mutableStateOf<CodeName?>(null) }
    asked?.let { FunctionDialog(viewModel, it) { asked = null } }
    // The parameters and locals of the function on screen, by any name.
    val savedVariables by viewModel.variables.collectAsState()
    val variables = remember(savedVariables, functionAddr, info, hermesJs) {
        if (info == null || hermesJs != null) null else CodeVariables(functionAddr, savedVariables)
    }
    var askedVariable by remember(info == null) { mutableStateOf<CodeVariable?>(null) }
    askedVariable?.let { VariableDialog(viewModel, it) { askedVariable = null } }

    // Cleaning pseudo-C, splitting lines and indexing matches all walk the whole
    // document, so they run off the main thread: a 50 KB Hermes function
    // decompiles to hundreds of KB and doing this during composition is what
    // froze the Code tab until the system raised an ANR.
    val code by produceState(DecompiledCode("", emptyList()), decompileCode, hermesJs) {
        value = withContext(Dispatchers.Default) {
            // JavaScript passes through as decompiled; cleanPseudoC only fixes
            // the casts in the native pseudo-C output.
            val js = hermesJs?.js
            val text = if (!js.isNullOrBlank()) js else cleanPseudoC(decompileCode)
            DecompiledCode(text, chunkCode(text))
        }
    }
    val displayedText = code.text

    val requester = remember { FocusRequester() }
    var searchFocus by remember { mutableIntStateOf(0) }
    OnKeyCommand(viewModel.keyCommands, KeyCommand.SearchCode) {
        showSearch = true
        searchFocus++
    }
    FocusSearch(requester, search, searchFocus)
    val copyCode = {
        copyText(context, clipboardManager, displayedText, "Copied the code")
    }
    OnKeyCommand(viewModel.keyCommands, KeyCommand.Copy, enabled = displayedText.isNotBlank(), action = copyCode)

    val matchOffsets by produceState(emptyList<Int>(), displayedText, searchQuery) {
        value = withContext(Dispatchers.Default) { findMatches(displayedText, searchQuery) }
    }
    val matchCount = matchOffsets.size

    // Character offset where each block starts in [displayedText], so a match
    // offset can be turned into a position inside its block.
    val chunkStarts = remember(code.chunks) { chunkStartOffsets(code.chunks) }

    // Layout of every block that has been measured (bounded by the clear below).
    // The scroll needs it to center the hit's own wrapped line: a block is 120
    // lines tall, so landing on its top leaves a late hit below the fold.
    val chunkLayouts = remember(code) { mutableStateMapOf<Int, TextLayoutResult>() }

    val activeOffset = matchOffsets.getOrNull(currentMatchIdx.coerceIn(0, (matchCount - 1).coerceAtLeast(0)))
    val activeChunk = remember(activeOffset, displayedText) {
        activeOffset?.let { lineOf(displayedText, it) / CODE_CHUNK_LINES } ?: -1
    }
    val activeLocal = if (activeOffset != null && activeChunk in code.chunks.indices) {
        (activeOffset - chunkStarts[activeChunk]).coerceAtLeast(0)
    } else {
        -1
    }

    suspend fun revealMatch(index: Int) {
        val offset = matchOffsets.getOrNull(index)?.coerceIn(0, displayedText.length) ?: return
        revealSearchHit(listState, chunkLayouts, chunkStarts, displayedText, offset)
    }

    // Every nav key is a key here, so a tap cancels the previous jump instead of
    // racing it, and a new query restarts from the first hit.
    LaunchedEffect(searchQuery, matchOffsets, currentMatchIdx) {
        if (matchOffsets.isEmpty()) {
            currentMatchIdx = 0
            return@LaunchedEffect
        }
        val idx = currentMatchIdx.coerceIn(0, matchOffsets.lastIndex)
        if (idx != currentMatchIdx) {
            currentMatchIdx = idx
            return@LaunchedEffect
        }
        revealMatch(idx)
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
            CodeHistory(viewModel)
            Text(
                text = displayTitle,
                color = colors.primary,
                fontFamily = LocalCodeFontFamily.current,
                fontSize = 13.sp,
                fontWeight = FontWeight.Bold,
                lineHeight = 17.sp,
                maxLines = 2,
                softWrap = true,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier
                    .weight(1f)
                    .clickable(
                        enabled = elfOpen && currentAddr != 0L,
                        onClickLabel = "Rename, find uses or add a note"
                    ) { asked = CodeName(functionAddr, displayTitle) }
                    .padding(end = 8.dp)
            )

            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                if (decompilePending) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(14.dp),
                        strokeWidth = 2.dp,
                        color = colors.primary
                    )
                    Spacer(Modifier.width(4.dp))
                    Text(
                        text = "$decompileElapsed s",
                        color = colors.textSecondary,
                        fontSize = 11.sp,
                        fontFamily = LocalCodeFontFamily.current
                    )
                    Spacer(Modifier.width(4.dp))
                    TextButton(
                        onClick = { viewModel.cancelDecompile() },
                        enabled = true,
                        contentPadding = PaddingValues(horizontal = 6.dp, vertical = 0.dp),
                        modifier = Modifier.height(scaledHeight(rowHeight(tall = 48.dp, compact = 36.dp)))
                    ) {
                        Text(tr("Cancel"), color = colors.primary, fontSize = 11.sp)
                    }
                    Spacer(Modifier.width(4.dp))
                }
                IconButton(
                    onClick = {
                        showSearch = !showSearch
                        if (showSearch) searchFocus++ else search.clearText()
                    },
                    modifier = Modifier.touchIconSize()
                ) {
                    Icon(
                        if (showSearch) Icons.Default.Close else Icons.Default.Search,
                        contentDescription = if (showSearch) "Close search" else "Search",
                        tint = if (showSearch) colors.primary else colors.textPrimary,
                        modifier = Modifier.size(18.dp)
                    )
                }

                if (elfOpen || bundleFunction != null) {
                    val exporting = exportState.phase is ExportPhase.Running
                    IconButton(onClick = { viewModel.showCodeExport() }, modifier = Modifier.touchIconSize()) {
                        if (exporting) {
                            CircularProgressIndicator(
                                modifier = Modifier
                                    .size(16.dp)
                                    .semantics { contentDescription = "Export running" },
                                strokeWidth = 2.dp,
                                color = colors.primary
                            )
                        } else {
                            Icon(
                                Icons.Default.FileDownload,
                                contentDescription = tr("Export code"),
                                tint = colors.textPrimary,
                                modifier = Modifier.size(18.dp)
                            )
                        }
                    }
                }

                IconButton(
                    onClick = {
                        copyCode()
                    },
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

        if (note.isNotEmpty() && elfOpen) {
            NoteLine(note, Modifier.padding(top = 4.dp)) { asked = CodeName(functionAddr, displayTitle) }
        }

        if (showSearch) {
            Spacer(Modifier.height(4.dp))
            FilterField(
                search,
                "Search code",
                Modifier.focusRequester(requester),
                onSubmit = { if (matchCount > 1) currentMatchIdx = (currentMatchIdx + 1) % matchCount }
            ) {
                if (searchQuery.isNotBlank()) {
                    Text(
                        text = if (matchCount >
                            0
                        ) {
                            "${currentMatchIdx.coerceIn(0, matchCount - 1) + 1}/$matchCount"
                        } else {
                            "0"
                        },
                        color = colors.primary,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.Bold,
                        modifier = Modifier.padding(horizontal = 4.dp)
                    )
                    if (matchCount > 1) {
                        IconButton(
                            onClick = {
                                currentMatchIdx = if (currentMatchIdx > 0) currentMatchIdx - 1 else matchCount - 1
                            },
                            modifier = Modifier.touchIconSize()
                        ) {
                            Icon(Icons.Default.ChevronLeft, contentDescription = tr("Prev Match"), tint = colors.textPrimary, modifier = Modifier.size(16.dp))
                        }
                        IconButton(
                            onClick = {
                                currentMatchIdx = (currentMatchIdx + 1) % matchCount
                            },
                            modifier = Modifier.touchIconSize()
                        ) {
                            Icon(Icons.Default.ChevronRight, contentDescription = tr("Next Match"), tint = colors.textPrimary, modifier = Modifier.size(16.dp))
                        }
                    }
                }
            }
        }

        Spacer(Modifier.height(4.dp))

        // Lazily composed code: only the blocks on screen are measured, so a
        // 50 KB function's decompilation no longer lays out hundreds of KB at
        // once. Each block is highlighted on its own, which is cheap.
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(colors.card, RoundedCornerShape(8.dp))
        ) {
            when {
                code.text.isNotBlank() -> SelectionContainer {
                    LazyColumn(
                        state = listState,
                        modifier = Modifier.fillMaxSize(),
                        contentPadding = PaddingValues(8.dp)
                    ) {
                        itemsIndexed(code.chunks, key = { index, _ -> index }) { index, chunk ->
                            val localActive = if (index == activeChunk) activeLocal else -1
                            Text(
                                text = remember(chunk, searchQuery, colors, localActive, names, variables) {
                                    highlightPseudoC(
                                        chunk, searchQuery, colors, localActive, names, variables, { askedVariable = it }
                                    ) { asked = it }
                                },
                                color = colors.operands,
                                fontFamily = LocalCodeFontFamily.current,
                                fontSize = 12.sp,
                                lineHeight = 18.sp,
                                modifier = Modifier.fillMaxWidth(),
                                softWrap = true,
                                onTextLayout = { result ->
                                    // Remember where each measured block's text
                                    // sits, so a jump can center the hit's line.
                                    if (chunkLayouts.size >= 6 && !chunkLayouts.containsKey(index)) {
                                        chunkLayouts.clear()
                                    }
                                    chunkLayouts[index] = result
                                }
                            )
                        }
                    }
                }

                hermesBusy || decompilePending -> Row(
                    modifier = Modifier.align(Alignment.Center),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(16.dp),
                        strokeWidth = 2.dp,
                        color = colors.primary
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = "Decompiling the function",
                        color = colors.textSecondary,
                        fontSize = 12.sp
                    )
                }
            }
        }
    }
}
