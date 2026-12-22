package io.elftrace.app.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.elftrace.app.core.models.StringItem
import io.elftrace.app.core.models.XRefItem
import io.elftrace.app.core.models.addressHex
import io.elftrace.app.core.models.hexQueryOf
import kotlinx.coroutines.delay
import io.elftrace.app.ui.theme.*
import io.elftrace.app.viewmodel.ELFTraceViewModel
import io.elftrace.app.ui.OnKeyCommand
import io.elftrace.app.ui.RowSelection
import io.elftrace.app.ui.SelectionAction
import io.elftrace.app.ui.SelectionBar
import io.elftrace.app.ui.copyText
import io.elftrace.app.viewmodel.KeyCommand
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester

@OptIn(ExperimentalMaterial3Api::class, androidx.compose.foundation.layout.ExperimentalLayoutApi::class)
@Composable
fun StringsScreen(viewModel: ELFTraceViewModel) {
    val colors = LocalELFTraceColors.current
    // A bundle's strings are addressed by string id, not by virtual address, so
    // the whole pane switches rather than mixing the two tables.
    val bundle by viewModel.hermesSummary.collectAsState()
    if (bundle != null) {
        HermesStringsPane(viewModel)
        return
    }
    val stringsList by viewModel.stringsList.collectAsState()
    // Keyed on the open binary: the query survives a tab switch but not a new
    // file, where a leftover filter would hide strings you never searched for.
    val fileName by viewModel.currentFileName.collectAsState()
    var search by rememberSaveable(fileName) { mutableStateOf("") }
    val requester = remember { FocusRequester() }
    OnKeyCommand(viewModel.keyCommands, KeyCommand.SearchStrings) { requester.requestFocus() }
    var selectedString by remember { mutableStateOf<StringItem?>(null) }
    var xrefsList by remember { mutableStateOf<List<XRefItem>>(emptyList()) }
    var refFilter by rememberSaveable(fileName) { mutableStateOf("all") }
    val stringXrefs by viewModel.stringXrefs.collectAsState()
    val xrefFor = remember(stringXrefs) {
        stringXrefs.associate { it.strAddr to it.codeAddr }
    }

    val filtered = remember(search, stringsList, refFilter, xrefFor) {
        val cleanHex = hexQueryOf(search)
        val base = if (search.isBlank()) stringsList
        else {
            stringsList.filter { item ->
                item.string.contains(search, ignoreCase = true) ||
                (cleanHex != null && addressHex(item.vaddr).contains(cleanHex, ignoreCase = true))
            }
        }
        when (refFilter) {
            "refd" -> base.filter { xrefFor.containsKey(it.vaddr) }
            "unrefd" -> base.filter { !xrefFor.containsKey(it.vaddr) }
            else -> base
        }
    }

    // The search field and the filters are one block: full width above the
    // list, so the list keeps the height below it.
    val filters: @Composable (Modifier) -> Unit = { modifier ->
        Column(modifier = modifier) {
        // Same control as the Emulate picker: one 40dp surface with the glyph
        // inside the field, so both Analysis panes open the same way.
        Surface(
            shape = RoundedCornerShape(8.dp),
            color = colors.card,
            border = BorderStroke(
                1.dp,
                if (search.isNotEmpty()) colors.primary.copy(alpha = 0.5f) else colors.border
            ),
            modifier = Modifier.fillMaxWidth()
        ) {
            Row(
                modifier = Modifier.padding(horizontal = 10.dp).height(40.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Icon(
                    Icons.Default.Search,
                    contentDescription = null,
                    tint = colors.textSecondary,
                    modifier = Modifier.size(16.dp)
                )
                Spacer(Modifier.width(8.dp))
                BasicTextField(
                    value = search,
                    onValueChange = { search = it },
                    singleLine = true,
                    textStyle = TextStyle(
                        color = colors.textPrimary,
                        fontSize = 12.sp,
                        fontFamily = FontFamily.Monospace
                    ),
                    cursorBrush = SolidColor(colors.primary),
                    modifier = Modifier.weight(1f).focusRequester(requester),
                    decorationBox = { inner ->
                        if (search.isEmpty()) {
                            Text(
                                "Filter string or address",
                                color = colors.textSecondary,
                                fontSize = 12.sp
                            )
                        }
                        inner()
                    }
                )
                if (search.isNotEmpty()) {
                    IconButton(onClick = { search = "" }, modifier = Modifier.size(24.dp)) {
                        Icon(
                            Icons.Default.Close,
                            contentDescription = "Clear filter",
                            tint = colors.textSecondary,
                            modifier = Modifier.size(14.dp)
                        )
                    }
                }
            }
        }

        Spacer(Modifier.height(6.dp))

        FlowRow(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            ChoiceChip(label = "All", selected = refFilter == "all", onClick = { refFilter = "all" })
            ChoiceChip(label = "Referenced", selected = refFilter == "refd", onClick = { refFilter = "refd" })
            ChoiceChip(label = "Unreferenced", selected = refFilter == "unrefd", onClick = { refFilter = "unrefd" })
        }
    }
    }

    val picked = remember(fileName) { RowSelection<Long>() }
    val copyPicked = copyStrings(picked) {
        stringsList.filter { it.vaddr in picked }.map { "0x${"%08X".format(it.vaddr)}  ${it.string}" }
    }
    OnKeyCommand(viewModel.keyCommands, KeyCommand.Copy, enabled = picked.active, action = copyPicked)
    val modifiers = LocalWindowInfo.current.keyboardModifiers

    val list: @Composable (Modifier) -> Unit = { modifier ->
        LazyColumn(
            modifier = modifier.fillMaxSize(),
            flingBehavior = rememberMomentumFlingBehavior(),
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            itemsIndexed(
                items = filtered,
                key = { idx, it -> "${idx}_${it.vaddr}_${it.paddr}" },
                contentType = { _, _ -> "string" }
            ) { _, item ->
                FlatRow(
                    onClick = {
                        picked.click(item.vaddr, modifiers, order = { filtered.map { it.vaddr } }) {
                            val codeAddr = xrefFor[item.vaddr]
                            if (codeAddr != null) {
                                viewModel.jumpToStringReference(item.vaddr)
                                viewModel.codeSubTab.value = 0
                                viewModel.showCode()
                            } else {
                                selectedString = item
                                viewModel.loadXrefsFor(item.vaddr) { list ->
                                    xrefsList = list
                                }
                            }
                        }
                    },
                    onLongClick = { picked.toggle(item.vaddr) },
                    onLongClickLabel = "Select",
                    selected = item.vaddr in picked,
                    onClickLabel = "Show cross-references for 0x${"%08X".format(item.vaddr)}"
                ) {
                    Text(
                        text = "0x${"%08X".format(item.vaddr)}",
                        color = colors.address,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp,
                        modifier = Modifier.width(90.dp)
                    )
                    Text(
                        text = item.string,
                        color = colors.textPrimary,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 12.sp,
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(colors.bg)
            .padding(horizontal = 12.dp, vertical = 6.dp)
    ) {
        filters(Modifier.fillMaxWidth())
        Spacer(Modifier.height(4.dp))
        SelectionBar(picked, Modifier.padding(bottom = 4.dp)) { SelectionAction("Copy", copyPicked) }
        list(Modifier.fillMaxWidth())
    }

    // XREF dialog for the tapped string.
    if (selectedString != null) {
            val str = selectedString!!
            val count = xrefsList.size
            val titleText = when (count) {
                0 -> "No Cross-References"
                1 -> "1 Cross-Reference"
                else -> "$count Cross-References"
            }
            AlertDialog(onDismissRequest = { selectedString = null }) {
                Surface(
                    shape = RoundedCornerShape(20.dp),
                    color = colors.surface,
                    border = androidx.compose.foundation.BorderStroke(1.dp, colors.border),
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 8.dp).heightIn(max = dialogMaxHeight())
                ) {
                    Column(modifier = Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 8.dp)) {
                        Text(titleText, color = colors.primary, fontSize = 15.sp, fontWeight = FontWeight.Bold)
                        Spacer(Modifier.height(4.dp))
                        Text("\"${str.string}\"", color = colors.textPrimary, fontFamily = FontFamily.Monospace, fontSize = 11.sp, maxLines = 2)
                        Spacer(Modifier.height(8.dp))
                        if (xrefsList.isEmpty()) {
                            Text("No direct instruction references found.", color = colors.textSecondary, fontSize = 12.sp)
                        } else {
                            LazyColumn(
                                modifier = Modifier.fillMaxWidth().weight(1f, fill = false),
                                flingBehavior = rememberMomentumFlingBehavior(),
                                verticalArrangement = Arrangement.spacedBy(2.dp)
                            ) {
                                items(xrefsList) { ref ->
                                    FlatRow(
                                        onClick = {
                                            viewModel.selectFunction(ref.from_address, ref.caller_func ?: "caller")
                                            viewModel.codeSubTab.value = 0
                                            viewModel.showCode()
                                            selectedString = null
                                        },
                                        onClickLabel = "Open ${ref.caller_func ?: "caller"}"
                                    ) {
                                        Column(modifier = Modifier.weight(1f)) {
                                            Row(verticalAlignment = Alignment.CenterVertically) {
                                                Text(
                                                    "In: ${ref.caller_func ?: "unknown"}",
                                                    color = colors.primary,
                                                    fontSize = 11.sp,
                                                    fontWeight = FontWeight.Bold,
                                                    maxLines = 1,
                                                    overflow = TextOverflow.Ellipsis,
                                                    modifier = Modifier.weight(1f)
                                                )
                                                Spacer(Modifier.width(10.dp))
                                                Text(
                                                    "0x${"%08X".format(ref.from_address)}",
                                                    color = colors.address,
                                                    fontFamily = FontFamily.Monospace,
                                                    fontSize = 10.sp
                                                )
                                            }
                                            Text(
                                                ref.instruction,
                                                color = colors.textPrimary,
                                                fontFamily = FontFamily.Monospace,
                                                fontSize = 10.sp,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis
                                            )
                                        }
                                    }
                                }
                            }
                        }
                        DialogFooter {
                            DialogCloseButton(onClick = { selectedString = null })
                        }
                    }
                }
            }
}
}

/** Copies the picked strings that [lines] gives and ends the selection. */
@Composable
private fun copyStrings(picked: RowSelection<*>, lines: () -> List<String>): () -> Unit {
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current
    return {
        val rows = lines()
        copyText(context, clipboard, rows.joinToString("\n"), "Copied ${plural(rows.size, "string")}")
        picked.clear()
    }
}

/** One-line summary of a page cut, e.g. "500 of 4812 strings". */
internal fun stringCountLabel(shown: Int, total: Int): String = when {
    total > shown -> "$shown of $total strings"
    total == 1 -> "1 string"
    else -> "$total strings"
}

/**
 * Analysis > Strings for a Hermes bundle: the bundle's global string table with
 * the native-side filter, and a tap that opens the functions loading the string.
 */
@Composable
private fun HermesStringsPane(viewModel: ELFTraceViewModel) {
    val colors = LocalELFTraceColors.current
    val rows by viewModel.hermesStrings.collectAsState()
    val total by viewModel.hermesStringTotal.collectAsState()
    val xrefTarget by viewModel.hermesXrefString.collectAsState()
    val loading by viewModel.hermesStringsLoading.collectAsState()
    val fileName by viewModel.currentFileName.collectAsState()
    var query by rememberSaveable(fileName) { mutableStateOf("") }
    // The debounce below leaves a short window where no request is in flight yet
    // and the list is still empty; treat that as loading too, so the pane never
    // flashes "no strings" before the table arrives.
    var querySettled by remember(query) { mutableStateOf(false) }
    val showLoading = rows.isEmpty() && (loading || !querySettled)
    val requester = remember { FocusRequester() }
    OnKeyCommand(viewModel.keyCommands, KeyCommand.SearchStrings) { requester.requestFocus() }
    val picked = remember(fileName) { RowSelection<Int>() }
    LaunchedEffect(rows) { picked.keep(rows.mapTo(HashSet()) { it.id }) }
    val copyPicked = copyStrings(picked) { rows.filter { it.id in picked }.map { "#${it.id}  ${it.value}" } }
    OnKeyCommand(viewModel.keyCommands, KeyCommand.Copy, enabled = picked.active, action = copyPicked)
    val modifiers = LocalWindowInfo.current.keyboardModifiers

    // The filter runs over the whole table natively; the debounce keeps typing
    // smooth on a bundle with tens of thousands of strings.
    LaunchedEffect(query) {
        delay(180)
        querySettled = true
        viewModel.loadHermesStrings(query)
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(colors.bg)
            .padding(horizontal = 12.dp, vertical = 6.dp)
    ) {
        HermesCompactFilter(query = query, onQueryChange = { query = it }, modifier = Modifier.focusRequester(requester))
        Spacer(Modifier.height(4.dp))
        SelectionBar(picked, Modifier.padding(bottom = 4.dp)) { SelectionAction("Copy", copyPicked) }

        Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
            if (rows.isEmpty()) {
                HermesStringsEmptyState(loading = showLoading, query = query)
            } else {
                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    flingBehavior = rememberMomentumFlingBehavior(),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    items(
                        items = rows,
                        key = { it.id },
                        contentType = { "hbc-string" }
                    ) { item ->
                        FlatRow(
                            onClick = {
                                picked.click(item.id, modifiers, order = { rows.map { it.id } }) {
                                    viewModel.loadHermesStringXrefs(item)
                                }
                            },
                            onLongClick = { picked.toggle(item.id) },
                            onLongClickLabel = "Select",
                            selected = item.id in picked,
                            onClickLabel = "Show cross-references for string #${item.id}"
                        ) {
                            Text(
                                text = "#${item.id}",
                                color = colors.address,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 11.sp,
                                modifier = Modifier.width(64.dp)
                            )
                            Text(
                                text = item.value,
                                color = colors.textPrimary,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 12.sp,
                                modifier = Modifier.weight(1f)
                            )
                        }
                    }
                }
            }
        }

        Spacer(Modifier.height(4.dp))
        if (!showLoading) {
            Text(
                text = stringCountLabel(rows.size, total),
                color = colors.textSecondary,
                fontSize = 10.5.sp,
                modifier = Modifier.padding(horizontal = 2.dp)
            )
        }
    }

    if (xrefTarget != null) {
        HermesStringXrefDialog(
            viewModel = viewModel,
            onDismiss = { viewModel.clearHermesStringXrefs() },
            onJump = { viewModel.openHermesXref(it) }
        )
    }
}

/**
 * What the bundle's string pane shows while it has no rows: a spinner until the
 * table has been read, then the real empty (or no-match) message. A large
 * bundle takes seconds to read, and claiming "no strings" in that window is a lie.
 */
@Composable
internal fun HermesStringsEmptyState(loading: Boolean, query: String) {
    val colors = LocalELFTraceColors.current
    Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
        if (loading) {
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                CircularProgressIndicator(
                    modifier = Modifier.size(20.dp),
                    strokeWidth = 2.dp,
                    color = colors.primary
                )
                Spacer(Modifier.height(10.dp))
                Text(
                    text = "Loading strings",
                    color = colors.textSecondary,
                    fontSize = 12.sp
                )
            }
        } else {
            Text(
                text = if (query.isBlank()) {
                    "This bundle has no strings"
                } else {
                    "No strings match \"$query\""
                },
                color = colors.textSecondary,
                fontSize = 12.sp
            )
        }
    }
}
