package io.elftrace.app.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.FlingBehavior
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ChevronLeft
import androidx.compose.material.icons.filled.ChevronRight
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.NearMe
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.TextUnit
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import io.elftrace.app.core.Messages
import io.elftrace.app.ui.OnKeyCommand
import io.elftrace.app.ui.components.ClampedCodeFontScale
import io.elftrace.app.ui.copyText
import io.elftrace.app.ui.theme.*
import io.elftrace.app.ui.theme.CodeFont
import io.elftrace.app.viewmodel.ELFTraceViewModel
import io.elftrace.app.viewmodel.KeyCommand

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HexScreen(viewModel: ELFTraceViewModel) {
    val context = LocalContext.current
    val colors = LocalELFTraceColors.current
    val clipboardManager = LocalClipboardManager.current

    val hexBytes by viewModel.hexBytes.collectAsState()
    val startAddress by viewModel.hexStartAddress.collectAsState()
    val elfInfo by viewModel.elfInfo.collectAsState()

    var showGotoDialog by remember { mutableStateOf(false) }
    var gotoAddressInput by remember { mutableStateOf("") }
    var selectedRow by remember(hexBytes, startAddress) { mutableStateOf<HexRow?>(null) }
    var editingRow by remember { mutableStateOf<HexRow?>(null) }
    var editHexInput by remember { mutableStateOf("") }

    val momentumFling = rememberMomentumFlingBehavior()
    val listState = rememberLazyListState()
    var dialogMode by remember { mutableStateOf("goto") } // "goto" or "search"
    val search by viewModel.byteSearch.state.collectAsState()
    var findText by remember { mutableStateOf(false) }
    // The dialog closes on a match; without one it says so and stays.
    var finding by remember { mutableStateOf(false) }
    LaunchedEffect(search.searching, finding) {
        if (finding && !search.searching) {
            finding = false
            if (search.current != null) showGotoDialog = false
        }
    }

    // Break raw bytes into rows of 8, which is what fits a phone column.
    val bytesPerRow = 8
    val rows = remember(hexBytes, startAddress, bytesPerRow) {
        val list = mutableListOf<HexRow>()
        for (i in hexBytes.indices step bytesPerRow) {
            val chunkLen = minOf(bytesPerRow, hexBytes.size - i)
            val chunk = hexBytes.sliceArray(i until i + chunkLen)
            val rowAddr = startAddress + i
            list.add(HexRow(address = rowAddr, bytes = chunk))
        }
        list
    }
    val rowAddresses = remember(rows) { rows.map { it.address } }
    FollowReading(listState, rowAddresses, viewModel.readingAt, enabled = search.current == null)
    LaunchedEffect(search.current, rows) {
        val at = search.current ?: return@LaunchedEffect
        val index = rows.indexOfFirst { at in it.address until it.address + it.bytes.size }
        if (index < 0) return@LaunchedEffect
        selectedRow = rows[index]
        // The ruler is pinned above the list, so row n is item n.
        listState.animateScrollToItem(index)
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
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    text = "0x${"%08X".format(startAddress)}",
                    color = colors.address,
                    fontFamily = CodeFont.Mono.family,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Normal
                )
            }

            Row(verticalAlignment = Alignment.CenterVertically) {
                IconButton(
                    enabled = startAddress >= 2048L,
                    onClick = { viewModel.loadHexDump((startAddress - 2048L).coerceAtLeast(0L), 2048) },
                    modifier = Modifier.touchIconSize()
                ) {
                    Icon(
                        Icons.Default.ChevronLeft, contentDescription = tr("Prev 2KB"),
                        tint = if (startAddress >=
                            2048L
                        ) {
                            colors.textPrimary
                        } else {
                            colors.textSecondary.copy(alpha = 0.4f)
                        },
                        modifier = Modifier.size(20.dp)
                    )
                }

                IconButton(
                    onClick = { viewModel.loadHexDump(startAddress + 2048L, 2048) },
                    modifier = Modifier.touchIconSize()
                ) {
                    Icon(Icons.Default.ChevronRight, contentDescription = tr("Next 2KB"), tint = colors.textPrimary, modifier = Modifier.size(20.dp))
                }

                IconButton(
                    onClick = {
                        gotoAddressInput = if (dialogMode == "goto") "0x${"%08X".format(startAddress)}" else ""
                        showGotoDialog = true
                    },
                    modifier = Modifier.touchIconSize()
                ) {
                    Icon(Icons.Default.NearMe, contentDescription = tr("Go to Address"), tint = colors.primary, modifier = Modifier.size(18.dp))
                }

                val copyDump = {
                    val fullDump = rows.joinToString("\n") { row ->
                        val hexStr = row.bytes.joinToString(" ") { "%02X".format(it) }
                        val asciiStr = row.bytes.map { b ->
                            val c = (b.toInt() and 0xFF).toChar()
                            if (c in ' '..'~') c else '.'
                        }.joinToString("")
                        "%08X  %-${HEX_COLUMN_WIDTH}s  %s".format(
                            row.address,
                            hexStr,
                            asciiStr.padEnd(HEX_BYTES_PER_ROW)
                        )
                    }
                    copyText(context, clipboardManager, fullDump, "Copied the hex dump")
                }
                OnKeyCommand(viewModel.keyCommands, KeyCommand.Copy, enabled = rows.isNotEmpty(), action = copyDump)
                IconButton(
                    onClick = copyDump,
                    modifier = Modifier.touchIconSize()
                ) {
                    Icon(Icons.Default.ContentCopy, contentDescription = tr("Copy Hex"), tint = colors.textPrimary, modifier = Modifier.size(18.dp))
                }
            }
        }

        Spacer(Modifier.height(4.dp))
        if (search.matches.isNotEmpty()) {
            HexFindBar(search, onStep = viewModel.byteSearch::step, onClose = viewModel.byteSearch::close)
            Spacer(Modifier.height(4.dp))
        }

        // 8-byte rows, edge to edge: the zebra stripes and the column rules run
        // the full width, with no card around them.
        Box(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
        ) {
            ClampedCodeFontScale(max = HEX_TABLE_FONT_SCALE_CAP) {
                val metrics = rememberHexTableMetrics(HEX_TABLE_FONT_SIZE)
                HexTable(
                    metrics = metrics,
                    listState = listState,
                    flingBehavior = momentumFling,
                    modifier = Modifier.fillMaxSize()
                ) {
                    itemsIndexed(
                        items = rows,
                        key = { _, row -> row.address },
                        contentType = { _, _ -> "hex_row" }
                    ) { index, row ->
                        val hexFormatted = row.bytes.joinToString(" ") { "%02X".format(it) }

                        // MT Manager leaves non-printable bytes blank, so strings read as words.
                        val ascii = row.bytes.map { b ->
                            val c = b.toInt() and 0xFF
                            if (c in 0x20..0x7E) c.toChar() else ' '
                        }.joinToString("").padEnd(HEX_BYTES_PER_ROW, ' ')

                        val isSelected = selectedRow?.address == row.address
                        HexRowLayout(
                            metrics = metrics,
                            background = if (isSelected) {
                                colors.primary.copy(alpha = 0.14f)
                            } else if (index % 2 == 1 && !colors.isDark) {
                                colors.textPrimary.copy(alpha = HEX_ZEBRA_ALPHA)
                            } else {
                                Color.Transparent
                            },
                            modifier = Modifier.clickable {
                                selectedRow = if (isSelected) null else row
                            },
                            midRule = true,
                            addressContent = {
                                Text(
                                    text = "%08X".format(row.address),
                                    color = colors.address,
                                    fontFamily = CodeFont.Mono.family,
                                    fontSize = HEX_TABLE_FONT_SIZE,
                                    fontWeight = FontWeight.Normal,
                                    maxLines = 1,
                                    softWrap = false
                                )
                            },
                            hexContent = {
                                HexByteCells(hexFormatted, colors.hexBytes)
                            },
                            asciiContent = {
                                Text(
                                    text = ascii,
                                    color = colors.operands,
                                    fontFamily = CodeFont.Mono.family,
                                    fontSize = HEX_TABLE_FONT_SIZE,
                                    maxLines = 1,
                                    softWrap = false
                                )
                            }
                        )
                    }
                }
            }
        }

        // Inspector for the tapped row.
        selectedRow?.let { sel ->
            Spacer(Modifier.height(4.dp))
            val u32 = if (sel.bytes.size >= 4) {
                ((sel.bytes[0].toLong() and 0xFF)) or
                    ((sel.bytes[1].toLong() and 0xFF) shl 8) or
                    ((sel.bytes[2].toLong() and 0xFF) shl 16) or
                    ((sel.bytes[3].toLong() and 0xFF) shl 24)
            } else {
                null
            }

            Surface(
                shape = RoundedCornerShape(8.dp),
                color = colors.surface,
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 10.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                        Text(
                            text = "0x${"%08X".format(sel.address)}",
                            color = colors.primary,
                            fontFamily = CodeFont.Mono.family,
                            fontWeight = FontWeight.Bold,
                            fontSize = 11.5.sp
                        )
                        if (u32 != null) {
                            Text(
                                text = "u32: 0x${"%08X".format(u32)}",
                                color = colors.textSecondary,
                                fontFamily = CodeFont.Mono.family,
                                fontSize = SmallText,
                                maxLines = 1
                            )
                        }
                    }

                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        OutlinedButton(
                            onClick = {
                                editHexInput = sel.bytes.joinToString(" ") { "%02X".format(it) }
                                editingRow = sel
                            },
                            shape = RoundedCornerShape(9.dp),
                            border = BorderStroke(1.dp, colors.border),
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 0.dp),
                            colors = ButtonDefaults.outlinedButtonColors(
                                containerColor = Color.Transparent,
                                contentColor = colors.textPrimary
                            ),
                            modifier = Modifier.height(scaledHeight(rowHeight(tall = 48.dp, compact = 36.dp)))
                        ) {
                            Icon(Icons.Default.Edit, contentDescription = null, modifier = Modifier.size(13.dp))
                            Spacer(Modifier.width(4.dp))
                            Text(tr("Edit"), fontSize = 11.sp)
                        }
                        Button(
                            onClick = {
                                viewModel.selectFunction(sel.address, "0x${"%08X".format(sel.address)}")
                                viewModel.codeSubTab.value = 0
                            },
                            shape = RoundedCornerShape(9.dp),
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 0.dp),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = colors.primary,
                                contentColor = colors.onPrimary
                            ),
                            modifier = Modifier.height(scaledHeight(rowHeight(tall = 48.dp, compact = 36.dp)))
                        ) {
                            Text(tr("Disasm"), fontSize = 11.sp)
                        }
                    }
                }
            }
        }

        // Edit Hex Bytes Dialog
        editingRow?.let { row ->
            Dialog(onDismissRequest = { editingRow = null }) {
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = colors.surface,
                    border = BorderStroke(1.dp, colors.border),
                    modifier = Modifier.fillMaxWidth().heightIn(max = dialogMaxHeight())
                ) {
                    Column(
                        modifier = Modifier.verticalScroll(rememberScrollState()).padding(horizontal = 16.dp, vertical = 14.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text(
                            text = tr("Edit Bytes @ %s", "0x" + "%08X".format(row.address)),
                            color = colors.primary,
                            fontFamily = CodeFont.Mono.family,
                            fontSize = 14.sp,
                            fontWeight = FontWeight.Bold
                        )
                        OutlinedTextField(
                            value = editHexInput,
                            onValueChange = { editHexInput = it },
                            label = { Text("Hex (${row.bytes.size} ${if (row.bytes.size == 1) "byte" else "bytes"})", fontSize = 12.sp) },
                            singleLine = true,
                            textStyle = LocalTextStyle.current.copy(fontFamily = CodeFont.Mono.family, fontSize = 12.sp),
                            modifier = Modifier.fillMaxWidth()
                        )
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.End
                        ) {
                            DialogSecondaryButton(label = "Cancel", onClick = { editingRow = null })
                            Spacer(Modifier.width(8.dp))
                            DialogPrimaryButton(
                                label = "Apply",
                                onClick = {
                                    val clean = editHexInput.replace(" ", "").replace(",", "").trim()
                                    if (clean.isEmpty() ||
                                        clean.length % 2 != 0 ||
                                        !clean.all { it.isDigit() || it.lowercaseChar() in 'a'..'f' }
                                    ) {
                                        Messages.show("Invalid hex bytes")
                                    } else {
                                        val newBytes = ByteArray(clean.length / 2) { idx ->
                                            clean.substring(idx * 2, idx * 2 + 2).toInt(16).toByte()
                                        }
                                        viewModel.patchHexBytes(row.address, newBytes) { ok ->
                                            if (ok) {
                                                viewModel.sayPatched("Patched ${plural(newBytes.size, "byte")}")
                                                editingRow = null
                                            } else {
                                                Messages.show("Patch failed")
                                            }
                                        }
                                    }
                                }
                            )
                        }
                    }
                }
            }
        }

        // Go to Address / Search Dialog
        if (showGotoDialog) {
            Dialog(onDismissRequest = { showGotoDialog = false }) {
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = colors.surface,
                    border = BorderStroke(1.dp, colors.border),
                    modifier = Modifier.fillMaxWidth().heightIn(max = dialogMaxHeight())
                ) {
                    Column(
                        modifier = Modifier.verticalScroll(rememberScrollState()).fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 14.dp, bottom = 8.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            SelectableChip(
                                label = "Go To",
                                selected = dialogMode == "goto",
                                onClick = {
                                    dialogMode = "goto"
                                    if (gotoAddressInput.isBlank()) {
                                        gotoAddressInput = "0x${"%08X".format(startAddress)}"
                                    }
                                }
                            )
                            SelectableChip(
                                label = "Find",
                                selected = dialogMode == "search",
                                onClick = {
                                    dialogMode = "search"
                                    if (gotoAddressInput.startsWith("0x", ignoreCase = true)) {
                                        gotoAddressInput = ""
                                    }
                                }
                            )
                            SelectableChip(
                                label = "Calc",
                                selected = dialogMode == "calc",
                                onClick = {
                                    dialogMode = "calc"
                                    if (gotoAddressInput.isBlank()) {
                                        gotoAddressInput = "0x${"%08X".format(startAddress)}"
                                    }
                                }
                            )
                        }

                        if (dialogMode == "search") {
                            HexFindOptions(search, findText) { findText = it }
                        }

                        OutlinedTextField(
                            value = gotoAddressInput,
                            onValueChange = { gotoAddressInput = it },
                            label = {
                                Text(
                                    when (dialogMode) {
                                        "goto" -> "Address / Offset"
                                        "calc" -> "Hex / Dec / Expr (+ -)"
                                        else -> if (findText) "Text, exactly as written" else "Bytes, ? for any digit"
                                    },
                                    fontSize = 12.sp
                                )
                            },
                            placeholder = {
                                Text(
                                    when (dialogMode) {
                                        "goto" -> "e.g. 0x2A35C"
                                        "calc" -> "e.g. 0xaa8e8 - 0x10000 or 12345"
                                        else -> if (findText) "e.g. JNI_OnLoad" else "e.g. FF 03 ?? D1"
                                    },
                                    fontSize = 12.sp
                                )
                            },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                            colors = OutlinedTextFieldDefaults.colors(
                                focusedBorderColor = colors.primary,
                                unfocusedBorderColor = colors.border,
                                focusedTextColor = colors.textPrimary,
                                unfocusedTextColor = colors.textPrimary,
                                focusedLabelColor = colors.primary,
                                unfocusedLabelColor = colors.textSecondary,
                                cursorColor = colors.primary
                            )
                        )

                        val calcValue = remember(gotoAddressInput, dialogMode) {
                            if (dialogMode == "calc") evalHexExpr(gotoAddressInput) else null
                        }
                        if (dialogMode == "calc" && calcValue != null) {
                            Surface(
                                shape = RoundedCornerShape(8.dp),
                                color = colors.card,
                                border = BorderStroke(1.dp, colors.border),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Column(
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                                    verticalArrangement = Arrangement.spacedBy(2.dp)
                                ) {
                                    val loads = elfInfo?.segments?.filter { it.p_type == "PT_LOAD" }.orEmpty()
                                    val fileOff = loads.firstOrNull {
                                        calcValue >= it.vaddr && calcValue < it.vaddr + it.filesz
                                    }?.let { it.offset + (calcValue - it.vaddr) }
                                    val vmaFromOff = loads.firstOrNull {
                                        calcValue >= it.offset && calcValue < it.offset + it.filesz
                                    }?.let { it.vaddr + (calcValue - it.offset) }

                                    Text(
                                        "Hex:  0x${calcValue.toString(16).uppercase()}",
                                        color = colors.primary,
                                        fontFamily = CodeFont.Mono.family,
                                        fontSize = 11.5.sp,
                                        fontWeight = FontWeight.Bold
                                    )
                                    Text(
                                        "Dec:  $calcValue",
                                        color = colors.textPrimary,
                                        fontFamily = CodeFont.Mono.family,
                                        fontSize = 11.5.sp
                                    )
                                    Text(
                                        "VMA -> File Off:  ${fileOff?.let { "0x${it.toString(16).uppercase()}" } ?: "N/A"}",
                                        color = colors.address,
                                        fontFamily = CodeFont.Mono.family,
                                        fontSize = 11.sp
                                    )
                                    Text(
                                        "File Off -> VMA:  ${vmaFromOff?.let { "0x${it.toString(16).uppercase()}" } ?: "N/A"}",
                                        color = colors.hexBytes,
                                        fontFamily = CodeFont.Mono.family,
                                        fontSize = 11.sp
                                    )
                                }
                            }
                        }

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.End,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            DialogSecondaryButton(label = "Cancel", onClick = { showGotoDialog = false })
                            Spacer(Modifier.width(8.dp))
                            DialogPrimaryButton(
                                label = if (dialogMode == "search") "Find" else "Jump",
                                onClick = {
                                    if (dialogMode == "goto") {
                                        val clean = gotoAddressInput.trim().removePrefix("0x").removePrefix("0X")
                                        val addr = clean.toLongOrNull(16)
                                        if (addr != null) {
                                            viewModel.jumpHex(addr)
                                            showGotoDialog = false
                                        } else {
                                            Messages.show("Invalid hex address")
                                        }
                                    } else if (dialogMode == "calc") {
                                        if (calcValue != null && calcValue >= 0L) {
                                            viewModel.jumpHex(calcValue)
                                            showGotoDialog = false
                                        } else {
                                            Messages.show("Invalid expression")
                                        }
                                    } else {
                                        val query = if (findText) gotoAddressInput else gotoAddressInput.trim()
                                        viewModel.byteSearch.start(query, findText, from = startAddress)
                                        finding = true
                                    }
                                }
                            )
                        }
                    }
                }
            }
        }
    }
}

private fun evalHexExpr(input: String): Long? {
    val s = input.replace(" ", "")
    if (s.isEmpty() || s.endsWith("+") || s.endsWith("-")) return null
    var total = 0L
    var sign = 1L
    var i = 0
    while (i < s.length) {
        if (s[i] == '+') {
            sign = 1L
            i++
            continue
        } else if (s[i] == '-') {
            sign = -1L
            i++
            continue
        }
        val start = i
        while (i < s.length && s[i] != '+' && s[i] != '-') {
            i++
        }
        val tok = s.substring(start, i)
        if (tok.isEmpty()) return null
        val num = when {
            tok.startsWith("0x", ignoreCase = true) -> tok.substring(2).toLongOrNull(16)
            tok.any { it.lowercaseChar() in 'a'..'f' } -> tok.toLongOrNull(16)
            else -> tok.toLongOrNull(10)
        } ?: return null
        total += sign * num
    }
    return total
}

/**
 * Fixed widths of the hex table's outer columns, measured once from eight
 * monospace characters at the table's font size. The byte column takes the rest
 * with `weight(1f)`, and because both outer columns are fixed the ruler and every
 * row start their byte column at the same x.
 */
internal data class HexTableMetrics(val offsetWidth: Dp, val asciiWidth: Dp)

@Composable
internal fun rememberHexTableMetrics(fontSize: TextUnit): HexTableMetrics {
    val measurer = rememberTextMeasurer()
    val density = LocalDensity.current
    return remember(fontSize, density) {
        fun width(text: String, weight: FontWeight) = with(density) {
            measurer.measure(
                AnnotatedString(text),
                TextStyle(
                    fontFamily = CodeFont.Mono.family,
                    fontSize = fontSize,
                    fontWeight = weight
                )
            ).size.width.toDp()
        }
        HexTableMetrics(
            offsetWidth = width("00000000", FontWeight.Normal),
            asciiWidth = width("01234567", FontWeight.Normal)
        )
    }
}

/**
 * Row tint of the odd lines in day mode, just enough to follow a long row across.
 * Dark mode stays flat: the tint reads as dirt against a near-black surface.
 */
internal const val HEX_ZEBRA_ALPHA = 0.04f

/** Horizontal breathing room inside each column, the same on the ruler and the rows. */
private val HEX_CELL_PADDING = 4.dp

/** Vertical breathing room inside a cell; the dividers span it, so rows stay flush. */
private val HEX_CELL_VERTICAL_PADDING = 3.dp

/** Test handle on the byte pane that carries the 4-byte mid rule. */
internal const val HEX_MID_RULE_CELL_TAG = "hexMidRulePane"

/** Table type size: wide enough that the eight byte cells reach both column rules. */
internal val HEX_TABLE_FONT_SIZE: TextUnit = 13.5.sp

/**
 * Largest system font scale the table is laid out at. Tighter than the code lists'
 * 1.15x: at that scale the wider monospace type no longer fits the byte cells on a
 * 360 dp screen, while 1.05x still does.
 */
internal const val HEX_TABLE_FONT_SCALE_CAP = 1.05f

/**
 * One digit per byte, one space apart. [HexByteCells] gives the digits the same
 * eight cells as the bytes, so a digit is centered over its byte at any width.
 * Built from [HEX_BYTES_PER_ROW] so the ruler cannot drift from the byte count.
 */
internal val HEX_RULER: String = (0 until HEX_BYTES_PER_ROW).joinToString(" ")

internal const val HEX_ASCII_RULER = "01234567"

/** Hairline between byte 3 and byte 4, grouping a row into its two 4-byte words. */
internal val HEX_MID_RULE_WIDTH = 0.5.dp

/**
 * Alpha of the column rules and the ruler's bottom hairline, over [HEX_COLUMN_RULE].
 * `textSecondary` at this alpha is a crisp line on the row background in both
 * palettes, where the old `border` at 0.6 blended almost into the surface.
 */
internal const val HEX_COLUMN_RULE_ALPHA = 0.35f

/** Quiet enough to group the words without competing with the column rules. */
internal const val HEX_MID_RULE_ALPHA = 0.22f

/**
 * The eight cells of the byte column, spread edge to edge: each cell takes an equal
 * share of the width and centers its text, so the bytes fill the column between the
 * rules instead of bunching against the left one, and the ruler above them lines up
 * digit for byte. A short last row keeps its empty cells, so its bytes stay under
 * their own digits.
 *
 * The 4-byte rule belongs to [HexRowLayout], not to a cell: the row draws it, so it
 * spans the row's whole height and consecutive rows meet with no gap.
 */
@Composable
internal fun HexByteCells(
    text: String,
    color: Color,
    fontSize: TextUnit = HEX_TABLE_FONT_SIZE,
    fontWeight: FontWeight = FontWeight.Normal
) {
    val cells = remember(text) { text.split(' ').filter { it.isNotEmpty() } }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            // Its own intrinsic height, so it never eats the parent's free height in
            // an unbounded column; the cells then fill exactly that height.
            .height(IntrinsicSize.Min)
    ) {
        for (i in 0 until HEX_BYTES_PER_ROW) {
            Box(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxHeight()
                    .padding(vertical = HEX_CELL_VERTICAL_PADDING),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = cells.getOrElse(i) { "" },
                    color = color,
                    fontFamily = CodeFont.Mono.family,
                    fontSize = fontSize,
                    fontWeight = fontWeight,
                    maxLines = 1,
                    softWrap = false
                )
            }
        }
    }
}

/**
 * The three-column hex table shared by the ELF and Hermes panes: the offset, the
 * bytes and the ASCII gutter, separated by 1 dp rules that run the full height of
 * every row so they read as continuous lines down the table. The byte and ASCII
 * panes are split by a double rule, as in MT Manager. Cells pad vertically inside
 * the row, never outside it, so consecutive rows touch.
 *
 * [columnRules] is false for the ruler: the rules keep their width but are not
 * painted, so the header shows one clean rule under it and the digits stay over
 * their columns.
 *
 * [midRule] adds the quieter 4-byte line down the middle of the byte pane. It is drawn
 * by the row, not by a cell, so it spans the row's whole height and the lines of
 * consecutive rows meet: the rule reads as one stroke, never a dashed one.
 */
@Composable
internal fun HexRowLayout(
    metrics: HexTableMetrics,
    modifier: Modifier = Modifier,
    background: Color = Color.Transparent,
    columnRules: Boolean = true,
    midRule: Boolean = false,
    addressContent: @Composable () -> Unit,
    hexContent: @Composable () -> Unit,
    asciiContent: @Composable () -> Unit
) {
    val colors = LocalELFTraceColors.current
    val rule = colors.textSecondary.copy(alpha = HEX_COLUMN_RULE_ALPHA)
    val midRuleColor = colors.textSecondary.copy(alpha = HEX_MID_RULE_ALPHA)
    Row(
        modifier = modifier
            .fillMaxWidth()
            .height(IntrinsicSize.Min)
            .background(background),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            modifier = Modifier
                .width(metrics.offsetWidth + HEX_CELL_PADDING * 2)
                .padding(horizontal = HEX_CELL_PADDING, vertical = HEX_CELL_VERTICAL_PADDING),
            contentAlignment = Alignment.CenterStart
        ) {
            addressContent()
        }

        HexColumnRule(rule = rule, painted = columnRules)

        // The pane fills the row and carries its own padding, so the 4-byte rule
        // drawn here spans the row edge to edge instead of stopping at the glyphs.
        Box(
            modifier = Modifier
                .weight(1f)
                .fillMaxHeight()
                .then(if (midRule) Modifier.testTag(HEX_MID_RULE_CELL_TAG) else Modifier)
                .then(
                    if (midRule) {
                        Modifier.drawBehind {
                            val width = HEX_MID_RULE_WIDTH.toPx()
                            drawRect(
                                midRuleColor,
                                topLeft = Offset((size.width - width) / 2f, 0f),
                                size = Size(width, size.height)
                            )
                        }
                    } else {
                        Modifier
                    }
                )
                .padding(horizontal = HEX_CELL_PADDING),
            contentAlignment = Alignment.CenterStart
        ) {
            hexContent()
        }

        // MT Manager splits the byte pane from the text pane with a double rule.
        HexColumnRule(rule = rule, painted = columnRules)
        Spacer(modifier = Modifier.width(HEX_PANE_GAP))
        HexColumnRule(rule = rule, painted = columnRules)

        Box(
            modifier = Modifier
                .width(metrics.asciiWidth + HEX_CELL_PADDING * 2)
                .padding(horizontal = HEX_CELL_PADDING, vertical = HEX_CELL_VERTICAL_PADDING),
            contentAlignment = Alignment.CenterStart
        ) {
            asciiContent()
        }
    }
}

/** Transparent space between the two rules that separate the byte and ASCII panes. */
internal val HEX_PANE_GAP = 2.dp

/**
 * A column rule that keeps its width when it is not painted, so the ruler and the
 * rows share one set of column positions either way.
 */
@Composable
private fun HexColumnRule(rule: Color, painted: Boolean) {
    if (painted) {
        VerticalDivider(
            modifier = Modifier.fillMaxHeight(),
            thickness = 1.dp,
            color = rule
        )
    } else {
        Spacer(modifier = Modifier.fillMaxHeight().width(1.dp))
    }
}

/**
 * The hex table's ruler: the byte digits over their bytes and `01234567` over the
 * gutter, closed off from the rows by a hairline. The cell over the offsets stays
 * blank and the ruler carries no vertical rules, as in MT Manager.
 */
@Composable
internal fun HexColumnHeader(
    modifier: Modifier = Modifier,
    fontSize: TextUnit = HEX_TABLE_FONT_SIZE,
    metrics: HexTableMetrics = rememberHexTableMetrics(fontSize)
) {
    val colors = LocalELFTraceColors.current
    val style = TextStyle(
        color = colors.textSecondary,
        fontFamily = CodeFont.Mono.family,
        fontSize = fontSize,
        fontWeight = FontWeight.Bold
    )
    Column(modifier = modifier) {
        HexRowLayout(
            metrics = metrics,
            // Only the rule under the ruler: the columns start on the rows below it.
            columnRules = false,
            // MT Manager leaves the cell above the offsets blank.
            addressContent = {},
            hexContent = { HexByteCells(HEX_RULER, colors.textSecondary, fontSize, FontWeight.Bold) },
            asciiContent = { Text(HEX_ASCII_RULER, style = style, maxLines = 1, softWrap = false) }
        )
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(1.dp)
                .background(colors.textSecondary.copy(alpha = HEX_COLUMN_RULE_ALPHA))
        )
    }
}

/**
 * The hex table as MT Manager draws it: the ruler is pinned above the list, so its
 * digits stay over their bytes while a long dump scrolls. The ruler is deliberately
 * not a list item — an item scrolls out of view with the first rows — and its bottom
 * hairline is part of it, so the seam under the fixed header stays put as well.
 * Row *n* of the dump is item *n*, so a jump to an offset scrolls straight to it.
 */
@Composable
internal fun HexTable(
    metrics: HexTableMetrics,
    modifier: Modifier = Modifier,
    listState: LazyListState = rememberLazyListState(),
    flingBehavior: FlingBehavior = rememberMomentumFlingBehavior(),
    rows: LazyListScope.() -> Unit
) {
    val colors = LocalELFTraceColors.current
    Column(modifier = modifier) {
        HexColumnHeader(metrics = metrics)
        SelectionContainer(modifier = Modifier.weight(1f)) {
            LazyColumn(
                state = listState,
                modifier = Modifier.fillMaxSize(),
                flingBehavior = flingBehavior,
                content = rows
            )
        }
        // Closes the column rules off, mirroring the ruler's hairline above them.
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(1.dp)
                .background(colors.textSecondary.copy(alpha = HEX_COLUMN_RULE_ALPHA))
        )
    }
}

private data class HexRow(
    val address: Long,
    val bytes: ByteArray
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is HexRow) return false
        return address == other.address && bytes.contentEquals(other.bytes)
    }

    override fun hashCode(): Int {
        var result = address.hashCode()
        result = 31 * result + bytes.contentHashCode()
        return result
    }
}
